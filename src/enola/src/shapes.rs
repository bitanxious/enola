use std::borrow::Cow;

use kernel::{DedupKey, Extracted, FileHash, Kind, KindVersion, Shape};

const MAX_JSON_DEPTH: usize = 32;
const MAX_FIELD_PATH_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonShape {
    kind: KindVersion,
    text_fields: Vec<String>,
    sender_field: Option<String>,
    file_hash_fields: Vec<String>,
    dedup_field: Option<String>,
}

enum Container {
    Object {
        saved_path_len: usize,
        key_path_len: usize,
    },
    Array {
        saved_path_len: usize,
    },
}

#[derive(Clone, Copy)]
enum Expect {
    Value,
    ValueOrArrayEnd,
    ObjectKey,
    ObjectKeyOrEnd,
    ObjectColon,
    AfterValue,
}

impl JsonShape {
    pub fn new(
        kind: &Kind,
        version: u16,
        text_fields: Vec<String>,
        sender_field: Option<String>,
        file_hash_fields: Vec<String>,
        dedup_field: Option<String>,
    ) -> Self {
        Self {
            kind: KindVersion {
                kind: Cow::Owned(kind.as_ref().to_owned()),
                version,
            },
            text_fields,
            sender_field,
            file_hash_fields,
            dedup_field,
        }
    }

    fn matches_text(&self, path: &str) -> bool {
        self.text_fields.iter().any(|field| field == path)
    }

    fn matches_file_hash(&self, path: &str) -> bool {
        self.file_hash_fields.iter().any(|field| field == path)
    }

    fn record_string(
        &self,
        path: &str,
        payload: &[u8],
        start: usize,
        end: usize,
        out: &mut Extracted,
    ) {
        let Some(slice) = payload.get(start..end) else {
            return;
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return;
        };
        if start < end && self.matches_text(path) {
            out.text_spans.push(start..end);
        }
        if out.sender.is_none()
            && self.sender_field.as_deref() == Some(path)
            && let Ok(parsed) = text.parse::<i64>()
        {
            out.sender = Some(parsed);
        }
        if self.matches_file_hash(path)
            && let Some(hash) = parse_file_hash_hex(text)
        {
            out.file_hashes.push(hash);
        }
        if out.dedup_key.is_none() && self.dedup_field.as_deref() == Some(path) {
            out.dedup_key = Some(parse_dedup_hex(text).unwrap_or_else(|| DedupKey::of(slice)));
        }
    }

    fn record_number(&self, path: &str, slice: &[u8], out: &mut Extracted) {
        let Ok(text) = std::str::from_utf8(slice) else {
            return;
        };
        if out.sender.is_none()
            && self.sender_field.as_deref() == Some(path)
            && let Ok(parsed) = text.parse::<i64>()
        {
            out.sender = Some(parsed);
        }
        if out.dedup_key.is_none() && self.dedup_field.as_deref() == Some(path) {
            out.dedup_key = Some(DedupKey::of(slice));
        }
    }
}

impl Shape for JsonShape {
    fn kind(&self) -> KindVersion {
        self.kind.clone()
    }

    #[allow(clippy::too_many_lines)]
    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        let mut pos = skip_ws(payload, 0);
        if payload.get(pos) != Some(&b'{') {
            return;
        }
        let mut stack: Vec<Container> = Vec::with_capacity(8);
        let mut path = String::with_capacity(64);
        stack.push(Container::Object {
            saved_path_len: 0,
            key_path_len: 0,
        });
        pos += 1;
        let mut expect = Expect::ObjectKeyOrEnd;

        while pos < payload.len() {
            pos = skip_ws(payload, pos);
            let Some(&byte) = payload.get(pos) else {
                break;
            };
            match expect {
                Expect::ObjectKeyOrEnd => {
                    if byte == b'}' {
                        let Some(Container::Object { saved_path_len, .. }) = stack.pop() else {
                            return;
                        };
                        path.truncate(saved_path_len);
                        pos += 1;
                        expect = Expect::AfterValue;
                        continue;
                    }
                    let Some((next, start, end)) = scan_json_string(payload, pos) else {
                        return;
                    };
                    let Some(Container::Object { key_path_len, .. }) = stack.last_mut() else {
                        return;
                    };
                    *key_path_len = path.len();
                    push_path_segment(&mut path, &payload[start..end]);
                    pos = next;
                    expect = Expect::ObjectColon;
                }
                Expect::ObjectKey => {
                    let Some((next, start, end)) = scan_json_string(payload, pos) else {
                        return;
                    };
                    let Some(Container::Object { key_path_len, .. }) = stack.last_mut() else {
                        return;
                    };
                    *key_path_len = path.len();
                    push_path_segment(&mut path, &payload[start..end]);
                    pos = next;
                    expect = Expect::ObjectColon;
                }
                Expect::ObjectColon => {
                    if byte != b':' {
                        return;
                    }
                    pos += 1;
                    expect = Expect::Value;
                }
                Expect::ValueOrArrayEnd | Expect::Value => {
                    if matches!(expect, Expect::ValueOrArrayEnd) && byte == b']' {
                        let Some(Container::Array { saved_path_len }) = stack.pop() else {
                            return;
                        };
                        path.truncate(saved_path_len);
                        pos += 1;
                        expect = Expect::AfterValue;
                        continue;
                    }
                    match byte {
                        b'{' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return;
                            }
                            let saved = path.len();
                            stack.push(Container::Object {
                                saved_path_len: saved,
                                key_path_len: saved,
                            });
                            pos += 1;
                            expect = Expect::ObjectKeyOrEnd;
                        }
                        b'[' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return;
                            }
                            stack.push(Container::Array {
                                saved_path_len: path.len(),
                            });
                            pos += 1;
                            expect = Expect::ValueOrArrayEnd;
                        }
                        b'"' => {
                            let Some((next, start, end)) = scan_json_string(payload, pos) else {
                                return;
                            };
                            self.record_string(&path, payload, start, end, out);
                            pos = next;
                            expect = Expect::AfterValue;
                        }
                        b'-' | b'0'..=b'9' => {
                            let Some(next) = scan_json_number(payload, pos) else {
                                return;
                            };
                            self.record_number(&path, &payload[pos..next], out);
                            pos = next;
                            expect = Expect::AfterValue;
                        }
                        b't' => {
                            if !payload[pos..].starts_with(b"true") {
                                return;
                            }
                            pos += 4;
                            expect = Expect::AfterValue;
                        }
                        b'f' => {
                            if !payload[pos..].starts_with(b"false") {
                                return;
                            }
                            pos += 5;
                            expect = Expect::AfterValue;
                        }
                        b'n' => {
                            if !payload[pos..].starts_with(b"null") {
                                return;
                            }
                            pos += 4;
                            expect = Expect::AfterValue;
                        }
                        _ => return,
                    }
                }
                Expect::AfterValue => match stack.last() {
                    None => break,
                    Some(&Container::Object {
                        saved_path_len,
                        key_path_len,
                    }) => {
                        path.truncate(key_path_len);
                        if byte == b',' {
                            pos += 1;
                            expect = Expect::ObjectKey;
                        } else if byte == b'}' {
                            stack.pop();
                            path.truncate(saved_path_len);
                            pos += 1;
                            expect = Expect::AfterValue;
                        } else {
                            return;
                        }
                    }
                    Some(&Container::Array { saved_path_len }) => {
                        if byte == b',' {
                            pos += 1;
                            expect = Expect::Value;
                        } else if byte == b']' {
                            stack.pop();
                            path.truncate(saved_path_len);
                            pos += 1;
                            expect = Expect::AfterValue;
                        } else {
                            return;
                        }
                    }
                },
            }
        }
    }
}

pub fn validate_field_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_FIELD_PATH_LEN
        && !path.starts_with('.')
        && !path.ends_with('.')
        && !path.contains("..")
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
}

pub fn parse_file_hash_hex(text: &str) -> Option<FileHash> {
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    decode_hex_into(text, &mut bytes)?;
    Some(FileHash::from(bytes))
}

pub fn parse_dedup_hex(text: &str) -> Option<DedupKey> {
    if text.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    decode_hex_into(text, &mut bytes)?;
    Some(DedupKey::from(bytes))
}

fn decode_hex_into(text: &str, out: &mut [u8]) -> Option<()> {
    if text.len() != out.len() * 2 {
        return None;
    }
    let raw = text.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2])?;
        let lo = hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn push_path_segment(path: &mut String, key_bytes: &[u8]) {
    if !path.is_empty() {
        path.push('.');
    }
    if key_bytes.len() <= MAX_FIELD_PATH_LEN
        && !key_bytes.contains(&b'\\')
        && let Ok(segment) = std::str::from_utf8(key_bytes)
    {
        path.push_str(segment);
    } else {
        path.push('\u{0000}');
    }
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

fn scan_json_string(bytes: &[u8], start_quote: usize) -> Option<(usize, usize, usize)> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let inner_start = start_quote + 1;
    let mut pos = inner_start;
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'"' => return Some((pos + 1, inner_start, pos)),
            b'\\' => {
                let esc = *bytes.get(pos + 1)?;
                if esc == b'u' {
                    if pos + 6 > bytes.len() {
                        return None;
                    }
                    for &h in &bytes[pos + 2..pos + 6] {
                        hex_nibble(h)?;
                    }
                    pos += 6;
                } else {
                    pos += 2;
                }
            }
            0x00..=0x1f => return None,
            _ => pos += 1,
        }
    }
    None
}

fn scan_json_number(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    if bytes.get(pos) == Some(&b'-') {
        pos += 1;
    }
    match bytes.get(pos)? {
        b'0' => pos += 1,
        b'1'..=b'9' => {
            pos += 1;
            while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        if !bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
    }
    if matches!(bytes.get(pos), Some(b'e' | b'E')) {
        pos += 1;
        if matches!(bytes.get(pos), Some(b'+' | b'-')) {
            pos += 1;
        }
        if !bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
    }
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_nested_fields_arrays_escapes_and_hashes() {
        let hash_a = FileHash::of(b"img-a");
        let hash_b = FileHash::of(b"img-b");
        let payload = format!(
            r#"{{"author":{{"name":"Alice","id":42}},"body":"hello \"world\"","items":[{{"note":"nested"}}],"attachments":["{hash_a}","{hash_b}"],"ext_id":"dup-1"}}"#
        );
        let shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec![
                "body".to_owned(),
                "author.name".to_owned(),
                "items.note".to_owned(),
            ],
            Some("author.id".to_owned()),
            vec!["attachments".to_owned()],
            Some("ext_id".to_owned()),
        );
        let mut out = Extracted::default();
        shape.extract(payload.as_bytes(), &mut out);

        let texts: Vec<&str> = out
            .text_spans
            .iter()
            .map(|r| &payload[r.start..r.end])
            .collect();
        assert_eq!(texts, vec!["Alice", r#"hello \"world\""#, "nested"]);
        assert_eq!(out.sender, Some(42));
        assert_eq!(out.file_hashes, vec![hash_a, hash_b]);
        assert_eq!(out.dedup_key, Some(DedupKey::of(b"dup-1")));
    }

    #[test]
    fn rejects_deeply_nested_or_malformed_json_without_panicking() {
        let shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned()],
            Some("sender".to_owned()),
            Vec::new(),
            None,
        );
        let deep = format!(
            "{}{}",
            "{\"a\":".repeat(5_000),
            "1".to_owned() + &"}".repeat(5_000)
        );
        let mut out = Extracted::default();
        shape.extract(deep.as_bytes(), &mut out);
        assert!(out.text_spans.is_empty());

        for bad in [
            b"".as_slice(),
            b"plain text",
            b"{\"body\":\"unterminated",
            b"{123:4}",
        ] {
            out.clear();
            shape.extract(bad, &mut out);
        }
    }
}
