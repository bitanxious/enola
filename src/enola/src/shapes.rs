use std::borrow::Cow;

use kernel::{DedupKey, Extracted, FileHash, Kind, KindVersion, Shape};

const MAX_JSON_DEPTH: usize = 32;
const MAX_FIELD_PATH_LEN: usize = 128;
const ROLE_TEXT: u8 = 1 << 0;
const ROLE_SENDER: u8 = 1 << 1;
const ROLE_FILE_HASH: u8 = 1 << 2;
const ROLE_DEDUP: u8 = 1 << 3;
const DEAD_STATE: u16 = u16::MAX;
const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
const SWAR_LO_BITS: u64 = 0x0101_0101_0101_0101;
const SWAR_SPACE: u64 = 0x2020_2020_2020_2020;
const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;
const SWAR_BACKSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonShape {
    kind: KindVersion,
    dfa: PathDfa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathNode {
    role: u8,
    child_count: u16,
    child_start: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathEdge {
    key_start: u32,
    key_len: u16,
    target: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathDfa {
    nodes: Box<[PathNode]>,
    edges: Box<[PathEdge]>,
    key_arena: Box<[u8]>,
    has_any_roles: bool,
    has_file_hash_fields: bool,
}

#[derive(Default)]
struct TrieBuildNode {
    role: u8,
    children: Vec<(Vec<u8>, usize)>,
}

#[derive(Clone, Copy)]
struct StackFrame {
    is_array: bool,
    saved_state: u16,
}

#[derive(Clone, Copy)]
struct ScannedString {
    next: usize,
    start: usize,
    end: usize,
    is_ascii: bool,
    has_escape: bool,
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

impl PathDfa {
    fn build(
        text_fields: &[String],
        sender_field: Option<&str>,
        file_hash_fields: &[String],
        dedup_field: Option<&str>,
    ) -> Self {
        let mut builder = vec![TrieBuildNode::default()];
        let mut has_any_roles = false;
        let mut has_file_hash_fields = false;

        for path in text_fields {
            if insert_trie_path(&mut builder, path, ROLE_TEXT) {
                has_any_roles = true;
            }
        }
        if let Some(path) = sender_field
            && insert_trie_path(&mut builder, path, ROLE_SENDER)
        {
            has_any_roles = true;
        }
        for path in file_hash_fields {
            if insert_trie_path(&mut builder, path, ROLE_FILE_HASH) {
                has_any_roles = true;
                has_file_hash_fields = true;
            }
        }
        if let Some(path) = dedup_field
            && insert_trie_path(&mut builder, path, ROLE_DEDUP)
        {
            has_any_roles = true;
        }

        let mut nodes = Vec::with_capacity(builder.len());
        let mut edges = Vec::new();
        let mut key_arena = Vec::new();

        for mut bnode in builder {
            bnode.children.sort_by(|a, b| a.0.cmp(&b.0));
            let child_start = u32::try_from(edges.len()).unwrap_or(u32::MAX);
            let mut added = 0u16;
            for (key, target_idx) in bnode.children {
                let Ok(target) = u16::try_from(target_idx) else {
                    continue;
                };
                if target == DEAD_STATE {
                    continue;
                }
                let Ok(key_start) = u32::try_from(key_arena.len()) else {
                    continue;
                };
                let Ok(key_len) = u16::try_from(key.len()) else {
                    continue;
                };
                if added == u16::MAX {
                    break;
                }
                key_arena.extend_from_slice(&key);
                edges.push(PathEdge {
                    key_start,
                    key_len,
                    target,
                });
                added += 1;
            }
            nodes.push(PathNode {
                role: bnode.role,
                child_count: added,
                child_start,
            });
        }

        Self {
            nodes: nodes.into_boxed_slice(),
            edges: edges.into_boxed_slice(),
            key_arena: key_arena.into_boxed_slice(),
            has_any_roles,
            has_file_hash_fields,
        }
    }

    #[inline]
    fn role(&self, state: u16) -> u8 {
        if state == DEAD_STATE {
            return 0;
        }
        self.nodes
            .get(usize::from(state))
            .map_or(0, |node| node.role)
    }

    #[inline]
    fn step(&self, state: u16, key: &[u8]) -> u16 {
        if state == DEAD_STATE {
            return DEAD_STATE;
        }
        let Some(node) = self.nodes.get(usize::from(state)) else {
            return DEAD_STATE;
        };
        let start = node.child_start as usize;
        let count = usize::from(node.child_count);
        let Some(edges) = self.edges.get(start..start + count) else {
            return DEAD_STATE;
        };
        if count <= 16 {
            for edge in edges {
                let kstart = edge.key_start as usize;
                let kend = kstart + usize::from(edge.key_len);
                if self.key_arena.get(kstart..kend) == Some(key) {
                    return edge.target;
                }
            }
            return DEAD_STATE;
        }
        edges
            .binary_search_by(|edge| {
                let kstart = edge.key_start as usize;
                let kend = kstart + usize::from(edge.key_len);
                let edge_key = self.key_arena.get(kstart..kend).unwrap_or(&[]);
                edge_key.cmp(key)
            })
            .ok()
            .map_or(DEAD_STATE, |idx| edges[idx].target)
    }
}

impl JsonShape {
    #[allow(clippy::needless_pass_by_value)]
    pub fn new(
        kind: &Kind,
        version: u16,
        text_fields: Vec<String>,
        sender_field: Option<String>,
        file_hash_fields: Vec<String>,
        dedup_field: Option<String>,
    ) -> Self {
        let dfa = PathDfa::build(
            &text_fields,
            sender_field.as_deref(),
            &file_hash_fields,
            dedup_field.as_deref(),
        );
        Self {
            kind: KindVersion {
                kind: Cow::Owned(kind.as_ref().to_owned()),
                version,
            },
            dfa,
        }
    }

    fn record_string(
        &self,
        state: u16,
        payload: &[u8],
        scanned: ScannedString,
        out: &mut Extracted,
    ) {
        let role = self.dfa.role(state);
        if role == 0 {
            return;
        }
        let Some(slice) = payload.get(scanned.start..scanned.end) else {
            return;
        };
        if !scanned.is_ascii && std::str::from_utf8(slice).is_err() {
            return;
        }
        if scanned.start < scanned.end && (role & ROLE_TEXT) != 0 {
            out.text_spans.push(scanned.start..scanned.end);
        }
        if (role & ROLE_SENDER) != 0
            && out.sender.is_none()
            && scanned.is_ascii
            && let Some(parsed) = parse_i64_ascii(slice)
        {
            out.sender = Some(parsed);
        }
        if (role & ROLE_FILE_HASH) != 0
            && scanned.is_ascii
            && let Some(hash) = parse_file_hash_hex_bytes(slice)
        {
            out.file_hashes.push(hash);
        }
        if (role & ROLE_DEDUP) != 0 && out.dedup_key.is_none() {
            let dedup = if scanned.is_ascii {
                parse_dedup_hex_bytes(slice).unwrap_or_else(|| DedupKey::of(slice))
            } else {
                DedupKey::of(slice)
            };
            out.dedup_key = Some(dedup);
        }
    }

    fn record_number(&self, state: u16, slice: &[u8], out: &mut Extracted) {
        let role = self.dfa.role(state);
        if (role & (ROLE_SENDER | ROLE_DEDUP)) == 0 {
            return;
        }
        if (role & ROLE_SENDER) != 0
            && out.sender.is_none()
            && let Some(parsed) = parse_i64_ascii(slice)
        {
            out.sender = Some(parsed);
        }
        if (role & ROLE_DEDUP) != 0 && out.dedup_key.is_none() {
            out.dedup_key = Some(DedupKey::of(slice));
        }
    }
}

impl Shape for JsonShape {
    fn kind(&self) -> KindVersion {
        self.kind.clone()
    }

    fn has_file_hash_fields(&self) -> bool {
        self.dfa.has_file_hash_fields
    }

    #[allow(clippy::too_many_lines)]
    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if !self.dfa.has_any_roles {
            return;
        }
        let mut pos = skip_ws(payload, 0);
        if payload.get(pos) != Some(&b'{') {
            return;
        }
        let mut stack = [StackFrame {
            is_array: false,
            saved_state: 0,
        }; MAX_JSON_DEPTH];
        let mut depth = 1usize;
        let mut cur_state = 0u16;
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
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        cur_state = stack[depth - 1].saved_state;
                        pos += 1;
                        expect = Expect::AfterValue;
                        continue;
                    }
                    let Some(scanned) = scan_json_string(payload, pos) else {
                        return;
                    };
                    let parent_state = stack[depth - 1].saved_state;
                    cur_state = if scanned.has_escape || parent_state == DEAD_STATE {
                        DEAD_STATE
                    } else {
                        self.dfa
                            .step(parent_state, &payload[scanned.start..scanned.end])
                    };
                    pos = scanned.next;
                    expect = Expect::ObjectColon;
                }
                Expect::ObjectKey => {
                    let Some(scanned) = scan_json_string(payload, pos) else {
                        return;
                    };
                    let parent_state = stack[depth - 1].saved_state;
                    cur_state = if scanned.has_escape || parent_state == DEAD_STATE {
                        DEAD_STATE
                    } else {
                        self.dfa
                            .step(parent_state, &payload[scanned.start..scanned.end])
                    };
                    pos = scanned.next;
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
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        cur_state = stack[depth - 1].saved_state;
                        pos += 1;
                        expect = Expect::AfterValue;
                        continue;
                    }
                    match byte {
                        b'{' => {
                            if depth >= MAX_JSON_DEPTH {
                                return;
                            }
                            stack[depth] = StackFrame {
                                is_array: false,
                                saved_state: cur_state,
                            };
                            depth += 1;
                            pos += 1;
                            expect = Expect::ObjectKeyOrEnd;
                        }
                        b'[' => {
                            if depth >= MAX_JSON_DEPTH {
                                return;
                            }
                            stack[depth] = StackFrame {
                                is_array: true,
                                saved_state: cur_state,
                            };
                            depth += 1;
                            pos += 1;
                            expect = Expect::ValueOrArrayEnd;
                        }
                        b'"' => {
                            let Some(scanned) = scan_json_string(payload, pos) else {
                                return;
                            };
                            self.record_string(cur_state, payload, scanned, out);
                            pos = scanned.next;
                            expect = Expect::AfterValue;
                        }
                        b'-' | b'0'..=b'9' => {
                            let Some(next) = scan_json_number(payload, pos) else {
                                return;
                            };
                            self.record_number(cur_state, &payload[pos..next], out);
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
                Expect::AfterValue => {
                    if depth == 0 {
                        break;
                    }
                    let top = stack[depth - 1];
                    if top.is_array {
                        if byte == b',' {
                            cur_state = top.saved_state;
                            pos += 1;
                            expect = Expect::Value;
                        } else if byte == b']' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            cur_state = stack[depth - 1].saved_state;
                            pos += 1;
                            expect = Expect::AfterValue;
                        } else {
                            return;
                        }
                    } else if byte == b',' {
                        cur_state = top.saved_state;
                        pos += 1;
                        expect = Expect::ObjectKey;
                    } else if byte == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        cur_state = stack[depth - 1].saved_state;
                        pos += 1;
                        expect = Expect::AfterValue;
                    } else {
                        return;
                    }
                }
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
    parse_file_hash_hex_bytes(text.as_bytes())
}

pub fn parse_dedup_hex(text: &str) -> Option<DedupKey> {
    parse_dedup_hex_bytes(text.as_bytes())
}

fn parse_file_hash_hex_bytes(raw: &[u8]) -> Option<FileHash> {
    if raw.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    decode_hex_bytes_into(raw, &mut bytes)?;
    Some(FileHash::from(bytes))
}

fn parse_dedup_hex_bytes(raw: &[u8]) -> Option<DedupKey> {
    if raw.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    decode_hex_bytes_into(raw, &mut bytes)?;
    Some(DedupKey::from(bytes))
}

fn decode_hex_bytes_into(raw: &[u8], out: &mut [u8]) -> Option<()> {
    if raw.len() != out.len() * 2 {
        return None;
    }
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

fn insert_trie_path(builder: &mut Vec<TrieBuildNode>, path: &str, role: u8) -> bool {
    let mut cur = 0usize;
    for seg in path.split('.') {
        let seg_bytes = seg.as_bytes();
        let existing = builder[cur]
            .children
            .iter()
            .find(|(k, _)| k.as_slice() == seg_bytes)
            .map(|(_, idx)| *idx);
        cur = if let Some(next_idx) = existing {
            next_idx
        } else {
            if builder.len() >= usize::from(DEAD_STATE) {
                return false;
            }
            let next_idx = builder.len();
            builder.push(TrieBuildNode::default());
            builder[cur].children.push((seg_bytes.to_vec(), next_idx));
            next_idx
        };
    }
    builder[cur].role |= role;
    true
}

fn parse_i64_ascii(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let (neg, digits) = match bytes[0] {
        b'-' => (true, &bytes[1..]),
        b'+' => (false, &bytes[1..]),
        _ => (false, bytes),
    };
    if digits.is_empty() {
        return None;
    }
    let limit = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    let mut acc = 0u64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if acc > limit {
            return None;
        }
    }
    if neg {
        if acc == limit {
            Some(i64::MIN)
        } else {
            Some(-i64::try_from(acc).ok()?)
        }
    } else {
        i64::try_from(acc).ok()
    }
}

#[inline]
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

#[inline]
const fn swar_has_byte(word: u64, splat: u64) -> u64 {
    let x = word ^ splat;
    x.wrapping_sub(SWAR_LO_BITS) & !x & SWAR_HI_BITS
}

#[inline]
const fn swar_has_ctrl(word: u64) -> u64 {
    word.wrapping_sub(SWAR_SPACE) & !word & SWAR_HI_BITS
}

fn parse_hex_u16(bytes: &[u8], start: usize) -> Option<u16> {
    let slice = bytes.get(start..start + 4)?;
    let d0 = u16::from(hex_nibble(slice[0])?);
    let d1 = u16::from(hex_nibble(slice[1])?);
    let d2 = u16::from(hex_nibble(slice[2])?);
    let d3 = u16::from(hex_nibble(slice[3])?);
    Some((d0 << 12) | (d1 << 8) | (d2 << 4) | d3)
}

fn scan_json_escape(bytes: &[u8], backslash_pos: usize) -> Option<usize> {
    let esc = *bytes.get(backslash_pos + 1)?;
    match esc {
        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Some(backslash_pos + 2),
        b'u' => {
            let unit = parse_hex_u16(bytes, backslash_pos + 2)?;
            if (0xd800..=0xdbff).contains(&unit) {
                if bytes.get(backslash_pos + 6..backslash_pos + 8) != Some(b"\\u") {
                    return None;
                }
                let low = parse_hex_u16(bytes, backslash_pos + 8)?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return None;
                }
                Some(backslash_pos + 12)
            } else if (0xdc00..=0xdfff).contains(&unit) {
                None
            } else {
                Some(backslash_pos + 6)
            }
        }
        _ => None,
    }
}

fn scan_json_string(bytes: &[u8], start_quote: usize) -> Option<ScannedString> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let inner_start = start_quote + 1;
    let mut pos = inner_start;
    let mut is_ascii = true;
    let mut has_escape = false;

    while pos + 8 <= bytes.len() {
        let chunk: [u8; 8] = bytes[pos..pos + 8].try_into().ok()?;
        let word = u64::from_le_bytes(chunk);
        let ctrl = swar_has_ctrl(word);
        let quote = swar_has_byte(word, SWAR_QUOTE);
        let backslash = swar_has_byte(word, SWAR_BACKSLASH);
        let non_ascii = if is_ascii { word & SWAR_HI_BITS } else { 0 };
        let mask = non_ascii | ctrl | quote | backslash;
        if mask == 0 {
            pos += 8;
            continue;
        }
        pos += (mask.trailing_zeros() as usize) >> 3;
        match bytes[pos] {
            b'"' => {
                return Some(ScannedString {
                    next: pos + 1,
                    start: inner_start,
                    end: pos,
                    is_ascii,
                    has_escape,
                });
            }
            b'\\' => {
                has_escape = true;
                pos = scan_json_escape(bytes, pos)?;
            }
            0x00..=0x1f => return None,
            0x80..=0xff => {
                is_ascii = false;
                pos += 1;
            }
            _ => pos += 1,
        }
    }

    while let Some(&b) = bytes.get(pos) {
        match b {
            b'"' => {
                return Some(ScannedString {
                    next: pos + 1,
                    start: inner_start,
                    end: pos,
                    is_ascii,
                    has_escape,
                });
            }
            b'\\' => {
                has_escape = true;
                pos = scan_json_escape(bytes, pos)?;
            }
            0x00..=0x1f => return None,
            0x80..=0xff => {
                is_ascii = false;
                pos += 1;
            }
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    struct OracleSpec<'a> {
        text_fields: &'a [&'a str],
        sender_field: Option<&'a str>,
        file_hash_fields: &'a [&'a str],
        dedup_field: Option<&'a str>,
    }

    #[derive(Default)]
    struct OracleOut {
        texts: Vec<String>,
        sender: Option<i64>,
        hashes: Vec<FileHash>,
        dedup: Option<DedupKey>,
    }

    fn walk_oracle(
        val: &serde_json::Value,
        path: &str,
        spec: &OracleSpec<'_>,
        out: &mut OracleOut,
    ) {
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    let next = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk_oracle(v, &next, spec, out);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    walk_oracle(item, path, spec, out);
                }
            }
            serde_json::Value::String(s) => {
                if !s.is_empty() && spec.text_fields.contains(&path) {
                    out.texts.push(s.clone());
                }
                if out.sender.is_none()
                    && spec.sender_field == Some(path)
                    && let Ok(n) = s.parse::<i64>()
                {
                    out.sender = Some(n);
                }
                if spec.file_hash_fields.contains(&path)
                    && let Some(h) = parse_file_hash_hex(s)
                {
                    out.hashes.push(h);
                }
                if out.dedup.is_none() && spec.dedup_field == Some(path) {
                    out.dedup =
                        Some(parse_dedup_hex(s).unwrap_or_else(|| DedupKey::of(s.as_bytes())));
                }
            }
            serde_json::Value::Number(num) => {
                let s = num.to_string();
                if out.sender.is_none()
                    && spec.sender_field == Some(path)
                    && let Ok(n) = s.parse::<i64>()
                {
                    out.sender = Some(n);
                }
                if out.dedup.is_none() && spec.dedup_field == Some(path) {
                    out.dedup = Some(DedupKey::of(s.as_bytes()));
                }
            }
            _ => {}
        }
    }

    fn extract_via_serde_oracle(payload: &[u8], spec: &OracleSpec<'_>) -> OracleOut {
        let mut out = OracleOut::default();
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload)
            && value.is_object()
        {
            walk_oracle(&value, "", spec, &mut out);
        }
        out
    }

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
        assert!(shape.has_file_hash_fields());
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
        assert!(!shape.has_file_hash_fields());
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
            b"{\"body\":\"bad\\escape\"}",
            b"{\"body\":\"lone\\uD83D\"}",
            b"{\"body\":\"low\\uDE00\"}",
            b"{\"body\":\"bad_pair\\uD83D\\u0041\"}",
            b"{\"body\":\"raw\x01ctrl\"}",
        ] {
            out.clear();
            shape.extract(bad, &mut out);
            assert!(out.text_spans.is_empty());
        }
    }

    #[test]
    fn dfa_swar_matches_serde_json_across_surrogates_unicode_boundaries_and_bounds() {
        let hash_a = FileHash::of(b"alpha");
        let hash_b = FileHash::of(b"beta");
        let dedup_hex = DedupKey::of(b"exact-dedup-id");
        let long_ascii = "abcdefgh0123456789_".repeat(16);
        let long_utf8 = format!(
            "prefix-12345678-привет-世界-🚀🎉-{}",
            "trailing_ascii_block_".repeat(8)
        );

        let cases = [
            format!(
                r#"  {{ "meta": {{ "skip": [true, false, null, -1.25e+3] }}, "author": {{ "name": "{long_ascii}", "id": -9223372036854775808 }}, "body": "emoji \uD83D\uDE00 and \"quotes\" \\ slashes", "items": [ {{}}, {{ "note": "{long_utf8}" }}, {{ "note": "" }} ], "attachments": [["{hash_a}"], "{hash_b}"], "ext_id": "{dedup_hex}" }}  "#
            ),
            format!(
                r#"{{"author":{{"id":"9223372036854775807","name":"Bob"}},"body":"short","items":[{{"note":"n1"}},{{"note":"n2"}}],"attachments":["not-a-hash","{hash_a}"],"ext_id":"plain-key"}}"#
            ),
            r#"{"author":{"id":0,"name":"A"},"body":"line1\nline2\t\r\/\\b","items":[],"attachments":[],"ext_id":12345}"#.to_owned(),
            r#"{"escaped\"key":"ignored","body":"kept","author":{"id":-42,"name":"Unicode \u0041\u03A3"}}"#.to_owned(),
        ];

        let text_fields = ["body", "author.name", "items.note"];
        let shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            text_fields.iter().map(|s| (*s).to_owned()).collect(),
            Some("author.id".to_owned()),
            vec!["attachments".to_owned()],
            Some("ext_id".to_owned()),
        );

        let spec = OracleSpec {
            text_fields: &text_fields,
            sender_field: Some("author.id"),
            file_hash_fields: &["attachments"],
            dedup_field: Some("ext_id"),
        };

        for case in &cases {
            let mut extracted = Extracted::default();
            shape.extract(case.as_bytes(), &mut extracted);
            let oracle = extract_via_serde_oracle(case.as_bytes(), &spec);

            let unescaped_texts: Vec<String> = extracted
                .text_spans
                .iter()
                .map(|r| {
                    let quoted = format!("\"{}\"", &case[r.start..r.end]);
                    serde_json::from_str::<String>(&quoted).unwrap()
                })
                .collect();
            let mut sorted_got = unescaped_texts.clone();
            sorted_got.sort();
            let mut sorted_oracle = oracle.texts;
            sorted_oracle.sort();
            assert_eq!(sorted_got, sorted_oracle);
            assert_eq!(extracted.sender, oracle.sender);
            assert_eq!(extracted.file_hashes, oracle.hashes);
            assert_eq!(extracted.dedup_key, oracle.dedup);
        }
    }

    #[test]
    fn handles_duplicate_keys_invalid_utf8_and_overlapping_roles() {
        let shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["id".to_owned(), "body".to_owned()],
            Some("id".to_owned()),
            Vec::new(),
            Some("id".to_owned()),
        );
        let dup_json = br#"{"id":101,"id":202,"body":"first","body":"second"}"#;
        let mut out = Extracted::default();
        shape.extract(dup_json, &mut out);
        assert_eq!(out.sender, Some(101));
        assert_eq!(out.dedup_key, Some(DedupKey::of(b"101")));
        let texts: Vec<&str> = out
            .text_spans
            .iter()
            .map(|r| std::str::from_utf8(&dup_json[r.start..r.end]).unwrap())
            .collect();
        assert_eq!(texts, vec!["first", "second"]);

        let mut bad_utf8 = br#"{"ignored":""#.to_vec();
        bad_utf8.extend_from_slice(&[0xff, 0xfe, 0x80]);
        bad_utf8.extend_from_slice(br#"","body":""#);
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        bad_utf8.extend_from_slice(br#"","body":"clean-after-bad-utf8"}"#);
        out.clear();
        shape.extract(&bad_utf8, &mut out);
        let clean_texts: Vec<&str> = out
            .text_spans
            .iter()
            .map(|r| std::str::from_utf8(&bad_utf8[r.start..r.end]).unwrap())
            .collect();
        assert_eq!(clean_texts, vec!["clean-after-bad-utf8"]);

        let exact_depth = format!(
            "{}{{\"body\":\"ok\"}}{}",
            "{\"x\":".repeat(MAX_JSON_DEPTH - 1),
            "}".repeat(MAX_JSON_DEPTH - 1)
        );
        let deep_path = format!("{}body", "x.".repeat(MAX_JSON_DEPTH - 1));
        let deep_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec![deep_path],
            None,
            Vec::new(),
            None,
        );
        out.clear();
        deep_shape.extract(exact_depth.as_bytes(), &mut out);
        assert_eq!(out.text_spans.len(), 1);
    }

    #[test]
    fn swar_lane_offsets_large_fanout_and_all_prefix_truncations() {
        let many_fields: Vec<String> = (0..24).map(|i| format!("field_{i:02}")).collect();
        let wide_shape = JsonShape::new(
            &Kind::try_from("wide").unwrap(),
            1,
            many_fields,
            Some("field_19".to_owned()),
            Vec::new(),
            None,
        );
        let wide_payload = br#"{"field_00":"zero","field_12":"mid","field_19":"987654321","field_23":"last","field_99":"miss"}"#;
        let mut out = Extracted::default();
        wide_shape.extract(wide_payload, &mut out);
        let got: Vec<&str> = out
            .text_spans
            .iter()
            .map(|r| std::str::from_utf8(&wide_payload[r.start..r.end]).unwrap())
            .collect();
        assert_eq!(got, vec!["zero", "mid", "987654321", "last"]);
        assert_eq!(out.sender, Some(987_654_321));

        let body_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned()],
            None,
            Vec::new(),
            None,
        );
        for pad in 0..16usize {
            let prefix = "a".repeat(pad);
            let ok_quote = format!(r#"{{"body":"{prefix}end"}}"#);
            out.clear();
            body_shape.extract(ok_quote.as_bytes(), &mut out);
            assert_eq!(out.text_spans.len(), 1);
            assert_eq!(&ok_quote[out.text_spans[0].clone()], format!("{prefix}end"));

            let ok_surrogate = format!(r#"{{"body":"{prefix}\uD83D\uDE00tail"}}"#);
            out.clear();
            body_shape.extract(ok_surrogate.as_bytes(), &mut out);
            assert_eq!(out.text_spans.len(), 1);

            let ok_utf8 = format!(r#"{{"body":"{prefix}é_after_utf8_0123456789"}}"#);
            out.clear();
            body_shape.extract(ok_utf8.as_bytes(), &mut out);
            assert_eq!(out.text_spans.len(), 1);

            let mut bad_ctrl = format!(r#"{{"body":"{prefix}"#).into_bytes();
            bad_ctrl.push(0x07);
            bad_ctrl.extend_from_slice(br#"tail"}"#);
            out.clear();
            body_shape.extract(&bad_ctrl, &mut out);
            assert!(out.text_spans.is_empty());
        }

        let complex = "\t\r\n { \"a\" : [ { \"b\" : \"hello \\\"world\\\" \\uD83D\\uDE00\" } , 123 , true , false , null ] , \"body\" : \"done\" } ";
        for cut in 0..=complex.len() {
            out.clear();
            body_shape.extract(&complex.as_bytes()[..cut], &mut out);
        }
    }
}
