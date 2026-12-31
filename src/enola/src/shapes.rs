use std::borrow::Cow;

use kernel::{DedupKey, Extracted, FileHash, Kind, KindVersion, Shape};

use crate::http::{decode_hex_bytes_into, hex_nibble};

const MAX_JSON_DEPTH: usize = 32;
const MAX_COMPACT_JSON_DEPTH: usize = 128;
const MAX_FIELD_PATH_LEN: usize = 128;
const ROLE_TEXT: u8 = 1 << 0;
const ROLE_SENDER: u8 = 1 << 1;
const ROLE_FILE_HASH: u8 = 1 << 2;
const ROLE_DEDUP: u8 = 1 << 3;
const DEAD_STATE: u16 = u16::MAX;
const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
const SWAR_LO_BITS: u64 = 0x0101_0101_0101_0101;
const SWAR_SPACE: u64 = 0x2020_2020_2020_2020;
const SWAR_LBRACE: u64 = 0x7b7b_7b7b_7b7b_7b7b;
const SWAR_RBRACE: u64 = 0x7d7d_7d7d_7d7d_7d7d;
const SWAR_LBRACKET: u64 = 0x5b5b_5b5b_5b5b_5b5b;
const SWAR_RBRACKET: u64 = 0x5d5d_5d5d_5d5d_5d5d;
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;
pub(crate) const SWAR_BACKSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonShape {
    kind: KindVersion,
    dfa: PathDfa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathNode {
    role: u8,
    subtree_roles: u8,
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
    single_sender_path: bool,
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
pub(crate) struct ScannedString {
    pub(crate) next: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) is_ascii: bool,
    pub(crate) has_escape: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompactContainer {
    Object,
    Array,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    ValueOrArrayEnd,
    ObjectKey,
    ObjectKeyOrEnd,
    ObjectColon,
    AfterValue,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderValueStep {
    Continue,
    Found(i64),
    Abort,
}

struct SenderParseState {
    stack: [StackFrame; MAX_JSON_DEPTH],
    depth: usize,
    cur_state: u16,
    pos: usize,
    expect: Expect,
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
                subtree_roles: bnode.role,
                child_count: added,
                child_start,
            });
        }

        for idx in (0..nodes.len()).rev() {
            let mut mask = nodes[idx].role;
            let start = nodes[idx].child_start as usize;
            let count = usize::from(nodes[idx].child_count);
            if let Some(node_edges) = edges.get(start..start + count) {
                for edge in node_edges {
                    if let Some(child) = nodes.get(usize::from(edge.target)) {
                        mask |= child.subtree_roles;
                    }
                }
            }
            nodes[idx].subtree_roles = mask;
        }

        let sender_targets = nodes
            .iter()
            .filter(|node| (node.role & ROLE_SENDER) != 0)
            .count();

        Self {
            nodes: nodes.into_boxed_slice(),
            edges: edges.into_boxed_slice(),
            key_arena: key_arena.into_boxed_slice(),
            has_any_roles,
            has_file_hash_fields,
            single_sender_path: sender_targets <= 1,
        }
    }

    #[inline]
    fn root_subtree_roles(&self) -> u8 {
        self.nodes.first().map_or(0, |node| node.subtree_roles)
    }

    #[inline]
    fn subtree_roles(&self, state: u16) -> u8 {
        if state == DEAD_STATE {
            return 0;
        }
        self.nodes
            .get(usize::from(state))
            .map_or(0, |node| node.subtree_roles)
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
    fn step_sender(&self, state: u16, key: &[u8]) -> u16 {
        let next = self.step(state, key);
        if (self.subtree_roles(next) & ROLE_SENDER) == 0 {
            DEAD_STATE
        } else {
            next
        }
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

    fn step_sender_value(
        &self,
        payload: &[u8],
        byte: u8,
        st: &mut SenderParseState,
    ) -> SenderValueStep {
        match byte {
            b'{' => {
                if st.cur_state == DEAD_STATE || (self.dfa.role(st.cur_state) & ROLE_SENDER) != 0 {
                    let Some(next) = skip_dead_container(payload, st.pos, st.depth) else {
                        return SenderValueStep::Abort;
                    };
                    st.pos = next;
                    st.expect = Expect::AfterValue;
                    return SenderValueStep::Continue;
                }
                if st.depth >= MAX_JSON_DEPTH {
                    return SenderValueStep::Abort;
                }
                st.stack[st.depth] = StackFrame {
                    is_array: false,
                    saved_state: st.cur_state,
                };
                st.depth += 1;
                st.pos += 1;
                st.expect = Expect::ObjectKeyOrEnd;
                SenderValueStep::Continue
            }
            b'[' => {
                if st.cur_state == DEAD_STATE {
                    let Some(next) = skip_dead_container(payload, st.pos, st.depth) else {
                        return SenderValueStep::Abort;
                    };
                    st.pos = next;
                    st.expect = Expect::AfterValue;
                    return SenderValueStep::Continue;
                }
                if st.depth >= MAX_JSON_DEPTH {
                    return SenderValueStep::Abort;
                }
                st.stack[st.depth] = StackFrame {
                    is_array: true,
                    saved_state: st.cur_state,
                };
                st.depth += 1;
                st.pos += 1;
                st.expect = Expect::ValueOrArrayEnd;
                SenderValueStep::Continue
            }
            b'"' => {
                let Some(scanned) = scan_json_string(payload, st.pos) else {
                    return SenderValueStep::Abort;
                };
                if (self.dfa.role(st.cur_state) & ROLE_SENDER) != 0
                    && scanned.is_ascii
                    && let Some(slice) = payload.get(scanned.start..scanned.end)
                    && let Some(parsed) = parse_i64_ascii(slice)
                {
                    return SenderValueStep::Found(parsed);
                }
                st.pos = scanned.next;
                st.expect = Expect::AfterValue;
                SenderValueStep::Continue
            }
            b'-' | b'0'..=b'9' => {
                let Some(next) = scan_json_number(payload, st.pos) else {
                    return SenderValueStep::Abort;
                };
                if (self.dfa.role(st.cur_state) & ROLE_SENDER) != 0
                    && let Some(parsed) = parse_i64_ascii(&payload[st.pos..next])
                {
                    return SenderValueStep::Found(parsed);
                }
                st.pos = next;
                st.expect = Expect::AfterValue;
                SenderValueStep::Continue
            }
            b't' | b'f' | b'n' => {
                let Some(next) = skip_json_literal(payload, st.pos, byte) else {
                    return SenderValueStep::Abort;
                };
                st.pos = next;
                st.expect = Expect::AfterValue;
                SenderValueStep::Continue
            }
            _ => SenderValueStep::Abort,
        }
    }

    fn extract_single_sender(&self, payload: &[u8]) -> Option<i64> {
        let start = skip_ws(payload, 0);
        if payload.get(start) != Some(&b'{') {
            return None;
        }
        let mut st = SenderParseState {
            stack: [StackFrame {
                is_array: false,
                saved_state: 0,
            }; MAX_JSON_DEPTH],
            depth: 1,
            cur_state: 0,
            pos: start + 1,
            expect: Expect::ObjectKeyOrEnd,
        };

        while st.pos < payload.len() {
            st.pos = skip_ws(payload, st.pos);
            let Some(&byte) = payload.get(st.pos) else {
                break;
            };
            match st.expect {
                Expect::ObjectKeyOrEnd | Expect::ObjectKey => {
                    if matches!(st.expect, Expect::ObjectKeyOrEnd) && byte == b'}' {
                        if pop_json_frame(&st.stack, &mut st.depth, &mut st.cur_state) {
                            break;
                        }
                        st.pos += 1;
                        st.expect = Expect::AfterValue;
                        continue;
                    }
                    let scanned = scan_json_string(payload, st.pos)?;
                    let parent_state = st.stack[st.depth - 1].saved_state;
                    st.cur_state = if scanned.has_escape || parent_state == DEAD_STATE {
                        DEAD_STATE
                    } else {
                        self.dfa
                            .step_sender(parent_state, &payload[scanned.start..scanned.end])
                    };
                    st.pos = scanned.next;
                    st.expect = Expect::ObjectColon;
                }
                Expect::ObjectColon => {
                    if byte != b':' {
                        return None;
                    }
                    st.pos += 1;
                    st.expect = Expect::Value;
                }
                Expect::ValueOrArrayEnd | Expect::Value => {
                    if matches!(st.expect, Expect::ValueOrArrayEnd) && byte == b']' {
                        if pop_json_frame(&st.stack, &mut st.depth, &mut st.cur_state) {
                            break;
                        }
                        st.pos += 1;
                        st.expect = Expect::AfterValue;
                        continue;
                    }
                    match self.step_sender_value(payload, byte, &mut st) {
                        SenderValueStep::Continue => {}
                        SenderValueStep::Found(sender) => return Some(sender),
                        SenderValueStep::Abort => return None,
                    }
                }
                Expect::AfterValue => {
                    if step_after_value(
                        byte,
                        &st.stack,
                        &mut st.depth,
                        &mut st.cur_state,
                        &mut st.expect,
                    )? {
                        break;
                    }
                    st.pos += 1;
                }
            }
        }
        None
    }
}

impl Shape for JsonShape {
    fn kind(&self) -> KindVersion {
        self.kind.clone()
    }

    fn has_file_hash_fields(&self) -> bool {
        self.dfa.has_file_hash_fields
    }

    fn has_sender_extractor(&self) -> bool {
        (self.dfa.root_subtree_roles() & ROLE_SENDER) != 0
    }

    fn extract_sender(&self, payload: &[u8]) -> Option<i64> {
        if !self.has_sender_extractor() {
            return None;
        }
        if !self.dfa.single_sender_path {
            let mut extracted = Extracted::default();
            self.extract(payload, &mut extracted);
            return extracted.sender;
        }
        self.extract_single_sender(payload)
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
                            if cur_state == DEAD_STATE {
                                let Some(next) = skip_dead_container(payload, pos, depth) else {
                                    return;
                                };
                                pos = next;
                                expect = Expect::AfterValue;
                                continue;
                            }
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
                            if cur_state == DEAD_STATE {
                                let Some(next) = skip_dead_container(payload, pos, depth) else {
                                    return;
                                };
                                pos = next;
                                expect = Expect::AfterValue;
                                continue;
                            }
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
fn pop_json_frame(
    stack: &[StackFrame; MAX_JSON_DEPTH],
    depth: &mut usize,
    cur_state: &mut u16,
) -> bool {
    *depth -= 1;
    if *depth == 0 {
        return true;
    }
    *cur_state = stack[*depth - 1].saved_state;
    false
}

#[inline]
fn skip_json_literal(payload: &[u8], pos: usize, byte: u8) -> Option<usize> {
    match byte {
        b't' => payload[pos..].starts_with(b"true").then_some(pos + 4),
        b'f' => payload[pos..].starts_with(b"false").then_some(pos + 5),
        b'n' => payload[pos..].starts_with(b"null").then_some(pos + 4),
        _ => None,
    }
}

#[inline]
fn step_after_value(
    byte: u8,
    stack: &[StackFrame; MAX_JSON_DEPTH],
    depth: &mut usize,
    cur_state: &mut u16,
    expect: &mut Expect,
) -> Option<bool> {
    if *depth == 0 {
        return Some(true);
    }
    let top = stack[*depth - 1];
    if top.is_array {
        if byte == b',' {
            *cur_state = top.saved_state;
            *expect = Expect::Value;
            Some(false)
        } else if byte == b']' {
            *expect = Expect::AfterValue;
            Some(pop_json_frame(stack, depth, cur_state))
        } else {
            None
        }
    } else if byte == b',' {
        *cur_state = top.saved_state;
        *expect = Expect::ObjectKey;
        Some(false)
    } else if byte == b'}' {
        *expect = Expect::AfterValue;
        Some(pop_json_frame(stack, depth, cur_state))
    } else {
        None
    }
}

#[inline]
pub(crate) fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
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
pub(crate) const fn swar_has_byte(word: u64, splat: u64) -> u64 {
    let x = word ^ splat;
    x.wrapping_sub(SWAR_LO_BITS) & !x & SWAR_HI_BITS
}

#[inline]
pub(crate) const fn swar_has_ctrl(word: u64) -> u64 {
    word.wrapping_sub(SWAR_SPACE) & !word & SWAR_HI_BITS
}

fn skip_dead_container(payload: &[u8], start: usize, base_depth: usize) -> Option<usize> {
    if base_depth >= MAX_JSON_DEPTH {
        return None;
    }
    let first_is_array = match *payload.get(start)? {
        b'{' => false,
        b'[' => true,
        _ => return None,
    };
    let mut stack = [false; MAX_JSON_DEPTH];
    stack[0] = first_is_array;
    let mut local_depth = 1usize;
    let mut pos = start + 1;

    while pos < payload.len() {
        while pos + 8 <= payload.len() {
            let Ok(chunk): Result<[u8; 8], _> = payload[pos..pos + 8].try_into() else {
                break;
            };
            let word = u64::from_le_bytes(chunk);
            let mask = swar_has_byte(word, SWAR_QUOTE)
                | swar_has_byte(word, SWAR_LBRACE)
                | swar_has_byte(word, SWAR_RBRACE)
                | swar_has_byte(word, SWAR_LBRACKET)
                | swar_has_byte(word, SWAR_RBRACKET);
            if mask == 0 {
                pos += 8;
                continue;
            }
            pos += (mask.trailing_zeros() as usize) >> 3;
            break;
        }
        let &b = payload.get(pos)?;
        match b {
            b'"' => {
                let scanned = scan_json_string(payload, pos)?;
                pos = scanned.next;
            }
            b'{' => {
                if base_depth + local_depth >= MAX_JSON_DEPTH {
                    return None;
                }
                stack[local_depth] = false;
                local_depth += 1;
                pos += 1;
            }
            b'[' => {
                if base_depth + local_depth >= MAX_JSON_DEPTH {
                    return None;
                }
                stack[local_depth] = true;
                local_depth += 1;
                pos += 1;
            }
            b'}' => {
                if stack[local_depth - 1] {
                    return None;
                }
                local_depth -= 1;
                pos += 1;
                if local_depth == 0 {
                    return Some(pos);
                }
            }
            b']' => {
                if !stack[local_depth - 1] {
                    return None;
                }
                local_depth -= 1;
                pos += 1;
                if local_depth == 0 {
                    return Some(pos);
                }
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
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

pub(crate) fn scan_json_string(bytes: &[u8], start_quote: usize) -> Option<ScannedString> {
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

pub(crate) fn scan_json_number(bytes: &[u8], start: usize) -> Option<usize> {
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

/// Validates RFC 8259 JSON in a single zero-allocation pass and appends compact single-line JSON to `out`.
///
/// On failure (`false`), `out` is rolled back to its length at call entry.
pub(crate) fn compact_json_into(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let checkpoint = out.len();
    if compact_json_inner(raw, out) {
        true
    } else {
        out.truncate(checkpoint);
        false
    }
}

#[allow(clippy::too_many_lines)]
fn compact_json_inner(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let mut pos = skip_ws(raw, 0);
    if pos >= raw.len() {
        return false;
    }
    let mut stack = [CompactContainer::Array; MAX_COMPACT_JSON_DEPTH];
    let mut depth = 0usize;
    let mut state = Expect::Value;

    loop {
        pos = skip_ws(raw, pos);
        match state {
            Expect::Value | Expect::ValueOrArrayEnd => {
                let Some(&b) = raw.get(pos) else {
                    return false;
                };
                if b == b']' && state == Expect::ValueOrArrayEnd {
                    out.push(b']');
                    pos += 1;
                    depth -= 1;
                    state = Expect::AfterValue;
                    continue;
                }
                match b {
                    b'{' => {
                        if depth >= MAX_COMPACT_JSON_DEPTH {
                            return false;
                        }
                        stack[depth] = CompactContainer::Object;
                        depth += 1;
                        out.push(b'{');
                        pos += 1;
                        state = Expect::ObjectKeyOrEnd;
                    }
                    b'[' => {
                        if depth >= MAX_COMPACT_JSON_DEPTH {
                            return false;
                        }
                        stack[depth] = CompactContainer::Array;
                        depth += 1;
                        out.push(b'[');
                        pos += 1;
                        state = Expect::ValueOrArrayEnd;
                    }
                    b'"' => {
                        let Some(scanned) = scan_json_string(raw, pos) else {
                            return false;
                        };
                        if !scanned.is_ascii
                            && std::str::from_utf8(&raw[scanned.start..scanned.end]).is_err()
                        {
                            return false;
                        }
                        out.extend_from_slice(&raw[pos..scanned.next]);
                        pos = scanned.next;
                        state = Expect::AfterValue;
                    }
                    b't' => {
                        if raw.get(pos..pos + 4) != Some(b"true") {
                            return false;
                        }
                        out.extend_from_slice(b"true");
                        pos += 4;
                        state = Expect::AfterValue;
                    }
                    b'f' => {
                        if raw.get(pos..pos + 5) != Some(b"false") {
                            return false;
                        }
                        out.extend_from_slice(b"false");
                        pos += 5;
                        state = Expect::AfterValue;
                    }
                    b'n' => {
                        if raw.get(pos..pos + 4) != Some(b"null") {
                            return false;
                        }
                        out.extend_from_slice(b"null");
                        pos += 4;
                        state = Expect::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        let Some(end) = scan_json_number(raw, pos) else {
                            return false;
                        };
                        out.extend_from_slice(&raw[pos..end]);
                        pos = end;
                        state = Expect::AfterValue;
                    }
                    _ => return false,
                }
            }
            Expect::ObjectKey | Expect::ObjectKeyOrEnd => {
                let Some(&b) = raw.get(pos) else {
                    return false;
                };
                if b == b'}' && state == Expect::ObjectKeyOrEnd {
                    out.push(b'}');
                    pos += 1;
                    depth -= 1;
                    state = Expect::AfterValue;
                } else if b == b'"' {
                    let Some(scanned) = scan_json_string(raw, pos) else {
                        return false;
                    };
                    if !scanned.is_ascii
                        && std::str::from_utf8(&raw[scanned.start..scanned.end]).is_err()
                    {
                        return false;
                    }
                    out.extend_from_slice(&raw[pos..scanned.next]);
                    pos = scanned.next;
                    state = Expect::ObjectColon;
                } else {
                    return false;
                }
            }
            Expect::ObjectColon => {
                if raw.get(pos) != Some(&b':') {
                    return false;
                }
                out.push(b':');
                pos += 1;
                state = Expect::Value;
            }
            Expect::AfterValue => {
                if depth == 0 {
                    return pos == raw.len();
                }
                let Some(&b) = raw.get(pos) else {
                    return false;
                };
                match (stack[depth - 1], b) {
                    (CompactContainer::Array, b',') => {
                        out.push(b',');
                        pos += 1;
                        state = Expect::Value;
                    }
                    (CompactContainer::Array, b']') => {
                        out.push(b']');
                        pos += 1;
                        depth -= 1;
                        state = Expect::AfterValue;
                    }
                    (CompactContainer::Object, b',') => {
                        out.push(b',');
                        pos += 1;
                        state = Expect::ObjectKey;
                    }
                    (CompactContainer::Object, b'}') => {
                        out.push(b'}');
                        pos += 1;
                        depth -= 1;
                        state = Expect::AfterValue;
                    }
                    _ => return false,
                }
            }
        }
    }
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

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let w = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&w[..chunk.len()]);
            }
        }
    }

    fn fuzz_seed() -> u64 {
        std::env::var("ENOLA_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x54a9_e500_2026_0008)
    }

    fn fuzz_cases(default: usize) -> usize {
        std::env::var("ENOLA_FUZZ_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default)
    }

    fn gen_json_text_literal(rng: &mut SplitMix64) -> String {
        const PIECES: [&str; 12] = [
            "a",
            "bcdefgh",
            "01234567",
            "\\\"",
            "\\\\",
            "\\n\\t",
            "\\u0041",
            "\\uD83D\\uDE00",
            "привет",
            "你好世界",
            "🚀🤝",
            " ",
        ];
        let count = rng.gen_range(8);
        let mut s = String::new();
        // Vary prefix padding 0..=15 to hit every SWAR 8-byte lane alignment.
        let pad = rng.gen_range(16);
        for _ in 0..pad {
            s.push('x');
        }
        for _ in 0..count {
            s.push_str(PIECES[rng.gen_range(PIECES.len())]);
        }
        s
    }

    fn gen_valid_json_doc(rng: &mut SplitMix64, hash_a: &str, hash_b: &str) -> String {
        let mut fields: Vec<String> = Vec::new();
        let ws = ["", " ", "\t\r\n "][rng.gen_range(3)];

        if rng.gen_range(3) != 0 {
            let name = gen_json_text_literal(rng);
            let id_field = match rng.gen_range(4) {
                0 => format!("{}", rng.next_u64().cast_signed()),
                1 => format!("\"{}\"", rng.next_u64().cast_signed()),
                2 => "\"not-a-number\"".to_owned(),
                _ => "null".to_owned(),
            };
            fields.push(format!(
                r#""author":{ws}{{"name":"{name}","id":{id_field},"extra":[true,false,null,-0.5e+2]}}"#
            ));
        }
        if rng.gen_range(4) != 0 {
            let body = gen_json_text_literal(rng);
            fields.push(format!(r#""body":{ws}"{body}""#));
        }
        if rng.gen_range(3) != 0 {
            let n_items = rng.gen_range(4);
            let mut items = Vec::with_capacity(n_items);
            for _ in 0..n_items {
                match rng.gen_range(3) {
                    0 => items.push(format!(r#"{{"note":"{}"}}"#, gen_json_text_literal(rng))),
                    1 => items.push(r#"{"note":""}"#.to_owned()),
                    _ => items.push(r#"{"other":123}"#.to_owned()),
                }
            }
            fields.push(format!(r#""items":[{}]"#, items.join(",")));
        }
        if rng.gen_range(3) != 0 {
            let att = match rng.gen_range(4) {
                0 => format!(r#"["{hash_a}","{hash_b}"]"#),
                1 => format!(r#"[[ "{hash_a}" ], "not-a-hash"]"#),
                2 => format!(r#""{hash_b}""#),
                _ => "[]".to_owned(),
            };
            fields.push(format!(r#""attachments":{att}"#));
        }
        if rng.gen_range(3) != 0 {
            let dedup = match rng.gen_range(3) {
                0 => format!("\"{}\"", DedupKey::of(&rng.next_u64().to_le_bytes())),
                1 => format!("\"plain_dedup_{}\"", rng.next_u64() % 1000),
                _ => format!("{}", rng.next_u64() % 100_000),
            };
            fields.push(format!(r#""ext_id":{dedup}"#));
        }
        if rng.gen_range(2) == 0 {
            let noise = gen_json_text_literal(rng);
            fields.push(format!(r#""noise":{{"nested":[1,2,"{noise}",{{}}]}}"#));
        }

        // Fisher-Yates shuffle fields to exercise arbitrary key orderings.
        for i in (1..fields.len()).rev() {
            let j = rng.gen_range(i + 1);
            fields.swap(i, j);
        }
        format!("{ws}{{{}}}{ws}", fields.join(","))
    }

    fn build_adversarial_json(rng: &mut SplitMix64, case: usize, base: Vec<u8>) -> Vec<u8> {
        let mut raw = base;
        match case % 6 {
            0 => {
                let d = MAX_JSON_DEPTH + 1 + rng.gen_range(24);
                let mut deep = Vec::with_capacity(d * 6 + 16);
                for _ in 0..d {
                    deep.extend_from_slice(b"{\"a\":");
                }
                deep.extend_from_slice(b"\"x\"");
                deep.extend(std::iter::repeat_n(b'}', d));
                deep
            }
            1 => {
                let pad = "p".repeat(rng.gen_range(16));
                let broken = [
                    format!(r#"{{"body":"{pad}\uD83D"}}"#),
                    format!(r#"{{"body":"{pad}\uDE00"}}"#),
                    format!(r#"{{"body":"{pad}\uD83D\u0041"}}"#),
                    format!(r#"{{"body":"{pad}\uD83"}}"#),
                    format!(r#"{{"body":"{pad}\\"#),
                    format!(r#"{{"body":"{pad}\q"}}"#),
                ];
                broken[rng.gen_range(broken.len())].clone().into_bytes()
            }
            2 => {
                if !raw.is_empty() {
                    let pos = rng.gen_range(raw.len());
                    raw.splice(pos..pos, [0xff, 0xfe, 0xc3, 0x28]);
                }
                raw
            }
            3 => {
                for _ in 0..=rng.gen_range(4) {
                    if !raw.is_empty() {
                        let idx = rng.gen_range(raw.len());
                        raw[idx] ^= 1u8 << rng.gen_range(8);
                    }
                }
                let cut = rng.gen_range(raw.len() + 1);
                raw.truncate(cut);
                raw
            }
            4 => {
                let len = rng.gen_range(256);
                raw.resize(len, 0);
                rng.fill_bytes(&mut raw);
                raw
            }
            _ => {
                let pad = "a".repeat(rng.gen_range(16));
                let ctrl = u8::try_from(rng.gen_range(0x20)).unwrap();
                let mut v = format!(r#"{{"body":"{pad}"#).into_bytes();
                v.push(ctrl);
                v.extend_from_slice(br#"tail"}"#);
                v
            }
        }
    }

    #[test]
    fn fuzz_json_shape_extract_adversarial_and_differential_against_serde_json() {
        let seed = fuzz_seed();
        let cases = fuzz_cases(400);
        let mut rng = SplitMix64::new(seed);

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

        let hash_a = FileHash::of(b"fuzz-hash-a").to_string();
        let hash_b = FileHash::of(b"fuzz-hash-b").to_string();
        let mut extracted = Extracted::default();

        // 1. Differential parity check against serde_json::Value on random valid JSON documents.
        for case in 0..cases {
            let doc = gen_valid_json_doc(&mut rng, &hash_a, &hash_b);
            extracted.clear();
            shape.extract(doc.as_bytes(), &mut extracted);
            let oracle = extract_via_serde_oracle(doc.as_bytes(), &spec);

            let mut got_texts: Vec<String> = extracted
                .text_spans
                .iter()
                .map(|r| {
                    let quoted = format!("\"{}\"", &doc[r.start..r.end]);
                    serde_json::from_str::<String>(&quoted).unwrap()
                })
                .collect();
            got_texts.sort();
            let mut want_texts = oracle.texts;
            want_texts.sort();

            assert_eq!(
                got_texts, want_texts,
                "text mismatch (seed={seed}, case={case}, doc={doc})"
            );
            assert_eq!(
                extracted.sender, oracle.sender,
                "sender mismatch (seed={seed}, case={case}, doc={doc})"
            );
            assert_eq!(
                shape.extract_sender(doc.as_bytes()),
                extracted.sender,
                "extract_sender mismatch (seed={seed}, case={case}, doc={doc})"
            );
            assert_eq!(
                extracted.file_hashes, oracle.hashes,
                "file_hashes mismatch (seed={seed}, case={case}, doc={doc})"
            );
            assert_eq!(
                extracted.dedup_key, oracle.dedup,
                "dedup mismatch (seed={seed}, case={case}, doc={doc})"
            );

            // 2. Mutate the valid document adversarially (broken surrogates, depth > 32, invalid UTF-8, SWAR edges).
            let raw = build_adversarial_json(&mut rng, case, doc.into_bytes());
            extracted.clear();
            shape.extract(&raw, &mut extracted);
            for span in &extracted.text_spans {
                assert!(
                    span.start < span.end && span.end <= raw.len(),
                    "invalid extracted span {span:?} for len {}",
                    raw.len()
                );
            }
        }
    }

    #[test]
    fn compact_json_into_handles_valid_multiline_escaped_unicode_and_rejects_invalid() {
        let valid_cases = [
            "null",
            "true",
            "false",
            "0",
            "-0",
            "42",
            "-9223372036854775808",
            "3.14159e-10",
            "1E+20",
            r#""hello\n\t\"\\\/\b\f\r\u0041\uD83D\uDE00 world 🚀 привет""#,
            "[]",
            "{}",
            "{\n  \"a\" : [ 1, 2, true, false, null ],\r\n\t\"b\" : { \"nested\": \"line1\\nline2\" }\n}",
            "  [ { \"k\": \"value with spaces   and tabs\\t\" } , [] , {} ]  \r\n",
        ];
        for raw in valid_cases {
            let mut out = b"PREFIX:".to_vec();
            assert!(
                compact_json_into(raw.as_bytes(), &mut out),
                "expected valid json: {raw}"
            );
            let compacted = &out[b"PREFIX:".len()..];
            assert!(
                !compacted.contains(&b'\n') && !compacted.contains(&b'\r'),
                "compacted output contained raw newline: {:?}",
                String::from_utf8_lossy(compacted)
            );
            let got: serde_json::Value = serde_json::from_slice(compacted).unwrap();
            let want: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(got, want, "semantic mismatch for {raw}");
        }

        // Exact depth boundary: 128 succeeds, 129 fails and preserves prefix.
        let depth_128 = format!("{}{}", "[".repeat(128), "]".repeat(128));
        let mut out = Vec::new();
        assert!(compact_json_into(depth_128.as_bytes(), &mut out));
        assert_eq!(out, depth_128.as_bytes());

        let depth_129 = format!("{}{}", "[".repeat(129), "]".repeat(129));
        let mut out = b"KEEP".to_vec();
        assert!(!compact_json_into(depth_129.as_bytes(), &mut out));
        assert_eq!(out, b"KEEP");

        let invalid_cases: &[&[u8]] = &[
            b"",
            b"   \r\n\t  ",
            b"tru",
            b"truefalse",
            b"null 1",
            b"01",
            b"-01",
            b"+1",
            b".5",
            b"1.",
            b"1e",
            b"1e+",
            b"[1,]",
            b"{\"a\":1,}",
            b"{1:2}",
            b"{\"a\"}",
            b"{\"a\":}",
            b"[1 2]",
            b"[}",
            b"{]",
            b"\"unterminated",
            b"\"bad\\xescape\"",
            b"\"raw\nnewline\"",
            b"\"raw\x00nul\"",
            b"\"raw\x1fctrl\"",
            b"\"lone\\uD83D\"",
            b"\"lone\\uDE00\"",
            b"\"badpair\\uD83D\\u0041\"",
            b"{\"k\":\"\xff\xfe\"}",
            b"{\"k\":1} trailing",
        ];
        for bad in invalid_cases {
            let mut out = b"PREFIX".to_vec();
            assert!(
                !compact_json_into(bad, &mut out),
                "expected invalid json to fail: {:?}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(
                out, b"PREFIX",
                "output buffer was not rolled back on invalid json"
            );
        }
    }

    #[test]
    fn fuzz_compact_json_into_differential_against_serde_json() {
        let seed = fuzz_seed() ^ 0x517c_c1b7_2722_0a95;
        let cases = fuzz_cases(400);
        let mut rng = SplitMix64::new(seed);
        let hash_a = FileHash::of(b"compact-a").to_string();
        let hash_b = FileHash::of(b"compact-b").to_string();

        for case in 0..cases {
            let doc = gen_valid_json_doc(&mut rng, &hash_a, &hash_b);
            // Pretty-print half the valid docs so multiline whitespace is heavily exercised.
            let input = if case % 2 == 0 {
                let parsed: serde_json::Value = serde_json::from_str(&doc).unwrap();
                serde_json::to_string_pretty(&parsed).unwrap()
            } else {
                doc
            };
            let mut out = Vec::new();
            assert!(
                compact_json_into(input.as_bytes(), &mut out),
                "compact_json_into rejected valid doc (seed={seed}, case={case}): {input}"
            );
            assert!(!out.contains(&b'\n') && !out.contains(&b'\r'));
            let got: serde_json::Value = serde_json::from_slice(&out).unwrap();
            let want: serde_json::Value = serde_json::from_str(&input).unwrap();
            assert_eq!(got, want, "semantic mismatch (seed={seed}, case={case})");

            // Adversarial mutations: must never panic, and whenever compact_json_into accepts,
            // output must be valid single-line JSON matching serde_json::Value (or RawValue for
            // huge exponents outside f64 range).
            let mutated = build_adversarial_json(&mut rng, case, input.into_bytes());
            let mut adv_out = b"GUARD:".to_vec();
            let accepted = compact_json_into(&mutated, &mut adv_out);
            let serde_val = serde_json::from_slice::<serde_json::Value>(&mutated);
            if accepted {
                let body = &adv_out[b"GUARD:".len()..];
                assert!(!body.contains(&b'\n') && !body.contains(&b'\r'));
                let parsed_raw = serde_json::from_slice::<&serde_json::value::RawValue>(body);
                assert!(
                    parsed_raw.is_ok(),
                    "compact_json_into accepted non-JSON (seed={seed}, case={case}): {:?}",
                    String::from_utf8_lossy(&mutated)
                );
                if let Ok(expected_val) = serde_val {
                    let got_val: serde_json::Value = serde_json::from_slice(body).unwrap();
                    assert_eq!(got_val, expected_val);
                }
            } else {
                assert_eq!(adv_out, b"GUARD:");
                // If serde_json accepted it, the only valid reason compact_json_into can reject
                // is nesting depth > 128 (which serde_json itself rejects at 128 too).
                assert!(
                    serde_val.is_err(),
                    "compact_json_into rejected valid serde_json input (seed={seed}, case={case}): {:?}",
                    String::from_utf8_lossy(&mutated)
                );
            }
        }
    }

    #[test]
    fn skip_dead_container_matches_serde_oracle_across_nested_braces_strings_and_depth_edges() {
        let shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned(), "meta.title".to_owned()],
            Some("author.id".to_owned()),
            vec!["files".to_owned()],
            Some("dedup".to_owned()),
        );
        let spec = OracleSpec {
            text_fields: &["body", "meta.title"],
            sender_field: Some("author.id"),
            file_hash_fields: &["files"],
            dedup_field: Some("dedup"),
        };

        let big_pad = "0123456789abcdef".repeat(32);
        let hash = FileHash::of(b"dead-skip-test").to_string();
        let docs = [
            // Large dead object & array with escaped quotes and fake braces/brackets inside strings.
            format!(
                r#"{{"dead_obj":{{"pad":"{big_pad}","tricky":"}}\"][{{\\\"body\\\":\\\"fake\\\"","arr":[1,2,3,{{"nested":[true,false,null,"]}}"]}}]}},"dead_arr":[[[1,2,3,"{{}}"],{{"k":"[]"}}],4,5],"body":"real text","meta":{{"dead_sub":{{"a":[1,2,3],"b":"{big_pad}"}},"title":"real title"}},"author":{{"dead":[1,2],"id":777}},"files":["{hash}"],"dedup":"dead-skip-1"}}"#
            ),
            // Empty dead containers immediately before active fields.
            r#"{"a":{},"b":[],"c":[{},[]],"body":"after-empty","author":{"id":-42}}"#.to_owned(),
            // Dead container at exact MAX_JSON_DEPTH boundary (root=1, dead nested 31 deep => 32).
            {
                let inner_depth = MAX_JSON_DEPTH - 1;
                let opens = "[".repeat(inner_depth);
                let closes = "]".repeat(inner_depth);
                format!(r#"{{"deep_dead":{opens}123{closes},"body":"exact-depth-ok"}}"#)
            },
        ];

        let mut extracted = Extracted::default();
        for doc in &docs {
            extracted.clear();
            shape.extract(doc.as_bytes(), &mut extracted);
            let oracle = extract_via_serde_oracle(doc.as_bytes(), &spec);
            let mut got_texts: Vec<String> = extracted
                .text_spans
                .iter()
                .map(|r| {
                    let quoted = format!("\"{}\"", &doc[r.start..r.end]);
                    serde_json::from_str::<String>(&quoted).unwrap()
                })
                .collect();
            got_texts.sort();
            let mut want_texts = oracle.texts;
            want_texts.sort();
            assert_eq!(got_texts, want_texts, "doc={doc}");
            assert_eq!(extracted.sender, oracle.sender, "doc={doc}");
            assert_eq!(extracted.file_hashes, oracle.hashes, "doc={doc}");
            assert_eq!(extracted.dedup_key, oracle.dedup, "doc={doc}");
        }

        // Mismatched brackets or exceeding MAX_JSON_DEPTH inside dead subtree aborts cleanly.
        for bad in [
            r#"{"dead":{"a":[1,2]},"body":"ok"}"#.replace("]}", "}]"),
            format!(
                r#"{{"dead":{}{}{},"body":"too-deep"}}"#,
                "[".repeat(MAX_JSON_DEPTH),
                "0",
                "]".repeat(MAX_JSON_DEPTH)
            ),
            r#"{"dead":{"unterminated":"abc"#.to_owned(),
            r#"{"dead":{"bad_escape":"\uD83D"},"body":"nope"}"#.to_owned(),
        ] {
            extracted.clear();
            shape.extract(bad.as_bytes(), &mut extracted);
            assert!(extracted.text_spans.is_empty(), "expected abort for {bad}");
        }
    }

    #[test]
    fn extract_sender_fast_path_matches_full_extract_on_valid_payloads() {
        let single_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned(), "meta.title".to_owned()],
            Some("sender".to_owned()),
            vec!["attachments".to_owned()],
            Some("ext_id".to_owned()),
        );
        assert!(single_shape.has_sender_extractor());
        assert!(single_shape.dfa.single_sender_path);

        let nested_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec![
                "body".to_owned(),
                "author.name".to_owned(),
                "meta.tags".to_owned(),
            ],
            Some("author.id".to_owned()),
            vec!["attachments".to_owned()],
            Some("ext_id".to_owned()),
        );
        assert!(nested_shape.has_sender_extractor());
        assert!(nested_shape.dfa.single_sender_path);

        let huge_tail = "x".repeat(65_536);
        let huge_head = "y".repeat(32_768);
        let single_cases = [
            r#"{"sender":42,"body":"hello"}"#.to_owned(),
            r#"{"sender":"-9223372036854775808","body":"min"}"#.to_owned(),
            r#"{"sender":9223372036854775807}"#.to_owned(),
            r#"{"sender":101,"sender":202}"#.to_owned(),
            r#"{"sender":"not-a-num","sender":77}"#.to_owned(),
            r#"{"sender":[null,"bad",55,66]}"#.to_owned(),
            r#"{"sender":{"nested":99},"body":"no-sender"}"#.to_owned(),
            r#"{"body":"missing sender","meta":{"title":"t"}}"#.to_owned(),
            format!(r#"{{"sender":314159,"trailing":{{"blob":"{huge_tail}","arr":[1,2,3]}}}}"#),
            format!(
                r#"{{"meta":{{"title":"{huge_head}","nested":[{{"k":"v"}}]}},"body":"{huge_head}","sender":271828,"after":"{huge_tail}"}}"#
            ),
            // Malformed trailing JSON after sender is already extracted still matches extract().
            r#"{"sender":88,"broken": ???}"#.to_owned(),
        ];

        let mut extracted = Extracted::default();
        for doc in &single_cases {
            extracted.clear();
            single_shape.extract(doc.as_bytes(), &mut extracted);
            assert_eq!(
                single_shape.extract_sender(doc.as_bytes()),
                extracted.sender,
                "single_shape mismatch for {doc}"
            );
        }
        assert_eq!(
            single_shape.extract_sender(single_cases[8].as_bytes()),
            Some(314_159)
        );
        assert_eq!(
            single_shape.extract_sender(single_cases[9].as_bytes()),
            Some(271_828)
        );

        let nested_cases = [
            r#"{"author":{"name":"Alice","id":42},"body":"hi"}"#.to_owned(),
            r#"{"meta":{"tags":["a","b"]},"author":{"profile":{"bio":"skip"},"id":"-777"},"body":"ok"}"#.to_owned(),
            r#"{"author":[{"name":"skip"},{"id":12345}],"trailing":{"big":"value"}}"#.to_owned(),
            format!(
                r#"{{"body":"{huge_head}","attachments":["a","b"],"author":{{"name":"Bob","id":999}},"huge":{{"data":"{huge_tail}"}}}}"#
            ),
            r#"{"author":{"name":"OnlyName"},"body":"no id"}"#.to_owned(),
            r#"{"author":{"id":null}}"#.to_owned(),
            r#"{"author":{"id":true}}"#.to_owned(),
            r#"{"author":{"id":false}}"#.to_owned(),
        ];

        for doc in &nested_cases {
            extracted.clear();
            nested_shape.extract(doc.as_bytes(), &mut extracted);
            assert_eq!(
                nested_shape.extract_sender(doc.as_bytes()),
                extracted.sender,
                "nested_shape mismatch for {doc}"
            );
        }
    }

    #[test]
    fn extract_sender_fast_path_handles_no_sender_malformed_and_multi_sender_shapes() {
        let no_sender_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned(), "author.name".to_owned()],
            None,
            Vec::new(),
            None,
        );
        assert!(!no_sender_shape.has_sender_extractor());
        assert_eq!(
            no_sender_shape.extract_sender(br#"{"sender":42,"author":{"id":99},"body":"hi"}"#),
            None
        );

        let nested_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["body".to_owned(), "meta.tags".to_owned()],
            Some("author.id".to_owned()),
            Vec::new(),
            None,
        );

        let mut extracted = Extracted::default();
        let bad_cases: &[&[u8]] = &[
            b"",
            b"plain text",
            b"[1, 2, 3]",
            b"{\"author\":{\"id\":",
            b"{\"author\":{\"bad\":\"\\uD83D\",\"id\":42}}",
            b"{\"author\":{\"ctrl\":\"\x01\",\"id\":42}}",
            b"{123:456}",
            b"{\"meta\":{\"mismatch\":[1,2}},\"author\":{\"id\":42}}",
        ];
        for bad in bad_cases {
            extracted.clear();
            nested_shape.extract(bad, &mut extracted);
            assert_eq!(
                nested_shape.extract_sender(bad),
                extracted.sender,
                "malformed mismatch for {:?}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(nested_shape.extract_sender(bad), None);
        }

        let too_deep = format!(
            "{}{}",
            "{\"a\":".repeat(MAX_JSON_DEPTH + 8),
            "1".to_owned() + &"}".repeat(MAX_JSON_DEPTH + 8)
        );
        assert_eq!(nested_shape.extract_sender(too_deep.as_bytes()), None);

        // Multi-sender DFA falls back to full extract when single_sender_path is false.
        let mut multi_shape = JsonShape::new(
            &Kind::try_from("message").unwrap(),
            1,
            vec!["alt_sender".to_owned()],
            Some("primary_sender".to_owned()),
            Vec::new(),
            None,
        );
        let alt_state = multi_shape.dfa.step(0, b"alt_sender");
        assert_ne!(alt_state, DEAD_STATE);
        multi_shape.dfa.nodes[usize::from(alt_state)].role |= ROLE_SENDER;
        multi_shape.dfa.nodes[usize::from(alt_state)].subtree_roles |= ROLE_SENDER;
        multi_shape.dfa.single_sender_path = false;
        assert!(multi_shape.has_sender_extractor());

        for doc in [
            br#"{"alt_sender":11,"primary_sender":22}"#.as_slice(),
            br#"{"primary_sender":22,"alt_sender":11}"#.as_slice(),
            br#"{"alt_sender":"bad","primary_sender":33}"#.as_slice(),
        ] {
            extracted.clear();
            multi_shape.extract(doc, &mut extracted);
            assert_eq!(multi_shape.extract_sender(doc), extracted.sender);
        }
    }
}
