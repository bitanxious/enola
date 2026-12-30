//! Provenance lineage traversal: forward `Sec:parents` BFS, reverse local `Sec:seq_map`
//! and Hub `StateDb` `origin_seq_stride` lookups, metadata-only projection, source-scoped
//! isolation, and cycle guards.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernel::{
    LineageDirection, LineageEdge, LineageError, LineageGraph, LineageNode, LineageQuery,
    ORIGIN_SEQ_STRIDE_AREA, Origin, Sequence, State, StorageError, StoredEvent, decode_stride_span,
    origin_stride_key,
};

use crate::index::{FastBuildHasher, hash_origin};
use crate::manifest::SegmentId;
use crate::postings::{DeltaIds, PostingGranularity};
use crate::segment::{
    BlockMeta, BlockMetadataRow, BlockReadHint, CachedBlock, LazyBlock, LazyScratch,
    PostingSectionKind, SegmentReader,
};

use super::catalog::{LiveCatalog, SegmentEntry};
use super::filter::PruneNode;
use super::write::HotSnapshot;
use super::{StoreInner, hash_seg_u32, to_storage_err};

struct LineageCtx<'a> {
    hot: &'a HotSnapshot,
    catalog: &'a LiveCatalog,
    query: &'a LineageQuery,
    deadline: Option<Instant>,
    lazy_scratch: LazyScratch,
}

struct LineageWalkState {
    visited: HashSet<Origin, FastBuildHasher>,
    seen_edges: HashSet<LineageEdge, FastBuildHasher>,
    nodes: Vec<LineageNode>,
    edges: Vec<LineageEdge>,
    truncated: bool,
}

struct ChildScanBuf {
    parent: Origin,
    child_depth: usize,
    seen_seqs: HashSet<Sequence, FastBuildHasher>,
    results: Vec<LineageNode>,
}

impl LineageCtx<'_> {
    #[inline]
    fn check_deadline(&self) -> Result<(), LineageError> {
        check_deadline(self.deadline, self.query.timeout_ms)
    }

    #[inline]
    fn allows_node(&self, node: &LineageNode) -> bool {
        node.source
            .as_ref()
            .is_none_or(|src| self.query.allows_source(src))
    }

    fn segment_may_contain_allowed_source(&self, entry: &SegmentEntry) -> bool {
        match &self.query.allowed_sources {
            None => true,
            Some(allowed) => allowed.iter().any(|src| entry.may_contain_source(src)),
        }
    }
}

impl StoreInner {
    pub(super) fn lineage(&self, query: &LineageQuery) -> Result<LineageGraph, StorageError> {
        query.validate()?;
        let deadline = (query.timeout_ms > 0)
            .then(|| Instant::now().checked_add(Duration::from_millis(query.timeout_ms)))
            .flatten();

        let hot = self.capture_hot_snapshot();
        let catalog = self.read.catalog.load_full();
        let mut ctx = LineageCtx {
            hot: &hot,
            catalog: &catalog,
            query,
            deadline,
            lazy_scratch: LazyScratch::new(),
        };

        let root_node = match self.resolve_origin_node(&mut ctx, query.root, 0)? {
            Some(node) => {
                if !ctx.allows_node(&node) {
                    return Err(LineageError::ForbiddenRoot.into());
                }
                node
            }
            None => LineageNode::missing(query.root, 0),
        };
        let root_parent = root_node.parent;

        let mut visited = HashSet::with_hasher(FastBuildHasher);
        visited.insert(query.root);
        let mut state = LineageWalkState {
            visited,
            seen_edges: HashSet::with_hasher(FastBuildHasher),
            nodes: vec![root_node],
            edges: Vec::new(),
            truncated: false,
        };

        if matches!(
            query.direction,
            LineageDirection::Ancestors | LineageDirection::Both
        ) {
            self.walk_ancestors(&mut ctx, root_parent, &mut state)?;
        }

        if matches!(
            query.direction,
            LineageDirection::Descendants | LineageDirection::Both
        ) {
            self.walk_descendants(&mut ctx, &mut state)?;
        }

        Ok(LineageGraph {
            root: query.root,
            truncated: state.truncated,
            nodes: state.nodes,
            edges: state.edges,
        })
    }

    fn walk_ancestors(
        &self,
        ctx: &mut LineageCtx<'_>,
        root_parent: Option<Origin>,
        state: &mut LineageWalkState,
    ) -> Result<(), StorageError> {
        let mut cur_child = ctx.query.root;
        let mut next_parent = root_parent;
        let mut depth = 0usize;

        while let Some(parent_origin) = next_parent {
            ctx.check_deadline()?;
            if state.visited.contains(&parent_origin) {
                let edge = LineageEdge {
                    parent: parent_origin,
                    child: cur_child,
                };
                if state.seen_edges.insert(edge) {
                    state.edges.push(edge);
                }
                break;
            }
            if ctx.query.allowed_sources.is_none()
                && (depth >= ctx.query.max_depth || state.nodes.len() >= ctx.query.max_nodes)
            {
                state.truncated = true;
                break;
            }
            let resolved = self.resolve_origin_node(ctx, parent_origin, depth + 1)?;
            if let Some(ref node) = resolved
                && !ctx.allows_node(node)
            {
                break;
            }
            if depth >= ctx.query.max_depth || state.nodes.len() >= ctx.query.max_nodes {
                state.truncated = true;
                break;
            }
            depth += 1;
            let edge = LineageEdge {
                parent: parent_origin,
                child: cur_child,
            };
            if state.seen_edges.insert(edge) {
                state.edges.push(edge);
            }
            state.visited.insert(parent_origin);
            let node = resolved.unwrap_or_else(|| LineageNode::missing(parent_origin, depth));
            next_parent = node.parent;
            cur_child = parent_origin;
            state.nodes.push(node);
        }
        Ok(())
    }

    fn walk_descendants(
        &self,
        ctx: &mut LineageCtx<'_>,
        state: &mut LineageWalkState,
    ) -> Result<(), StorageError> {
        let mut queue: VecDeque<(Origin, usize)> = VecDeque::new();
        queue.push_back((ctx.query.root, 0));

        while let Some((frontier, depth)) = queue.pop_front() {
            if state.nodes.len() >= ctx.query.max_nodes {
                state.truncated = true;
                break;
            }
            ctx.check_deadline()?;
            let children = self.find_children_of(ctx, frontier, depth + 1)?;
            for child in children {
                if !ctx.allows_node(&child) {
                    continue;
                }
                if depth >= ctx.query.max_depth {
                    state.truncated = true;
                    continue;
                }
                let edge = LineageEdge {
                    parent: frontier,
                    child: child.origin,
                };
                if state.visited.contains(&child.origin) {
                    if state.seen_edges.insert(edge) {
                        state.edges.push(edge);
                    }
                    continue;
                }
                if state.nodes.len() >= ctx.query.max_nodes {
                    state.truncated = true;
                    break;
                }
                state.visited.insert(child.origin);
                if state.seen_edges.insert(edge) {
                    state.edges.push(edge);
                }
                let child_origin = child.origin;
                state.nodes.push(child);
                queue.push_back((child_origin, depth + 1));
            }
        }
        Ok(())
    }

    fn resolve_origin_node(
        &self,
        ctx: &mut LineageCtx<'_>,
        target: Origin,
        depth: usize,
    ) -> Result<Option<LineageNode>, StorageError> {
        // Tier 1: Hot WAL RAM scan.
        if let Some(node) = find_origin_in_hot(ctx.hot, target, depth, ctx.query.include_payload) {
            return Ok(Some(node));
        }

        // Tier 2: Hub `StateDb` `origin_seq_stride` narrowed range lookup.
        let stride_key = origin_stride_key(target.node, target.sequence);
        let mut stride_covered_local_seq: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        if let Some(state_db) = self.state_opt()
            && let Some(raw_span) = state_db.get(ORIGIN_SEQ_STRIDE_AREA, &stride_key)?
            && let Some((min_hub_seq, max_hub_seq)) = decode_stride_span(&raw_span)
        {
            let mut stride_segs: Vec<Arc<SegmentEntry>> = Vec::new();
            ctx.catalog
                .for_each_segment_ge_seq(min_hub_seq.get(), |entry| {
                    if entry.meta.min_seq <= max_hub_seq {
                        stride_segs.push(Arc::clone(entry));
                    }
                    true
                });
            let covers_local = target.sequence >= min_hub_seq && target.sequence <= max_hub_seq;
            for entry in &stride_segs {
                ctx.check_deadline()?;
                if covers_local {
                    stride_covered_local_seq.insert(entry.meta.seg_id);
                }
                if let Some(node) = self.scan_segment_for_origin(
                    ctx,
                    entry,
                    target,
                    Some((min_hub_seq, max_hub_seq)),
                    depth,
                )? {
                    return Ok(Some(node));
                }
            }
        }

        // Tier 3: Local `Sec:seq_map` lookup when `target.sequence` lies in segment `[min_seq, max_seq]`.
        let mut local_segs: Vec<Arc<SegmentEntry>> = Vec::new();
        ctx.catalog
            .for_each_segment_ge_seq(target.sequence.get(), |entry| {
                if entry.meta.min_seq <= target.sequence
                    && !stride_covered_local_seq.contains(&entry.meta.seg_id)
                {
                    local_segs.push(Arc::clone(entry));
                }
                true
            });
        for entry in &local_segs {
            ctx.check_deadline()?;
            if let Some(node) = self.scan_segment_for_origin(
                ctx,
                entry,
                target,
                Some((target.sequence, target.sequence)),
                depth,
            )? {
                return Ok(Some(node));
            }
        }

        // Tier 4: Full fallback across all segments whose node dictionary contains `target.node`.
        let mut remaining: Vec<Arc<SegmentEntry>> = Vec::new();
        ctx.catalog.for_each_segment(|entry| {
            remaining.push(Arc::clone(entry));
            true
        });
        for entry in &remaining {
            ctx.check_deadline()?;
            if let Some(node) = self.scan_segment_for_origin(ctx, entry, target, None, depth)? {
                return Ok(Some(node));
            }
        }
        Ok(None)
    }

    fn scan_segment_for_origin(
        &self,
        ctx: &mut LineageCtx<'_>,
        entry: &SegmentEntry,
        target: Origin,
        seq_range: Option<(Sequence, Sequence)>,
        depth: usize,
    ) -> Result<Option<LineageNode>, StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open lineage segment", err))?;
        if !reader.nodes().contains(&target.node) {
            return Ok(None);
        }
        let blocks = match seq_range {
            Some((lo, hi)) => reader
                .blocks_in_sequence_range(lo, hi)
                .map_err(|err| to_storage_err("lookup lineage blocks by sequence", err))?,
            None => reader
                .all_blocks()
                .map_err(|err| to_storage_err("list lineage blocks", err))?,
        };
        let seg_id = entry.meta.seg_id;
        let include_payload = ctx.query.include_payload;
        for meta in &blocks {
            ctx.check_deadline()?;
            let key = (seg_id, meta.block_id);
            let hash = hash_seg_u32(seg_id, meta.block_id);
            if let Some(cached) = self.read.blocks.get(key, hash)
                && let Some(block) = cached.as_block()
            {
                for row in 0..block.len() {
                    if block.origin_at(row) == Some(target) {
                        return Ok(Some(lineage_node_from_cached(
                            block,
                            row,
                            target,
                            depth,
                            include_payload,
                        )));
                    }
                }
                continue;
            }
            let mut lazy = LazyBlock::open_with_scratch(
                &reader,
                meta,
                BlockReadHint::MetadataPrefix,
                &mut ctx.lazy_scratch,
            )
            .map_err(|err| to_storage_err("open lineage lazy block", err))?;
            let hits = lazy
                .scan_origins_for_target(target)
                .map_err(|err| to_storage_err("scan lineage origins column", err))?;
            if let Some(&row) = hits.first() {
                return extract_lineage_node_from_lazy(lazy, row, target, depth, include_payload)
                    .map(Some);
            }
        }
        Ok(None)
    }

    fn find_children_of(
        &self,
        ctx: &mut LineageCtx<'_>,
        parent: Origin,
        child_depth: usize,
    ) -> Result<Vec<LineageNode>, StorageError> {
        let mut buf = ChildScanBuf {
            parent,
            child_depth,
            seen_seqs: HashSet::with_hasher(FastBuildHasher),
            results: Vec::new(),
        };

        collect_hot_children(ctx, &mut buf);

        let parent_hash = hash_origin(parent);
        let plan = PruneNode::Parent { hash: parent_hash };
        let segments = ctx
            .catalog
            .select_plan_segments(&plan, self.manifest_opt())
            .map_err(|err| to_storage_err("select lineage parent segments", err))?;

        for entry in &segments {
            ctx.check_deadline()?;
            if !ctx.segment_may_contain_allowed_source(entry) {
                continue;
            }
            self.collect_segment_children(ctx, entry, parent_hash, &mut buf)?;
        }
        Ok(buf.results)
    }

    fn collect_segment_children(
        &self,
        ctx: &mut LineageCtx<'_>,
        entry: &SegmentEntry,
        parent_hash: u64,
        buf: &mut ChildScanBuf,
    ) -> Result<(), StorageError> {
        let reader = self
            .open_segment(&entry.meta)
            .map_err(|err| to_storage_err("open lineage parent segment", err))?;
        let Some(dir) = reader
            .posting_dir(PostingSectionKind::Parents)
            .map_err(|err| to_storage_err("read parent posting dir", err))?
        else {
            return Ok(());
        };
        let Some(page_idx) = dir.find_page(parent_hash) else {
            return Ok(());
        };
        let Some(page) = self
            .load_posting_page(
                entry.meta.seg_id,
                &reader,
                PostingSectionKind::Parents,
                page_idx,
            )
            .map_err(|err| to_storage_err("load parent posting page", err))?
        else {
            return Ok(());
        };
        let Some(posting) = page.lookup_entry(parent_hash) else {
            return Ok(());
        };
        let slice = page.slice(posting);
        let seg_id = entry.meta.seg_id;
        match posting.granularity {
            PostingGranularity::Row => {
                let mut docs = Vec::new();
                DeltaIds::new(slice).decode_into(&mut docs);
                self.collect_children_from_docs(ctx, seg_id, &reader, &docs, buf)?;
            }
            PostingGranularity::Block => {
                let mut bids = Vec::new();
                DeltaIds::new(slice).decode_into(&mut bids);
                for bid in bids {
                    ctx.check_deadline()?;
                    if let Some(meta) = reader
                        .block_meta_by_id(bid)
                        .map_err(|err| to_storage_err("read lineage block meta", err))?
                    {
                        self.collect_children_from_block(ctx, seg_id, &reader, &meta, None, buf)?;
                    }
                }
            }
            PostingGranularity::MiniGroup16 | PostingGranularity::Universal => {
                let all_blocks = reader
                    .all_blocks()
                    .map_err(|err| to_storage_err("list lineage blocks", err))?;
                for meta in &all_blocks {
                    ctx.check_deadline()?;
                    if !meta.has_parents {
                        continue;
                    }
                    self.collect_children_from_block(ctx, seg_id, &reader, meta, None, buf)?;
                }
            }
        }
        Ok(())
    }

    fn collect_children_from_docs(
        &self,
        ctx: &mut LineageCtx<'_>,
        seg_id: SegmentId,
        reader: &SegmentReader,
        docs: &[u32],
        buf: &mut ChildScanBuf,
    ) -> Result<(), StorageError> {
        let mut idx = 0usize;
        let mut rows = Vec::new();
        while idx < docs.len() {
            ctx.check_deadline()?;
            let (bid, first_row) = reader.split_doc_id(docs[idx]);
            rows.clear();
            rows.push(first_row);
            idx += 1;
            while idx < docs.len() {
                let (next_bid, next_row) = reader.split_doc_id(docs[idx]);
                if next_bid != bid {
                    break;
                }
                rows.push(next_row);
                idx += 1;
            }
            let Some(meta) = reader
                .block_meta_by_id(bid)
                .map_err(|err| to_storage_err("read lineage child block meta", err))?
            else {
                continue;
            };
            self.collect_children_from_block(ctx, seg_id, reader, &meta, Some(&rows), buf)?;
        }
        Ok(())
    }

    fn collect_children_from_block(
        &self,
        ctx: &mut LineageCtx<'_>,
        seg_id: SegmentId,
        reader: &SegmentReader,
        meta: &BlockMeta,
        candidate_rows: Option<&[usize]>,
        buf: &mut ChildScanBuf,
    ) -> Result<(), StorageError> {
        if !meta.has_parents {
            return Ok(());
        }
        if let Some(sid) = reader.stream_at(meta.stream_idx)
            && !ctx.query.allows_source(&sid.source)
        {
            return Ok(());
        }
        let include_payload = ctx.query.include_payload;
        let key = (seg_id, meta.block_id);
        let hash = hash_seg_u32(seg_id, meta.block_id);
        if let Some(cached) = self.read.blocks.get(key, hash)
            && let Some(block) = cached.as_block()
        {
            collect_cached_block_children(block, candidate_rows, ctx.query, include_payload, buf);
            return Ok(());
        }

        let mut lazy = LazyBlock::open_with_scratch(
            reader,
            meta,
            BlockReadHint::MetadataPrefix,
            &mut ctx.lazy_scratch,
        )
        .map_err(|err| to_storage_err("open lineage child lazy block", err))?;

        let mut verified_rows: Vec<usize> = match candidate_rows {
            Some(rows) => rows.to_vec(),
            None => (0..meta.event_count as usize).collect(),
        };
        lazy.filter_rows_by_parent(buf.parent, &mut verified_rows)
            .map_err(|err| to_storage_err("verify lineage parent rows", err))?;
        if verified_rows.is_empty() {
            return Ok(());
        }

        if include_payload {
            let mut decoded = Vec::with_capacity(verified_rows.len());
            lazy.decode_selected_rows(&verified_rows, &mut decoded)
                .map_err(|err| to_storage_err("decode lineage child rows", err))?;
            for stored in decoded {
                if stored.event.parent == Some(buf.parent)
                    && ctx.query.allows_source(&stored.event.source)
                    && let Some(origin) = stored.event.origin
                    && buf.seen_seqs.insert(stored.sequence)
                {
                    buf.results.push(lineage_node_from_stored(
                        &stored,
                        origin,
                        buf.child_depth,
                        true,
                    ));
                }
            }
        } else {
            for row in verified_rows {
                if let Some(meta_row) = lazy
                    .decode_metadata_row(row)
                    .map_err(|err| to_storage_err("decode lineage child metadata", err))?
                    && meta_row.parent == Some(buf.parent)
                    && ctx.query.allows_source(&meta_row.source)
                    && let Some(origin) = meta_row.origin
                    && buf.seen_seqs.insert(meta_row.sequence)
                {
                    buf.results
                        .push(lineage_node_from_meta(meta_row, origin, buf.child_depth));
                }
            }
        }
        Ok(())
    }
}

fn collect_hot_children(ctx: &LineageCtx<'_>, buf: &mut ChildScanBuf) {
    let include_payload = ctx.query.include_payload;
    for page in &ctx.hot.pages {
        if !page.has_parents {
            continue;
        }
        for (idx, ev) in page.events().iter().enumerate() {
            if ev.parent == Some(buf.parent)
                && ctx.query.allows_source(&ev.source)
                && let Some(origin) = ev.origin
            {
                let seq = page.first_seq.plus(idx as u64);
                if buf.seen_seqs.insert(seq) {
                    buf.results.push(lineage_node_from_event(
                        seq,
                        ev,
                        origin,
                        buf.child_depth,
                        include_payload,
                    ));
                }
            }
        }
    }
    for chunk in &ctx.hot.tail.chunks {
        for (idx, ev) in chunk.events().iter().enumerate() {
            if ev.parent == Some(buf.parent)
                && ctx.query.allows_source(&ev.source)
                && let Some(origin) = ev.origin
            {
                let seq = chunk.first_seq.plus(idx as u64);
                if buf.seen_seqs.insert(seq) {
                    buf.results.push(lineage_node_from_event(
                        seq,
                        ev,
                        origin,
                        buf.child_depth,
                        include_payload,
                    ));
                }
            }
        }
    }
}

fn collect_cached_block_children(
    block: &CachedBlock,
    candidate_rows: Option<&[usize]>,
    query: &LineageQuery,
    include_payload: bool,
    buf: &mut ChildScanBuf,
) {
    let mut check_row = |row: usize| {
        if block.parent_at(row) != Some(buf.parent) {
            return;
        }
        let Some(origin) = block.origin_at(row) else {
            return;
        };
        let Some(seq) = block.sequence_at(row) else {
            return;
        };
        let node = lineage_node_from_cached(block, row, origin, buf.child_depth, include_payload);
        if node
            .source
            .as_ref()
            .is_some_and(|s| !query.allows_source(s))
        {
            return;
        }
        if buf.seen_seqs.insert(seq) {
            buf.results.push(node);
        }
    };
    if let Some(rows) = candidate_rows {
        for &r in rows {
            check_row(r);
        }
    } else {
        for r in 0..block.len() {
            check_row(r);
        }
    }
}

fn extract_lineage_node_from_lazy(
    mut lazy: LazyBlock<'_, '_>,
    row: usize,
    origin: Origin,
    depth: usize,
    include_payload: bool,
) -> Result<LineageNode, StorageError> {
    if include_payload {
        let mut decoded = Vec::with_capacity(1);
        lazy.decode_selected_rows(&[row], &mut decoded)
            .map_err(|err| to_storage_err("decode lineage node row", err))?;
        if let Some(stored) = decoded.into_iter().next() {
            return Ok(lineage_node_from_stored(&stored, origin, depth, true));
        }
        return Ok(LineageNode::missing(origin, depth));
    }
    let meta_row = lazy
        .decode_metadata_row(row)
        .map_err(|err| to_storage_err("decode lineage metadata row", err))?;
    Ok(meta_row.map_or_else(
        || LineageNode::missing(origin, depth),
        |m| lineage_node_from_meta(m, origin, depth),
    ))
}

fn check_deadline(deadline: Option<Instant>, timeout_ms: u64) -> Result<(), LineageError> {
    if let Some(limit_at) = deadline
        && Instant::now() > limit_at
    {
        return Err(LineageError::TimedOut { timeout_ms });
    }
    Ok(())
}

fn find_origin_in_hot(
    hot: &HotSnapshot,
    target: Origin,
    depth: usize,
    include_payload: bool,
) -> Option<LineageNode> {
    for page in &hot.pages {
        for (idx, ev) in page.events().iter().enumerate() {
            if ev.origin == Some(target) {
                let seq = page.first_seq.plus(idx as u64);
                return Some(lineage_node_from_event(
                    seq,
                    ev,
                    target,
                    depth,
                    include_payload,
                ));
            }
        }
    }
    for chunk in &hot.tail.chunks {
        for (idx, ev) in chunk.events().iter().enumerate() {
            if ev.origin == Some(target) {
                let seq = chunk.first_seq.plus(idx as u64);
                return Some(lineage_node_from_event(
                    seq,
                    ev,
                    target,
                    depth,
                    include_payload,
                ));
            }
        }
    }
    None
}

fn lineage_node_from_event(
    sequence: Sequence,
    ev: &kernel::Event,
    origin: Origin,
    depth: usize,
    include_payload: bool,
) -> LineageNode {
    LineageNode {
        origin,
        sequence: Some(sequence),
        source: Some(ev.source.clone()),
        stream: Some(ev.stream.clone()),
        kind: Some(ev.kind.clone()),
        version: Some(ev.version),
        key: ev.key.clone(),
        at: Some(ev.at),
        ingested_at: Some(ev.ingested_at),
        parent: ev.parent,
        payload: include_payload.then(|| ev.payload.as_slice().to_vec()),
        depth,
        missing: false,
    }
}

fn lineage_node_from_stored(
    stored: &StoredEvent,
    origin: Origin,
    depth: usize,
    include_payload: bool,
) -> LineageNode {
    lineage_node_from_event(
        stored.sequence,
        &stored.event,
        origin,
        depth,
        include_payload,
    )
}

fn lineage_node_from_meta(meta: BlockMetadataRow, origin: Origin, depth: usize) -> LineageNode {
    LineageNode {
        origin,
        sequence: Some(meta.sequence),
        source: Some(meta.source),
        stream: Some(meta.stream),
        kind: Some(meta.kind),
        version: Some(meta.version),
        key: meta.key,
        at: Some(meta.at),
        ingested_at: Some(meta.ingested_at),
        parent: meta.parent,
        payload: None,
        depth,
        missing: false,
    }
}

fn lineage_node_from_cached(
    block: &CachedBlock,
    row: usize,
    origin: Origin,
    depth: usize,
    include_payload: bool,
) -> LineageNode {
    if let Some(stored) = block.materialize_row(row) {
        return lineage_node_from_stored(&stored, origin, depth, include_payload);
    }
    LineageNode::missing(origin, depth)
}
