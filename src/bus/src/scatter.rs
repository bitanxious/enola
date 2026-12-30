//! Static-shard routing table and distributed scatter-gather query coordinator.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kernel::{
    AggregateError, AggregateQuery, AggregateResult, Cursor, FilterError, FilterExpr, FilterQuery,
    JournalReader, Key, NodeId, PartialAggregate, Query, StoredEvent, StreamId, stream_bucket,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::client::{BusClient, ClientError, HelloOptions};
use crate::identity::{NodePublicKey, NodeSecret, PeerRole};
use crate::server::{MAX_BUS_QUERY_LIMIT, execute_local_ordered_query};
use crate::wire::QuerySortOrder;

const DEFAULT_SCATTER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_HEDGE_DELAY: Duration = Duration::from_millis(50);

/// Errors returned while constructing a [`ShardMap`] or executing a scatter-gather query.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScatterError {
    #[error("shard map must define at least one shard route")]
    EmptyShardMap,
    #[error("duplicate shard id {0} in shard map")]
    DuplicateShardId(u16),
    #[error("shard {shard_id} has invalid bucket range {bucket_start}..={bucket_end}")]
    InvalidBucketRange {
        shard_id: u16,
        bucket_start: u8,
        bucket_end: u8,
    },
    #[error("bucket {bucket} is covered by both shard {first_shard} and shard {second_shard}")]
    BucketOverlap {
        bucket: u8,
        first_shard: u16,
        second_shard: u16,
    },
    #[error("bucket {bucket} is not covered by any shard")]
    BucketGap { bucket: u8 },
    #[error("filter error: {0}")]
    Filter(#[from] FilterError),
    #[error("aggregate error: {0}")]
    Aggregate(#[from] AggregateError),
    #[error("client secret is required for mTLS shard endpoint {0}")]
    MissingClientSecret(SocketAddr),
    #[error("shard {shard_id} query failed: {message}")]
    ShardFailed { shard_id: u16, message: String },
}

/// Network or local-socket address of a single shard node replica.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NodeEndpoint {
    /// Local Unix domain socket endpoint (primarily for co-located shards and tests).
    Unix { node_id: NodeId, path: PathBuf },
    /// Mutual-TLS TCP endpoint pinned to `server_key`.
    Mtls {
        node_id: NodeId,
        addr: SocketAddr,
        server_key: NodePublicKey,
    },
}

impl NodeEndpoint {
    /// Creates an mTLS endpoint deriving `node_id` directly from `server_key`.
    pub fn mtls(addr: SocketAddr, server_key: NodePublicKey) -> Self {
        Self::Mtls {
            node_id: server_key.node_id(),
            addr,
            server_key,
        }
    }

    /// Creates a Unix domain socket endpoint identified by `node_id`.
    pub fn unix(node_id: NodeId, path: impl Into<PathBuf>) -> Self {
        Self::Unix {
            node_id,
            path: path.into(),
        }
    }

    /// Returns the stable [`NodeId`] identifying this endpoint.
    pub const fn node_id(&self) -> NodeId {
        match self {
            Self::Unix { node_id, .. } | Self::Mtls { node_id, .. } => *node_id,
        }
    }
}

/// Static bucket-range ownership entry for one logical shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardRoute {
    pub shard_id: u16,
    pub bucket_start: u8,
    pub bucket_end: u8,
    pub primary: NodeEndpoint,
    pub read_replicas: Vec<NodeEndpoint>,
}

/// Validated static shard map covering all 256 stream buckets (`0..=255`) with O(1) lookup.
#[derive(Debug, Clone)]
pub struct ShardMap {
    bucket_to_route_idx: [usize; 256],
    bucket_to_shard: [u16; 256],
    routes: Vec<ShardRoute>,
}

impl ShardMap {
    /// Constructs and validates a [`ShardMap`], rejecting gaps, overlaps, and duplicate shard IDs.
    pub fn new(mut routes: Vec<ShardRoute>) -> Result<Self, ScatterError> {
        if routes.is_empty() {
            return Err(ScatterError::EmptyShardMap);
        }
        routes.sort_by_key(|r| r.shard_id);
        for pair in routes.windows(2) {
            if pair[0].shard_id == pair[1].shard_id {
                return Err(ScatterError::DuplicateShardId(pair[0].shard_id));
            }
        }

        let mut owner: [Option<(usize, u16)>; 256] = [None; 256];
        for (idx, route) in routes.iter().enumerate() {
            if route.bucket_start > route.bucket_end {
                return Err(ScatterError::InvalidBucketRange {
                    shard_id: route.shard_id,
                    bucket_start: route.bucket_start,
                    bucket_end: route.bucket_end,
                });
            }
            for b in route.bucket_start..=route.bucket_end {
                let slot = &mut owner[usize::from(b)];
                if let Some((_, first_shard)) = *slot {
                    return Err(ScatterError::BucketOverlap {
                        bucket: b,
                        first_shard,
                        second_shard: route.shard_id,
                    });
                }
                *slot = Some((idx, route.shard_id));
            }
        }

        let mut bucket_to_route_idx = [0usize; 256];
        let mut bucket_to_shard = [0u16; 256];
        for (b, slot) in owner.into_iter().enumerate() {
            let Some((route_idx, shard_id)) = slot else {
                return Err(ScatterError::BucketGap {
                    bucket: u8::try_from(b).unwrap_or(0),
                });
            };
            bucket_to_route_idx[b] = route_idx;
            bucket_to_shard[b] = shard_id;
        }

        Ok(Self {
            bucket_to_route_idx,
            bucket_to_shard,
            routes,
        })
    }

    /// Returns all configured shard routes ordered by `shard_id`.
    pub fn routes(&self) -> &[ShardRoute] {
        &self.routes
    }

    /// Returns the `[u16; 256]` bucket-to-shard lookup table.
    pub const fn bucket_table(&self) -> &[u16; 256] {
        &self.bucket_to_shard
    }

    /// Resolves the shard owning `bucket` in O(1).
    pub fn route_for_bucket(&self, bucket: u8) -> &ShardRoute {
        &self.routes[self.bucket_to_route_idx[usize::from(bucket)]]
    }

    /// Resolves the shard owning `stream` in O(1) via [`kernel::stream_bucket`].
    pub fn route_for_stream(&self, stream: &StreamId) -> &ShardRoute {
        self.route_for_bucket(stream_bucket(stream))
    }

    /// Returns the minimal subset of shards that can satisfy `filter` (all shards if unbounded).
    pub fn target_shards_for_filter(&self, filter: Option<&FilterExpr>) -> Vec<&ShardRoute> {
        let Some(expr) = filter else {
            return self.routes.iter().collect();
        };
        let Some(buckets) = extract_finite_buckets(expr) else {
            return self.routes.iter().collect();
        };
        let mut route_indices = BTreeSet::new();
        for bucket in buckets {
            route_indices.insert(self.bucket_to_route_idx[usize::from(bucket)]);
        }
        route_indices.into_iter().map(|i| &self.routes[i]).collect()
    }
}

/// Failure-handling policy when one or more shards fail during scatter-gather execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScatterPolicy {
    /// Fail the entire query if any targeted shard fails.
    #[default]
    Strict,
    /// Return merged partial results from healthy shards alongside `failed_shards`.
    BestEffort,
}

/// Diagnostic record identifying one shard that failed during a scatter-gather request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShardFailure {
    pub shard_id: u16,
    pub message: String,
}

/// Result wrapper returned by [`ScatterClient`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScatterOutcome<T> {
    pub data: T,
    pub partial: bool,
    pub failed_shards: Vec<ShardFailure>,
}

/// Configuration for a [`ScatterClient`] coordinator.
#[derive(Clone)]
pub struct ScatterConfig {
    pub policy: ScatterPolicy,
    pub timeout: Duration,
    pub hedge_delay: Duration,
    pub client_node_id: NodeId,
    pub client_secret: Option<Arc<NodeSecret>>,
    pub local_node: Option<(NodeId, Arc<dyn JournalReader>)>,
}

impl Default for ScatterConfig {
    fn default() -> Self {
        Self {
            policy: ScatterPolicy::Strict,
            timeout: DEFAULT_SCATTER_TIMEOUT,
            hedge_delay: DEFAULT_HEDGE_DELAY,
            client_node_id: NodeId::from_public_key(b"enola-scatter-coordinator"),
            client_secret: None,
            local_node: None,
        }
    }
}

type EndpointSlot = Arc<AsyncMutex<Option<BusClient>>>;

/// Distributed static-shard scatter-gather query client with hedged reads and local short-circuit.
pub struct ScatterClient {
    map: Arc<ShardMap>,
    config: ScatterConfig,
    pool: Mutex<HashMap<NodeEndpoint, EndpointSlot>>,
}

impl std::fmt::Debug for ScatterClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScatterClient")
            .field("shards", &self.map.routes().len())
            .field("policy", &self.config.policy)
            .field("timeout", &self.config.timeout)
            .finish_non_exhaustive()
    }
}

impl ScatterClient {
    /// Creates a new scatter-gather client over `map` using `config`.
    pub fn new(map: ShardMap, config: ScatterConfig) -> Self {
        Self {
            map: Arc::new(map),
            config,
            pool: Mutex::default(),
        }
    }

    /// Returns the underlying validated [`ShardMap`].
    pub fn shard_map(&self) -> &ShardMap {
        &self.map
    }

    /// Returns the configured [`ScatterPolicy`].
    pub const fn policy(&self) -> ScatterPolicy {
        self.config.policy
    }

    /// Executes an O(1) single-shard `latest` read for `stream`.
    pub async fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<ScatterOutcome<Vec<StoredEvent>>, ScatterError> {
        let route = self.map.route_for_stream(stream).clone();
        let stream_c = stream.clone();
        let limit_u32 = u32::try_from(limit.get().min(MAX_BUS_QUERY_LIMIT)).unwrap_or(u32::MAX);
        let res = self
            .dispatch_shard(
                &route,
                move |reader| {
                    let s = stream_c.clone();
                    async move {
                        tokio::task::spawn_blocking(move || reader.latest(&s, before, limit))
                            .await
                            .map_err(|_| "local latest task interrupted".to_owned())?
                            .map_err(|err| err.to_string())
                    }
                },
                {
                    let s = stream.clone();
                    move |client| {
                        let s = s.clone();
                        async move { client.latest(s, before, limit_u32).await }
                    }
                },
            )
            .await;
        self.wrap_single_shard(route.shard_id, res, Vec::new)
    }

    /// Executes an O(1) single-shard `find` read for `(stream, key)`.
    pub async fn find(
        &self,
        stream: &StreamId,
        key: &Key,
    ) -> Result<ScatterOutcome<Vec<StoredEvent>>, ScatterError> {
        let route = self.map.route_for_stream(stream).clone();
        let stream_c = stream.clone();
        let key_c = key.clone();
        let res = self
            .dispatch_shard(
                &route,
                move |reader| {
                    let s = stream_c.clone();
                    let k = key_c.clone();
                    async move {
                        tokio::task::spawn_blocking(move || reader.find(&s, &k))
                            .await
                            .map_err(|_| "local find task interrupted".to_owned())?
                            .map_err(|err| err.to_string())
                    }
                },
                {
                    let s = stream.clone();
                    let k = key.clone();
                    move |client| {
                        let s = s.clone();
                        let k = k.clone();
                        async move { client.find(s, k).await }
                    }
                },
            )
            .await;
        self.wrap_single_shard(route.shard_id, res, Vec::new)
    }

    /// Executes a flat [`Query`], routing in O(1) for single-stream queries or fanning out ordered reads.
    pub async fn query(
        &self,
        query: &Query,
    ) -> Result<ScatterOutcome<Vec<StoredEvent>>, ScatterError> {
        if let Some(stream) = &query.stream {
            let route = self.map.route_for_stream(stream).clone();
            let q_local = query.clone();
            let q_remote = query.clone();
            let res = self
                .dispatch_shard(
                    &route,
                    move |reader| {
                        let q = q_local.clone();
                        async move {
                            tokio::task::spawn_blocking(move || reader.query(&q))
                                .await
                                .map_err(|_| "local query task interrupted".to_owned())?
                                .map_err(|err| err.to_string())
                        }
                    },
                    move |client| {
                        let q = q_remote.clone();
                        async move { client.query(q).await }
                    },
                )
                .await;
            return self.wrap_single_shard(route.shard_id, res, Vec::new);
        }
        let fq = FilterQuery {
            filter: FilterExpr::from_query(query),
            view: kernel::BiTemporalView::default(),
            limit: query.limit,
            budget: kernel::QueryBudget::default(),
            allowed_sources: None,
        };
        self.query_ordered(&fq, QuerySortOrder::AtDesc).await
    }

    /// Lists all streams across every shard, deduplicating and sorting the merged result.
    pub async fn streams(&self) -> Result<ScatterOutcome<Vec<StreamId>>, ScatterError> {
        let routes: Vec<ShardRoute> = self.map.routes().to_vec();
        let (ok_results, failed_shards) = self
            .fan_out(
                routes,
                |reader| async move {
                    tokio::task::spawn_blocking(move || reader.streams())
                        .await
                        .map_err(|_| "local streams task interrupted".to_owned())?
                        .map_err(|err| err.to_string())
                },
                |client| async move { client.streams().await },
            )
            .await?;

        let mut set = BTreeSet::new();
        for (_, list) in ok_results {
            set.extend(list);
        }
        Ok(ScatterOutcome {
            data: set.into_iter().collect(),
            partial: !failed_shards.is_empty(),
            failed_shards,
        })
    }

    /// Fans out an ordered [`FilterQuery`] to targeted shards and performs an exact K-way merge.
    pub async fn query_ordered(
        &self,
        query: &FilterQuery,
        sort_order: QuerySortOrder,
    ) -> Result<ScatterOutcome<Vec<StoredEvent>>, ScatterError> {
        query.validate()?;
        let routes: Vec<ShardRoute> = self
            .map
            .target_shards_for_filter(query.filter.as_ref())
            .into_iter()
            .cloned()
            .collect();
        if routes.is_empty() {
            return Ok(ScatterOutcome {
                data: Vec::new(),
                partial: false,
                failed_shards: Vec::new(),
            });
        }

        let effective_limit = if query.limit == 0 || query.limit > MAX_BUS_QUERY_LIMIT {
            MAX_BUS_QUERY_LIMIT
        } else {
            query.limit
        };
        let mut shard_query = query.clone();
        shard_query.limit = effective_limit;

        let q_local = shard_query.clone();
        let q_remote = shard_query;
        let (ok_results, failed_shards) = self
            .fan_out(
                routes,
                move |reader| {
                    let q = q_local.clone();
                    async move {
                        tokio::task::spawn_blocking(move || {
                            execute_local_ordered_query(reader.as_ref(), q, sort_order)
                        })
                        .await
                        .map_err(|_| "local ordered query task interrupted".to_owned())?
                        .map_err(|err| err.to_string())
                    }
                },
                move |client| {
                    let q = q_remote.clone();
                    async move { client.query_ordered(q, sort_order).await }
                },
            )
            .await?;

        let merged = k_way_merge(ok_results, sort_order, effective_limit);
        Ok(ScatterOutcome {
            data: merged,
            partial: !failed_shards.is_empty(),
            failed_shards,
        })
    }

    /// Fans out an [`AggregateQuery`] (including sharded `FINAL`) and reduces partial monoid states.
    pub async fn aggregate(
        &self,
        query: &AggregateQuery,
    ) -> Result<ScatterOutcome<AggregateResult>, ScatterError> {
        query.validate()?;
        let mut acc = PartialAggregate::identity(query.spec)?;
        let routes: Vec<ShardRoute> = self
            .map
            .target_shards_for_filter(query.filter.as_ref())
            .into_iter()
            .cloned()
            .collect();
        if routes.is_empty() {
            return Ok(ScatterOutcome {
                data: acc.finalize(),
                partial: false,
                failed_shards: Vec::new(),
            });
        }

        let q_local = query.clone();
        let q_remote = query.clone();
        let (ok_results, failed_shards) = self
            .fan_out(
                routes,
                move |reader| {
                    let q = q_local.clone();
                    async move {
                        tokio::task::spawn_blocking(move || reader.aggregate_partial(&q))
                            .await
                            .map_err(|_| "local aggregate task interrupted".to_owned())?
                            .map_err(|err| err.to_string())
                    }
                },
                move |client| {
                    let q = q_remote.clone();
                    async move { client.aggregate_partial(q).await }
                },
            )
            .await?;

        for (_, partial) in ok_results {
            acc.merge(partial)?;
        }
        Ok(ScatterOutcome {
            data: acc.finalize(),
            partial: !failed_shards.is_empty(),
            failed_shards,
        })
    }

    fn wrap_single_shard<T>(
        &self,
        shard_id: u16,
        result: Result<T, String>,
        empty: impl FnOnce() -> T,
    ) -> Result<ScatterOutcome<T>, ScatterError> {
        match result {
            Ok(data) => Ok(ScatterOutcome {
                data,
                partial: false,
                failed_shards: Vec::new(),
            }),
            Err(message) => match self.config.policy {
                ScatterPolicy::Strict => Err(ScatterError::ShardFailed { shard_id, message }),
                ScatterPolicy::BestEffort => Ok(ScatterOutcome {
                    data: empty(),
                    partial: true,
                    failed_shards: vec![ShardFailure { shard_id, message }],
                }),
            },
        }
    }

    async fn fan_out<T, FL, FutL, FR, FutR>(
        &self,
        routes: Vec<ShardRoute>,
        local_op: FL,
        remote_op: FR,
    ) -> Result<(Vec<(u16, T)>, Vec<ShardFailure>), ScatterError>
    where
        T: Send + 'static,
        FL: Fn(Arc<dyn JournalReader>) -> FutL + Send + Sync + Clone + 'static,
        FutL: Future<Output = Result<T, String>> + Send + 'static,
        FR: Fn(BusClient) -> FutR + Send + Sync + Clone + 'static,
        FutR: Future<Output = Result<T, ClientError>> + Send + 'static,
    {
        let mut futures = Vec::with_capacity(routes.len());
        for route in routes {
            let l_op = local_op.clone();
            let r_op = remote_op.clone();
            futures.push(async move {
                let shard_id = route.shard_id;
                let res = self.dispatch_shard(&route, l_op, r_op).await;
                (shard_id, res)
            });
        }

        let mut ok_results = Vec::with_capacity(futures.len());
        let mut failed_shards = Vec::new();
        for (shard_id, outcome) in join_all_bounded(futures).await {
            match outcome {
                Ok(val) => ok_results.push((shard_id, val)),
                Err(message) => failed_shards.push(ShardFailure { shard_id, message }),
            }
        }
        failed_shards.sort_by_key(|f| f.shard_id);
        if !failed_shards.is_empty() && self.config.policy == ScatterPolicy::Strict {
            let first = failed_shards.swap_remove(0);
            return Err(ScatterError::ShardFailed {
                shard_id: first.shard_id,
                message: first.message,
            });
        }
        ok_results.sort_by_key(|(id, _)| *id);
        Ok((ok_results, failed_shards))
    }

    async fn dispatch_shard<T, FL, FutL, FR, FutR>(
        &self,
        route: &ShardRoute,
        local_op: FL,
        remote_op: FR,
    ) -> Result<T, String>
    where
        T: Send + 'static,
        FL: Fn(Arc<dyn JournalReader>) -> FutL,
        FutL: Future<Output = Result<T, String>>,
        FR: Fn(BusClient) -> FutR + Send + Sync + Clone + 'static,
        FutR: Future<Output = Result<T, ClientError>> + Send + 'static,
    {
        if let Some((local_id, reader)) = &self.config.local_node {
            let is_local = route.primary.node_id() == *local_id
                || route
                    .read_replicas
                    .iter()
                    .any(|ep| ep.node_id() == *local_id);
            if is_local {
                return timeout(self.config.timeout, local_op(Arc::clone(reader)))
                    .await
                    .map_err(|_| "local shard query timed out".to_owned())?;
            }
        }

        let rpc_timeout = self.config.timeout;
        let hedge_delay = self.config.hedge_delay;
        timeout(
            rpc_timeout,
            self.dispatch_hedged(route, hedge_delay, remote_op),
        )
        .await
        .map_err(|_| {
            format!(
                "shard {} timed out after {}ms",
                route.shard_id,
                rpc_timeout.as_millis()
            )
        })?
    }

    async fn dispatch_hedged<T, FR, FutR>(
        &self,
        route: &ShardRoute,
        hedge_delay: Duration,
        remote_op: FR,
    ) -> Result<T, String>
    where
        T: Send + 'static,
        FR: Fn(BusClient) -> FutR + Send + Sync + Clone + 'static,
        FutR: Future<Output = Result<T, ClientError>> + Send + 'static,
    {
        if route.read_replicas.is_empty() {
            return self.call_endpoint(&route.primary, &remote_op).await;
        }

        let primary_slot = self.endpoint_slot(&route.primary);
        let primary_ep = route.primary.clone();
        let client_node_id = self.config.client_node_id;
        let client_secret = self.config.client_secret.clone();
        let op_p = remote_op.clone();

        let mut set: JoinSet<Result<T, String>> = JoinSet::new();
        set.spawn(async move {
            call_endpoint_slot(
                primary_slot,
                primary_ep,
                client_node_id,
                client_secret,
                op_p,
            )
            .await
        });

        let mut last_err = String::new();
        let primary_first = tokio::select! {
            joined = set.join_next() => joined,
            () = sleep(hedge_delay) => None,
        };
        if let Some(joined) = primary_first {
            match joined {
                Ok(Ok(val)) => return Ok(val),
                Ok(Err(err)) => last_err = err,
                Err(err) => last_err = err.to_string(),
            }
        }

        for replica in &route.read_replicas {
            let slot = self.endpoint_slot(replica);
            let ep = replica.clone();
            let nid = self.config.client_node_id;
            let sec = self.config.client_secret.clone();
            let op_r = remote_op.clone();
            set.spawn(async move { call_endpoint_slot(slot, ep, nid, sec, op_r).await });
        }

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(val)) => {
                    set.abort_all();
                    return Ok(val);
                }
                Ok(Err(err)) => last_err = err,
                Err(err) => last_err = err.to_string(),
            }
        }
        Err(if last_err.is_empty() {
            "all shard replicas failed".to_owned()
        } else {
            last_err
        })
    }

    fn endpoint_slot(&self, endpoint: &NodeEndpoint) -> EndpointSlot {
        let mut guard = self.pool.lock();
        Arc::clone(
            guard
                .entry(endpoint.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(None))),
        )
    }

    async fn call_endpoint<T, FR, FutR>(
        &self,
        endpoint: &NodeEndpoint,
        remote_op: &FR,
    ) -> Result<T, String>
    where
        FR: Fn(BusClient) -> FutR + Clone,
        FutR: Future<Output = Result<T, ClientError>>,
    {
        let slot = self.endpoint_slot(endpoint);
        call_endpoint_slot(
            slot,
            endpoint.clone(),
            self.config.client_node_id,
            self.config.client_secret.clone(),
            remote_op.clone(),
        )
        .await
    }
}

async fn call_endpoint_slot<T, FR, FutR>(
    slot: EndpointSlot,
    endpoint: NodeEndpoint,
    client_node_id: NodeId,
    client_secret: Option<Arc<NodeSecret>>,
    remote_op: FR,
) -> Result<T, String>
where
    FR: Fn(BusClient) -> FutR,
    FutR: Future<Output = Result<T, ClientError>>,
{
    let client = get_or_connect(&slot, &endpoint, client_node_id, client_secret.as_deref()).await?;
    match remote_op(client.clone()).await {
        Ok(val) => Ok(val),
        Err(ClientError::Transport(err)) => {
            invalidate_endpoint(&slot, &client).await;
            Err(err.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

async fn get_or_connect(
    slot: &EndpointSlot,
    endpoint: &NodeEndpoint,
    client_node_id: NodeId,
    client_secret: Option<&NodeSecret>,
) -> Result<BusClient, String> {
    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref()
        && !existing.is_closed()
    {
        return Ok(existing.clone());
    }
    let hello = HelloOptions {
        node_id: client_node_id,
        role: PeerRole::Admin,
        instance: None,
        manifest: None,
    };
    let connected = match endpoint {
        NodeEndpoint::Unix { path, .. } => BusClient::connect_unix(path, hello)
            .await
            .map_err(|err| err.to_string())?,
        NodeEndpoint::Mtls {
            addr, server_key, ..
        } => {
            let secret = client_secret
                .ok_or_else(|| ScatterError::MissingClientSecret(*addr).to_string())?;
            BusClient::connect_mtls(*addr, secret, *server_key, hello)
                .await
                .map_err(|err| err.to_string())?
        }
    };
    *guard = Some(connected.clone());
    Ok(connected)
}

async fn invalidate_endpoint(slot: &EndpointSlot, broken: &BusClient) {
    let mut guard = slot.lock().await;
    if guard.as_ref().is_some_and(BusClient::is_closed) {
        *guard = None;
    } else if guard
        .as_ref()
        .is_some_and(|c| c.server_node_id() == broken.server_node_id())
    {
        broken.close();
        *guard = None;
    }
}

async fn join_all_bounded<T, Fut>(futures: Vec<Fut>) -> Vec<T>
where
    Fut: Future<Output = T>,
{
    let mut out = Vec::with_capacity(futures.len());
    let mut pinned: Vec<std::pin::Pin<Box<Fut>>> = futures.into_iter().map(Box::pin).collect();
    if pinned.len() <= 1 {
        if let Some(fut) = pinned.pop() {
            out.push(fut.await);
        }
        return out;
    }
    let mut remaining: Vec<(usize, std::pin::Pin<Box<Fut>>)> =
        pinned.into_iter().enumerate().collect();
    let mut slots: Vec<Option<T>> = (0..remaining.len()).map(|_| None).collect();
    while !remaining.is_empty() {
        let (val, idx) = poll_any(&mut remaining).await;
        slots[idx] = Some(val);
    }
    for slot in slots.into_iter().flatten() {
        out.push(slot);
    }
    out
}

async fn poll_any<T, Fut: Future<Output = T>>(
    items: &mut Vec<(usize, std::pin::Pin<Box<Fut>>)>,
) -> (T, usize) {
    std::future::poll_fn(|cx| {
        for pos in 0..items.len() {
            if let std::task::Poll::Ready(val) = items[pos].1.as_mut().poll(cx) {
                let (orig_idx, _) = items.swap_remove(pos);
                return std::task::Poll::Ready((val, orig_idx));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

fn extract_finite_buckets(expr: &FilterExpr) -> Option<Vec<u8>> {
    match expr {
        FilterExpr::Stream { stream } => Some(vec![stream_bucket(stream)]),
        FilterExpr::And { items } => {
            let mut acc: Option<BTreeSet<u8>> = None;
            for item in items {
                if let Some(sub) = extract_finite_buckets(item) {
                    let sub_set: BTreeSet<u8> = sub.into_iter().collect();
                    acc = Some(match acc {
                        None => sub_set,
                        Some(cur) => cur.intersection(&sub_set).copied().collect(),
                    });
                }
            }
            acc.map(|set| set.into_iter().collect())
        }
        FilterExpr::Or { items } => {
            if items.is_empty() {
                return Some(Vec::new());
            }
            let mut union = BTreeSet::new();
            for item in items {
                let sub = extract_finite_buckets(item)?;
                union.extend(sub);
            }
            Some(union.into_iter().collect())
        }
        _ => None,
    }
}

type AtDescMergeKey = (
    Reverse<i64>,
    Reverse<Option<[u8; 16]>>,
    Reverse<Option<u64>>,
    u16,
    Reverse<u64>,
);

#[derive(PartialEq, Eq)]
struct AtDescCursor {
    key: AtDescMergeKey,
    stream_idx: usize,
    row_idx: usize,
}

impl PartialOrd for AtDescCursor {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AtDescCursor {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.stream_idx.cmp(&self.stream_idx))
            .then_with(|| other.row_idx.cmp(&self.row_idx))
    }
}

#[inline]
fn at_desc_merge_key(shard_id: u16, stored: &StoredEvent) -> AtDescMergeKey {
    (
        Reverse(stored.event.at.as_millis()),
        Reverse(stored.event.origin.map(|o| *o.node.as_bytes())),
        Reverse(stored.event.origin.map(|o| o.sequence.get())),
        shard_id,
        Reverse(stored.sequence.get()),
    )
}

#[derive(PartialEq, Eq)]
struct SeqAscCursor {
    seq: u64,
    shard_id: u16,
    stream_idx: usize,
    row_idx: usize,
}

impl PartialOrd for SeqAscCursor {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SeqAscCursor {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .seq
            .cmp(&self.seq)
            .then_with(|| other.shard_id.cmp(&self.shard_id))
            .then_with(|| other.stream_idx.cmp(&self.stream_idx))
            .then_with(|| other.row_idx.cmp(&self.row_idx))
    }
}

fn k_way_merge(
    mut streams: Vec<(u16, Vec<StoredEvent>)>,
    sort_order: QuerySortOrder,
    limit: usize,
) -> Vec<StoredEvent> {
    if limit == 0 || streams.is_empty() {
        return Vec::new();
    }
    if streams.len() == 1 {
        let mut rows = streams.swap_remove(0).1;
        rows.truncate(limit);
        return rows;
    }

    let mut owned: Vec<(u16, Vec<Option<StoredEvent>>)> = streams
        .into_iter()
        .map(|(sid, rows)| (sid, rows.into_iter().map(Some).collect()))
        .collect();
    let total_avail: usize = owned.iter().map(|(_, r)| r.len()).sum();
    let mut out = Vec::with_capacity(limit.min(total_avail));

    match sort_order {
        QuerySortOrder::AtDesc => {
            let mut heap: BinaryHeap<AtDescCursor> = BinaryHeap::with_capacity(owned.len());
            for (s_idx, (shard_id, rows)) in owned.iter().enumerate() {
                if let Some(Some(first)) = rows.first() {
                    heap.push(AtDescCursor {
                        key: at_desc_merge_key(*shard_id, first),
                        stream_idx: s_idx,
                        row_idx: 0,
                    });
                }
            }
            while out.len() < limit
                && let Some(cur) = heap.pop()
            {
                let (shard_id, rows) = &mut owned[cur.stream_idx];
                if let Some(ev) = rows[cur.row_idx].take() {
                    out.push(ev);
                }
                let next_idx = cur.row_idx + 1;
                if let Some(Some(next_ev)) = rows.get(next_idx) {
                    heap.push(AtDescCursor {
                        key: at_desc_merge_key(*shard_id, next_ev),
                        stream_idx: cur.stream_idx,
                        row_idx: next_idx,
                    });
                }
            }
        }
        QuerySortOrder::SequenceAsc => {
            let mut heap: BinaryHeap<SeqAscCursor> = BinaryHeap::with_capacity(owned.len());
            for (s_idx, (shard_id, rows)) in owned.iter().enumerate() {
                if let Some(Some(first)) = rows.first() {
                    heap.push(SeqAscCursor {
                        seq: first.sequence.get(),
                        shard_id: *shard_id,
                        stream_idx: s_idx,
                        row_idx: 0,
                    });
                }
            }
            while out.len() < limit
                && let Some(cur) = heap.pop()
            {
                let (shard_id, rows) = &mut owned[cur.stream_idx];
                if let Some(ev) = rows[cur.row_idx].take() {
                    out.push(ev);
                }
                let next_idx = cur.row_idx + 1;
                if let Some(Some(next_ev)) = rows.get(next_idx) {
                    heap.push(SeqAscCursor {
                        seq: next_ev.sequence.get(),
                        shard_id: *shard_id,
                        stream_idx: cur.stream_idx,
                        row_idx: next_idx,
                    });
                }
            }
        }
    }
    out
}
