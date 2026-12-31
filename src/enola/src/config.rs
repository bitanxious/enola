#[cfg(feature = "mesh")]
use std::collections::HashMap;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
#[cfg(feature = "mesh")]
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
#[cfg(feature = "mesh")]
use bus::{
    NodeEndpoint, NodePublicKey, NodeSecret, PeerPolicy, PeerRole, RelayEndpoint, ScatterPolicy,
    ShardMap, ShardRoute, TrustedPeers,
};
use clap::ValueEnum;
#[cfg(feature = "chat-codecs")]
use codec::DictId;
use kernel::{
    Capabilities, Config, FilterExpr, InstanceName, KernelConfig, Kind, ModuleConfig, Shape, Stream,
};
#[cfg(feature = "mesh")]
use parking_lot::RwLock;
use serde::Deserialize;
use store::{
    CompiledFilter, DEFAULT_BLOCK_CACHE_MAX_BYTES, DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES,
    DEFAULT_KEY_FILTER_CACHE_MAX_BYTES, DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES,
    DEFAULT_READER_CACHE_MAX_BYTES, PartitionSpec, RetentionPolicy, StoreConfig,
};
#[cfg(feature = "files")]
use store::{
    DEFAULT_CHUNK_SIZE, DEFAULT_LARGE_BLOB_THRESHOLD, DEFAULT_PACK_TARGET_BYTES, FileStoreConfig,
};
#[cfg(feature = "mesh")]
use store::{
    DurabilityMode, PeerNodeBackend, PeerNodeConfig, PeerTarget, PlacementPolicy, R2Config,
    TieringPolicy,
};

use crate::http::{HttpTlsConfig, sha256_bytes};
use crate::http_client::validate_webhook_url;
use crate::shapes::{JsonShape, validate_field_path};

pub const MAX_NODE_THREADS: usize = 256;

#[cfg(feature = "mesh")]
const DEFAULT_RPC_TIMEOUT_SECS: u64 = 30;
#[cfg(feature = "mesh")]
const DEFAULT_HEDGE_DELAY_MS: u64 = 50;
#[cfg(feature = "mesh")]
const DEFAULT_READ_CACHE_BYTES: u64 = 512 << 20;
#[cfg(feature = "mesh")]
const DEFAULT_DEDUP_WINDOW: usize = 100_000;
const MIN_API_TOKEN_BYTES: usize = 16;
const DEFAULT_API_MAX_CONNS: usize = 128;
const DEFAULT_API_MAX_UPLOADS: usize = 16;
const DEFAULT_API_MAX_EVENTS_MIB: u64 = 64;
const DEFAULT_API_MAX_FILE_MIB: u64 = 2_048;
pub const DEFAULT_API_MAX_STREAM_CONNS: usize = 256;
pub const DEFAULT_STREAM_MAX_REPLAY_LAG: u64 = 100_000;
pub const DEFAULT_STREAM_MAX_TTL_SECS: u64 = 86_400;
pub const DEFAULT_STREAM_AUTH_RECHECK_SECS: u64 = 60;
pub const DEFAULT_RULE_WEBHOOK_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_RULE_WEBHOOK_MAX_RPS: u32 = 50;
pub const DEFAULT_RULE_CIRCUIT_BREAKER_FAILURES: u32 = 5;
pub const DEFAULT_RULE_CIRCUIT_BREAKER_COOLDOWN_SECS: u64 = 30;
pub const DEFAULT_RULE_DLQ_MAX_ENTRIES: usize = 1_000;
#[cfg(feature = "mesh")]
const DEFAULT_REMOTE_DELETE_GRACE_SECS: u64 = 600;
#[cfg(feature = "mesh")]
const DEFAULT_MAX_READER_POLL_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct NodeConfig {
    pub node: NodeSection,
    pub api: Option<ApiSection>,
    pub shapes: Vec<ShapeConfig>,
    pub rules: Vec<RuleConfig>,
    pub kernel: KernelConfig,
    pub modules: BTreeMap<InstanceName, ModuleConfig>,
    pub storage: StorageSection,
    #[cfg(feature = "mesh")]
    pub cluster: ClusterSection,
    #[cfg(feature = "mesh")]
    pub r2: Option<R2Section>,
    #[cfg(feature = "mesh")]
    pub relay: RelaySection,
    pub maintenance: MaintenanceSection,
    #[cfg(feature = "mesh")]
    pub tiering: TieringPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiSection {
    pub listen: SocketAddr,
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    #[serde(default)]
    pub allow_insecure_non_loopback: bool,
    #[serde(default = "default_api_max_conns")]
    pub max_connections: usize,
    #[serde(default = "default_api_max_uploads")]
    pub max_concurrent_uploads: usize,
    #[serde(default = "default_api_max_events_mib")]
    pub max_events_body_mib: u64,
    #[serde(default = "default_api_max_file_mib")]
    pub max_file_upload_mib: u64,
    #[serde(default = "default_api_max_stream_conns")]
    pub max_stream_connections: usize,
    #[serde(default = "default_stream_max_replay_lag")]
    pub stream_max_replay_lag: u64,
    #[serde(default = "default_stream_max_ttl_secs")]
    pub stream_max_ttl_secs: u64,
    #[serde(default = "default_stream_auth_recheck_secs")]
    pub stream_auth_recheck_secs: u64,
    #[serde(default)]
    pub tokens: Vec<ApiTokenConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiTokenConfig {
    pub name: String,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub allowed_sources: Option<Vec<InstanceName>>,
}

#[derive(Debug, Clone)]
pub struct ResolvedApiToken {
    pub name: String,
    pub sha256: [u8; 32],
    pub capabilities: Capabilities,
    pub allowed_sources: Option<Vec<InstanceName>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShapeConfig {
    pub kind: Kind,
    #[serde(default = "default_shape_version")]
    pub version: u16,
    #[serde(default)]
    pub text_fields: Vec<String>,
    #[serde(default)]
    pub sender_field: Option<String>,
    #[serde(default)]
    pub file_hash_fields: Vec<String>,
    #[serde(default)]
    pub dedup_field: Option<String>,
}

/// Initial journal cursor position for a declarative rule subscriber.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleStartPosition {
    #[default]
    Earliest,
    Latest,
}

/// Event subscription scope for a declarative rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RuleInterestConfig {
    pub source: Option<InstanceName>,
    pub stream: Option<Stream>,
    pub kinds: Vec<Kind>,
}

/// Derived-event emission specification for a declarative rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleEmitConfig {
    pub kind: Kind,
    #[serde(default = "default_shape_version")]
    pub version: u16,
    #[serde(default)]
    pub stream: Option<Stream>,
    #[serde(default)]
    pub payload_template: Option<String>,
}

/// Live-only webhook target configuration for a declarative rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleWebhookConfig {
    pub url: String,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default = "default_rule_webhook_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_rule_webhook_max_rps")]
    pub max_requests_per_sec: u32,
    #[serde(default = "default_rule_cb_failures")]
    pub circuit_breaker_failures: u32,
    #[serde(default = "default_rule_cb_cooldown_secs")]
    pub circuit_breaker_cooldown_secs: u64,
    #[serde(default = "default_rule_dlq_max_entries")]
    pub dlq_max_entries: usize,
    #[serde(default)]
    pub allow_private_ips: bool,
}

/// Declarative rule executed as a built-in kernel subscriber.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleConfig {
    pub name: InstanceName,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub start_position: RuleStartPosition,
    #[serde(default)]
    pub interest: RuleInterestConfig,
    #[serde(default)]
    pub match_expr: Option<FilterExpr>,
    #[serde(default)]
    pub emit: Option<RuleEmitConfig>,
    #[serde(default)]
    pub webhook: Option<RuleWebhookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct NodeSection {
    pub data_dir: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    pub key_path: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    pub socket: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    pub listen: Option<SocketAddr>,
    pub metrics_listen: Option<SocketAddr>,
    pub log_format: LogFormat,
    pub max_threads: Option<usize>,
    pub partition: PartitionSpec,
    pub initial_epoch: u64,
    #[cfg(feature = "chat-codecs")]
    pub active_chat2_dict: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct StorageSection {
    pub wal_rotate_bytes: u64,
    pub block_events: usize,
    pub l0_compaction_trigger: usize,
    pub l1_compaction_trigger: usize,
    pub l2_bucket_compaction_trigger: usize,
    pub compaction_workers: usize,
    pub reader_cache_entries: usize,
    pub block_cache_entries: usize,
    pub posting_page_cache_entries: usize,
    pub ingested_page_cache_entries: usize,
    pub key_filter_cache_entries: usize,
    pub reader_cache_max_bytes: usize,
    pub block_cache_max_bytes: usize,
    pub posting_page_cache_max_bytes: usize,
    pub ingested_page_cache_max_bytes: usize,
    pub key_filter_cache_max_bytes: usize,
    pub text_codec: String,
    pub retention: RetentionPolicy,
    #[cfg(feature = "files")]
    pub pack_target_bytes: u64,
    #[cfg(feature = "files")]
    pub large_blob_threshold: usize,
    #[cfg(feature = "files")]
    pub chunk_size: usize,
    #[cfg(feature = "files")]
    pub sync_per_blob: bool,
    #[cfg(feature = "mesh")]
    pub hydrated_cache_max_bytes: u64,
    #[cfg(feature = "mesh")]
    pub read_cache_max_bytes: u64,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedPeerConfig {
    pub public_key: NodePublicKey,
    pub role: PeerRole,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoragePeerConfig {
    pub name: String,
    pub addr: SocketAddr,
    pub public_key: NodePublicKey,
    #[serde(default = "default_peer_weight")]
    pub weight: u32,
    #[serde(default)]
    pub zone: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DurabilityKind {
    #[default]
    LocalThenAsync,
    SyncRemote,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShardEndpointConfig {
    #[serde(default)]
    pub unix: Option<PathBuf>,
    #[serde(default)]
    pub addr: Option<SocketAddr>,
    #[serde(default)]
    pub server_key: Option<NodePublicKey>,
    #[serde(default)]
    pub node_id: Option<String>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShardRouteConfig {
    pub shard_id: u16,
    pub bucket_start: u8,
    pub bucket_end: u8,
    pub primary: ShardEndpointConfig,
    #[serde(default)]
    pub read_replicas: Vec<ShardEndpointConfig>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ClusterSection {
    pub trusted_peers: Vec<TrustedPeerConfig>,
    pub storage_peers: Vec<StoragePeerConfig>,
    pub vps_replicas: usize,
    pub use_r2: bool,
    pub durability: DurabilityKind,
    pub min_sync_replicas: usize,
    pub hedge_delay_ms: u64,
    pub shards: Vec<ShardRouteConfig>,
    pub scatter_policy: ScatterPolicy,
    pub scatter_timeout_secs: u64,
    pub scatter_hedge_delay_ms: u64,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct R2Section {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_r2_region")]
    pub region: String,
    pub access_key_env: String,
    pub secret_key_env: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayEndpointConfig {
    pub unix: Option<PathBuf>,
    pub addr: Option<SocketAddr>,
    pub server_key: Option<NodePublicKey>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayTargetConfig {
    pub name: String,
    pub endpoints: Vec<RelayEndpointConfig>,
    pub max_bandwidth_bps: Option<u64>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RelaySection {
    pub dedup_window_capacity: usize,
    pub enforce_media_present: bool,
    pub targets: Vec<RelayTargetConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct MaintenanceSection {
    pub enabled: bool,
    pub seal_interval_secs: u64,
    pub compact_interval_secs: u64,
    pub retention_interval_secs: u64,
    #[cfg(feature = "files")]
    pub pack_seal_interval_secs: u64,
    #[cfg(feature = "mesh")]
    pub scrub_interval_secs: u64,
    #[cfg(feature = "mesh")]
    pub tier_interval_secs: u64,
    #[cfg(feature = "mesh")]
    pub remote_delete_grace_secs: u64,
    #[cfg(feature = "mesh")]
    pub max_reader_poll_secs: u64,
}

impl ApiSection {
    /// Builds a default HTTP API section targeting `listen` with no configured tokens.
    pub const fn with_listen(listen: SocketAddr) -> Self {
        Self {
            listen,
            tls_cert: None,
            tls_key: None,
            allow_insecure_non_loopback: false,
            max_connections: DEFAULT_API_MAX_CONNS,
            max_concurrent_uploads: DEFAULT_API_MAX_UPLOADS,
            max_events_body_mib: DEFAULT_API_MAX_EVENTS_MIB,
            max_file_upload_mib: DEFAULT_API_MAX_FILE_MIB,
            max_stream_connections: DEFAULT_API_MAX_STREAM_CONNS,
            stream_max_replay_lag: DEFAULT_STREAM_MAX_REPLAY_LAG,
            stream_max_ttl_secs: DEFAULT_STREAM_MAX_TTL_SECS,
            stream_auth_recheck_secs: DEFAULT_STREAM_AUTH_RECHECK_SECS,
            tokens: Vec::new(),
        }
    }
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            data_dir: None,
            #[cfg(feature = "mesh")]
            key_path: None,
            #[cfg(feature = "mesh")]
            socket: None,
            #[cfg(feature = "mesh")]
            listen: None,
            metrics_listen: None,
            log_format: LogFormat::Pretty,
            max_threads: None,
            partition: PartitionSpec::default(),
            initial_epoch: 1,
            #[cfg(feature = "chat-codecs")]
            active_chat2_dict: None,
        }
    }
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            wal_rotate_bytes: 16 << 20,
            block_events: 512,
            l0_compaction_trigger: 4,
            l1_compaction_trigger: 4,
            l2_bucket_compaction_trigger: 4,
            compaction_workers: 0,
            reader_cache_entries: 4_096,
            block_cache_entries: 8_192,
            posting_page_cache_entries: 8_192,
            ingested_page_cache_entries: 4_096,
            key_filter_cache_entries: 4_096,
            reader_cache_max_bytes: DEFAULT_READER_CACHE_MAX_BYTES,
            block_cache_max_bytes: DEFAULT_BLOCK_CACHE_MAX_BYTES,
            posting_page_cache_max_bytes: DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES,
            ingested_page_cache_max_bytes: DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES,
            key_filter_cache_max_bytes: DEFAULT_KEY_FILTER_CACHE_MAX_BYTES,
            text_codec: "zstd".to_owned(),
            retention: RetentionPolicy::default(),
            #[cfg(feature = "files")]
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES,
            #[cfg(feature = "files")]
            large_blob_threshold: DEFAULT_LARGE_BLOB_THRESHOLD,
            #[cfg(feature = "files")]
            chunk_size: DEFAULT_CHUNK_SIZE,
            #[cfg(feature = "files")]
            sync_per_blob: true,
            #[cfg(feature = "mesh")]
            hydrated_cache_max_bytes: DEFAULT_READ_CACHE_BYTES,
            #[cfg(feature = "mesh")]
            read_cache_max_bytes: DEFAULT_READ_CACHE_BYTES,
        }
    }
}

#[cfg(feature = "mesh")]
impl Default for ClusterSection {
    fn default() -> Self {
        Self {
            trusted_peers: Vec::new(),
            storage_peers: Vec::new(),
            vps_replicas: 2,
            use_r2: false,
            durability: DurabilityKind::LocalThenAsync,
            min_sync_replicas: 1,
            hedge_delay_ms: DEFAULT_HEDGE_DELAY_MS,
            shards: Vec::new(),
            scatter_policy: ScatterPolicy::Strict,
            scatter_timeout_secs: DEFAULT_RPC_TIMEOUT_SECS,
            scatter_hedge_delay_ms: DEFAULT_HEDGE_DELAY_MS,
        }
    }
}

#[cfg(feature = "mesh")]
impl Default for RelaySection {
    fn default() -> Self {
        Self {
            dedup_window_capacity: DEFAULT_DEDUP_WINDOW,
            enforce_media_present: true,
            targets: Vec::new(),
        }
    }
}

impl Default for MaintenanceSection {
    fn default() -> Self {
        Self {
            enabled: true,
            seal_interval_secs: 30,
            compact_interval_secs: 60,
            retention_interval_secs: 3_600,
            #[cfg(feature = "files")]
            pack_seal_interval_secs: 300,
            #[cfg(feature = "mesh")]
            scrub_interval_secs: 3_600,
            #[cfg(feature = "mesh")]
            tier_interval_secs: 3_600,
            #[cfg(feature = "mesh")]
            remote_delete_grace_secs: DEFAULT_REMOTE_DELETE_GRACE_SECS,
            #[cfg(feature = "mesh")]
            max_reader_poll_secs: DEFAULT_MAX_READER_POLL_SECS,
        }
    }
}

impl FromStr for NodeConfig {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let cfg = Self::parse_unvalidated(text)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

impl NodeConfig {
    /// Parses TOML node configuration without running cross-field validation.
    pub fn parse_unvalidated(text: &str) -> Result<Self> {
        toml::from_str(text).context("failed to parse node configuration")
    }

    /// Reads and parses a TOML node configuration file without running cross-field validation.
    pub fn load_unvalidated(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        Self::parse_unvalidated(&text)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let cfg = Self::load_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.kernel
            .validate()
            .context("invalid [kernel] configuration")?;
        if self.node.partition.bucket_start > self.node.partition.bucket_end {
            return Err(anyhow!(
                "invalid partition bucket range {}..={}",
                self.node.partition.bucket_start,
                self.node.partition.bucket_end
            ));
        }
        if let Some(threads) = self.node.max_threads
            && !(1..=MAX_NODE_THREADS).contains(&threads)
        {
            return Err(anyhow!(
                "node.maxThreads must be between 1 and {MAX_NODE_THREADS}"
            ));
        }
        #[cfg(feature = "chat-codecs")]
        if let Some(hex) = &self.node.active_chat2_dict {
            DictId::from_str(hex).map_err(|_| anyhow!("invalid activeChat2Dict hex: {hex}"))?;
        }
        self.validate_storage()?;
        #[cfg(feature = "mesh")]
        self.validate_mesh()?;
        if let Some(api) = &self.api {
            validate_api_section(api)?;
        }
        validate_shapes(&self.shapes)?;
        validate_rules(&self.rules)?;
        self.validate_rule_collisions()?;
        Ok(())
    }

    #[cfg(feature = "mesh")]
    fn validate_mesh(&self) -> Result<()> {
        if self.cluster.durability == DurabilityKind::SyncRemote
            && self.cluster.min_sync_replicas == 0
        {
            return Err(anyhow!(
                "cluster.minSyncReplicas must be >= 1 when durability = syncRemote"
            ));
        }
        for peer in &self.cluster.trusted_peers {
            if let Some(caps) = &peer.capabilities {
                let _ = parse_capabilities(caps)?;
            }
        }
        for target in &self.relay.targets {
            if target.name.is_empty() || target.endpoints.is_empty() {
                return Err(anyhow!(
                    "relay target {:?} must have a name and at least one endpoint",
                    target.name
                ));
            }
            for ep in &target.endpoints {
                let _ = ep.to_relay_endpoint()?;
            }
        }
        if !self.cluster.shards.is_empty() {
            if self.cluster.scatter_timeout_secs == 0 {
                return Err(anyhow!("cluster.scatterTimeoutSecs must be positive"));
            }
            let _ = self.build_shard_map()?;
        }
        if self.maintenance.remote_delete_grace_secs
            < self.maintenance.max_reader_poll_secs.saturating_mul(2)
        {
            return Err(anyhow!(
                "maintenance.remoteDeleteGraceSecs ({}) must be >= 2 * maintenance.maxReaderPollSecs ({})",
                self.maintenance.remote_delete_grace_secs,
                self.maintenance.max_reader_poll_secs
            ));
        }
        Ok(())
    }

    /// Builds a validated [`ShardMap`] when `cluster.shards` is configured.
    #[cfg(feature = "mesh")]
    pub fn build_shard_map(&self) -> Result<Option<ShardMap>> {
        if self.cluster.shards.is_empty() {
            return Ok(None);
        }
        let mut routes = Vec::with_capacity(self.cluster.shards.len());
        for cfg in &self.cluster.shards {
            let primary = cfg.primary.to_node_endpoint()?;
            let mut replicas = Vec::with_capacity(cfg.read_replicas.len());
            for rep in &cfg.read_replicas {
                replicas.push(rep.to_node_endpoint()?);
            }
            routes.push(ShardRoute {
                shard_id: cfg.shard_id,
                bucket_start: cfg.bucket_start,
                bucket_end: cfg.bucket_end,
                primary,
                read_replicas: replicas,
            });
        }
        ShardMap::new(routes)
            .map(Some)
            .map_err(|err| anyhow!("invalid cluster.shards: {err}"))
    }

    fn validate_storage(&self) -> Result<()> {
        if self.storage.block_events == 0 {
            return Err(anyhow!("storage.blockEvents must be positive"));
        }
        if self.storage.wal_rotate_bytes < 1_024 {
            return Err(anyhow!("storage.walRotateBytes must be at least 1024"));
        }
        if let Some(ttl_ms) = self.storage.retention.ttl_ms
            && ttl_ms <= 0
        {
            return Err(anyhow!("storage.retention.ttlMs must be positive"));
        }
        if self.storage.retention.orphan_pack_grace_ms < 0 {
            return Err(anyhow!(
                "storage.retention.orphanPackGraceMs must be non-negative"
            ));
        }
        if self.storage.retention.remote_delete_grace_ms < 0 {
            return Err(anyhow!(
                "storage.retention.remoteDeleteGraceMs must be non-negative"
            ));
        }
        match self.storage.text_codec.as_str() {
            "zstd" | "raw" => Ok(()),
            #[cfg(feature = "chat-codecs")]
            "chat-1" | "chat-2" => Ok(()),
            #[cfg(not(feature = "chat-codecs"))]
            "chat-1" | "chat-2" => Err(anyhow!(
                "storage.textCodec {:?} requires rebuilding with --features chat-codecs",
                self.storage.text_codec
            )),
            _ => Err(anyhow!(
                "unsupported storage.textCodec {:?}",
                self.storage.text_codec
            )),
        }
    }

    fn validate_rule_collisions(&self) -> Result<()> {
        for rule in &self.rules {
            if self.modules.contains_key(&rule.name) {
                return Err(anyhow!(
                    "rule name {:?} collides with a configured module instance",
                    rule.name.as_ref()
                ));
            }
            #[cfg(feature = "mesh")]
            if self
                .relay
                .targets
                .iter()
                .any(|t| t.name == rule.name.as_ref())
            {
                return Err(anyhow!(
                    "rule name {:?} collides with a configured relay target",
                    rule.name.as_ref()
                ));
            }
        }
        Ok(())
    }

    pub fn build_json_shapes(&self) -> Vec<JsonShape> {
        self.shapes
            .iter()
            .map(|cfg| {
                JsonShape::new(
                    &cfg.kind,
                    cfg.version,
                    cfg.text_fields.clone(),
                    cfg.sender_field.clone(),
                    cfg.file_hash_fields.clone(),
                    cfg.dedup_field.clone(),
                )
            })
            .collect()
    }

    pub fn build_shapes(&self) -> Vec<Arc<dyn Shape>> {
        self.build_json_shapes()
            .into_iter()
            .map(|s| Arc::new(s) as Arc<dyn Shape>)
            .collect()
    }

    pub fn build_api_tokens(&self) -> Result<Vec<ResolvedApiToken>> {
        let Some(api) = &self.api else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(api.tokens.len());
        for token in &api.tokens {
            let secret = load_api_token_secret(token)?;
            if secret.len() < MIN_API_TOKEN_BYTES {
                return Err(anyhow!(
                    "api token {:?} must be at least {} bytes",
                    token.name,
                    MIN_API_TOKEN_BYTES
                ));
            }
            let capabilities = parse_capabilities(&token.capabilities)?;
            let allowed_sources = token.allowed_sources.clone().map(|mut sources| {
                sources.sort();
                sources.dedup();
                sources
            });
            out.push(ResolvedApiToken {
                name: token.name.clone(),
                sha256: sha256_bytes(secret.as_bytes()),
                capabilities,
                allowed_sources,
            });
        }
        Ok(out)
    }

    pub fn build_api_tls(&self) -> Option<HttpTlsConfig> {
        let api = self.api.as_ref()?;
        match (&api.tls_cert, &api.tls_key) {
            (Some(cert_path), Some(key_path)) => Some(HttpTlsConfig {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
            }),
            _ => None,
        }
    }

    #[cfg(feature = "chat-codecs")]
    pub fn active_chat2_dict_id(&self) -> Result<Option<DictId>> {
        self.node
            .active_chat2_dict
            .as_deref()
            .map(|hex| DictId::from_str(hex).map_err(|_| anyhow!("invalid dict id {hex}")))
            .transpose()
    }

    pub fn to_kernel_config(&self) -> Config {
        Config {
            kernel: self.kernel.clone(),
            modules: self.modules.clone(),
        }
    }

    pub fn to_store_config(&self, data_dir: &Path) -> StoreConfig {
        let mut cfg = StoreConfig::new(data_dir);
        cfg.partition = self.node.partition;
        cfg.wal_rotate_bytes = self.storage.wal_rotate_bytes;
        cfg.block_events = self.storage.block_events;
        cfg.l0_compaction_trigger = self.storage.l0_compaction_trigger.max(2);
        cfg.l1_compaction_trigger = self.storage.l1_compaction_trigger.max(2);
        cfg.l2_bucket_compaction_trigger = self.storage.l2_bucket_compaction_trigger.max(2);
        cfg.compaction_workers = self.storage.compaction_workers;
        cfg.reader_cache_entries = self.storage.reader_cache_entries;
        cfg.block_cache_entries = self.storage.block_cache_entries;
        cfg.posting_page_cache_entries = self.storage.posting_page_cache_entries;
        cfg.ingested_page_cache_entries = self.storage.ingested_page_cache_entries;
        cfg.key_filter_cache_entries = self.storage.key_filter_cache_entries;
        cfg.reader_cache_max_bytes = self.storage.reader_cache_max_bytes;
        cfg.block_cache_max_bytes = self.storage.block_cache_max_bytes;
        cfg.posting_page_cache_max_bytes = self.storage.posting_page_cache_max_bytes;
        cfg.ingested_page_cache_max_bytes = self.storage.ingested_page_cache_max_bytes;
        cfg.key_filter_cache_max_bytes = self.storage.key_filter_cache_max_bytes;
        cfg.text_codec.clone_from(&self.storage.text_codec);
        cfg.retention = self.storage.retention.clone();
        #[cfg(feature = "mesh")]
        {
            let maint_grace_ms = i64::try_from(
                self.maintenance
                    .remote_delete_grace_secs
                    .saturating_mul(1_000),
            )
            .unwrap_or(i64::MAX);
            cfg.retention.remote_delete_grace_ms =
                cfg.retention.remote_delete_grace_ms.max(maint_grace_ms);
            cfg.hydrated_cache_max_bytes = self.storage.hydrated_cache_max_bytes;
        }
        cfg.initial_epoch = self.node.initial_epoch.max(1);
        cfg
    }

    #[cfg(feature = "files")]
    pub fn to_file_store_config(&self, data_dir: &Path) -> FileStoreConfig {
        let mut cfg = FileStoreConfig::new(data_dir);
        cfg.pack_target_bytes = self.storage.pack_target_bytes;
        cfg.large_blob_threshold = self.storage.large_blob_threshold;
        cfg.chunk_size = self.storage.chunk_size;
        cfg.sync_per_blob = self.storage.sync_per_blob;
        cfg.pack_epoch_ms = self.storage.retention.epoch_ms();
        cfg
    }

    #[cfg(feature = "mesh")]
    pub fn build_trusted_peers(&self) -> Result<TrustedPeers> {
        let mut map = HashMap::with_capacity(self.cluster.trusted_peers.len());
        for peer in &self.cluster.trusted_peers {
            let capabilities = match &peer.capabilities {
                Some(list) => parse_capabilities(list)?,
                None => peer.role.default_capabilities(),
            };
            map.insert(
                peer.public_key,
                PeerPolicy {
                    public_key: peer.public_key,
                    role: peer.role,
                    capabilities,
                },
            );
        }
        Ok(Arc::new(RwLock::new(map)))
    }

    #[cfg(feature = "mesh")]
    pub fn build_placement_policy(&self) -> PlacementPolicy {
        let durability = match self.cluster.durability {
            DurabilityKind::LocalThenAsync => DurabilityMode::LocalThenAsync,
            DurabilityKind::SyncRemote => DurabilityMode::SyncRemote {
                min_replicas: self.cluster.min_sync_replicas.max(1),
            },
        };
        PlacementPolicy {
            vps_replicas: self.cluster.vps_replicas,
            use_r2: self.cluster.use_r2 && self.r2.is_some(),
            durability,
            hedge_delay: Duration::from_millis(self.cluster.hedge_delay_ms),
            cache_max_bytes: self.storage.read_cache_max_bytes,
        }
    }

    #[cfg(feature = "mesh")]
    pub fn build_peer_targets(&self, secret: &Arc<NodeSecret>) -> Vec<PeerTarget> {
        self.cluster
            .storage_peers
            .iter()
            .map(|peer| {
                let backend = Arc::new(PeerNodeBackend::new(PeerNodeConfig {
                    name: peer.name.clone(),
                    node_id: peer.public_key.node_id(),
                    addr: peer.addr,
                    server_key: peer.public_key,
                    secret: Arc::clone(secret),
                    timeout: Duration::from_secs(peer.timeout_secs.max(1)),
                }));
                PeerTarget {
                    node_id: peer.public_key.node_id(),
                    weight: peer.weight,
                    zone: peer.zone.clone(),
                    backend,
                }
            })
            .collect()
    }

    #[cfg(feature = "mesh")]
    pub fn build_r2_config(&self) -> Result<Option<R2Config>> {
        let Some(r2) = &self.r2 else {
            return Ok(None);
        };
        let access_key = env::var(&r2.access_key_env).with_context(|| {
            format!(
                "missing environment variable {} for r2 access key",
                r2.access_key_env
            )
        })?;
        let secret_key = env::var(&r2.secret_key_env).with_context(|| {
            format!(
                "missing environment variable {} for r2 secret key",
                r2.secret_key_env
            )
        })?;
        let mut cfg = R2Config::new(&r2.endpoint, &r2.bucket, access_key, secret_key);
        cfg.region.clone_from(&r2.region);
        cfg.timeout = Duration::from_secs(r2.timeout_secs.max(1));
        Ok(Some(cfg))
    }
}

#[cfg(feature = "mesh")]
impl ShardEndpointConfig {
    pub fn to_node_endpoint(&self) -> Result<NodeEndpoint> {
        match (&self.unix, self.addr, self.server_key) {
            (Some(path), None, None) => {
                let node_id = match &self.node_id {
                    Some(raw) => kernel::parse_node_id_hex(raw)
                        .map_err(|err| anyhow!("invalid shard endpoint nodeId: {err}"))?,
                    None => kernel::NodeId::from_public_key(path.to_string_lossy().as_bytes()),
                };
                Ok(NodeEndpoint::unix(node_id, path.clone()))
            }
            (None, Some(addr), Some(server_key)) => Ok(NodeEndpoint::mtls(addr, server_key)),
            _ => Err(anyhow!(
                "shard endpoint must specify either unix or both addr and serverKey"
            )),
        }
    }
}

#[cfg(feature = "mesh")]
impl RelayEndpointConfig {
    pub fn to_relay_endpoint(&self) -> Result<RelayEndpoint> {
        match (&self.unix, self.addr, self.server_key) {
            (Some(path), None, None) => Ok(RelayEndpoint::Unix(path.clone())),
            (None, Some(addr), Some(server_key)) => Ok(RelayEndpoint::Mtls { addr, server_key }),
            _ => Err(anyhow!(
                "relay endpoint must specify either unix or both addr and serverKey"
            )),
        }
    }
}

pub fn parse_capabilities(names: &[String]) -> Result<Capabilities> {
    let mut caps = Capabilities::NONE;
    for raw in names {
        let flag = match raw.as_str() {
            "emit" => Capabilities::EMIT,
            "read_journal" | "readJournal" => Capabilities::READ_JOURNAL,
            "read_files" | "readFiles" => Capabilities::READ_FILES,
            "write_files" | "writeFiles" => Capabilities::WRITE_FILES,
            "commands" => Capabilities::COMMANDS,
            "state" => Capabilities::STATE,
            "relay_emit" | "relayEmit" => Capabilities::RELAY_EMIT,
            "all" => Capabilities::ALL,
            other => return Err(anyhow!("unknown capability {other:?}")),
        };
        caps = caps.union(flag);
    }
    Ok(caps)
}

#[cfg(feature = "mesh")]
const fn default_peer_weight() -> u32 {
    100
}

#[cfg(feature = "mesh")]
const fn default_timeout_secs() -> u64 {
    DEFAULT_RPC_TIMEOUT_SECS
}

#[cfg(feature = "mesh")]
fn default_r2_region() -> String {
    "auto".to_owned()
}

const fn default_shape_version() -> u16 {
    1
}

const fn default_api_max_conns() -> usize {
    DEFAULT_API_MAX_CONNS
}

const fn default_api_max_uploads() -> usize {
    DEFAULT_API_MAX_UPLOADS
}

const fn default_api_max_events_mib() -> u64 {
    DEFAULT_API_MAX_EVENTS_MIB
}

const fn default_api_max_file_mib() -> u64 {
    DEFAULT_API_MAX_FILE_MIB
}

const fn default_api_max_stream_conns() -> usize {
    DEFAULT_API_MAX_STREAM_CONNS
}

const fn default_stream_max_replay_lag() -> u64 {
    DEFAULT_STREAM_MAX_REPLAY_LAG
}

const fn default_stream_max_ttl_secs() -> u64 {
    DEFAULT_STREAM_MAX_TTL_SECS
}

const fn default_stream_auth_recheck_secs() -> u64 {
    DEFAULT_STREAM_AUTH_RECHECK_SECS
}

const fn default_true() -> bool {
    true
}

const fn default_rule_webhook_timeout_secs() -> u64 {
    DEFAULT_RULE_WEBHOOK_TIMEOUT_SECS
}

const fn default_rule_webhook_max_rps() -> u32 {
    DEFAULT_RULE_WEBHOOK_MAX_RPS
}

const fn default_rule_cb_failures() -> u32 {
    DEFAULT_RULE_CIRCUIT_BREAKER_FAILURES
}

const fn default_rule_cb_cooldown_secs() -> u64 {
    DEFAULT_RULE_CIRCUIT_BREAKER_COOLDOWN_SECS
}

const fn default_rule_dlq_max_entries() -> usize {
    DEFAULT_RULE_DLQ_MAX_ENTRIES
}

/// Validates rule definitions and verifies via 3-color DFS that enabled rules form a DAG
/// with zero self-loops or cycles across `emit.kind -> interest.kinds`.
pub fn validate_rules(rules: &[RuleConfig]) -> Result<()> {
    let mut names = HashSet::with_capacity(rules.len());
    for rule in rules {
        if !names.insert(rule.name.as_ref()) {
            return Err(anyhow!("duplicate rule name {:?}", rule.name.as_ref()));
        }
        if rule.emit.is_none() && rule.webhook.is_none() {
            return Err(anyhow!(
                "rule {:?} must define at least one of emit or webhook",
                rule.name.as_ref()
            ));
        }
        if let Some(expr) = &rule.match_expr {
            CompiledFilter::compile(expr)
                .with_context(|| format!("invalid matchExpr in rule {:?}", rule.name.as_ref()))?;
        }
        if let Some(emit) = &rule.emit
            && emit.version == 0
        {
            return Err(anyhow!(
                "rule {:?} emit.version must be >= 1",
                rule.name.as_ref()
            ));
        }
        if let Some(wh) = &rule.webhook {
            validate_rule_webhook(rule.name.as_ref(), wh)?;
        }
    }
    check_rule_dag_acyclic(rules)
}

fn validate_rule_webhook(rule_name: &str, wh: &RuleWebhookConfig) -> Result<()> {
    validate_webhook_url(&wh.url)
        .with_context(|| format!("invalid webhook url in rule {rule_name:?}"))?;
    if let Some(env_name) = &wh.secret_env
        && env_name.trim().is_empty()
    {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.secretEnv cannot be empty"
        ));
    }
    if !(1..=300).contains(&wh.timeout_secs) {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.timeoutSecs must be between 1 and 300"
        ));
    }
    if !(1..=10_000).contains(&wh.max_requests_per_sec) {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.maxRequestsPerSec must be between 1 and 10000"
        ));
    }
    if !(1..=1_000).contains(&wh.circuit_breaker_failures) {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.circuitBreakerFailures must be between 1 and 1000"
        ));
    }
    if !(1..=3_600).contains(&wh.circuit_breaker_cooldown_secs) {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.circuitBreakerCooldownSecs must be between 1 and 3600"
        ));
    }
    if !(1..=100_000).contains(&wh.dlq_max_entries) {
        return Err(anyhow!(
            "rule {rule_name:?} webhook.dlqMaxEntries must be between 1 and 100000"
        ));
    }
    Ok(())
}

fn rule_can_trigger(producer: &RuleConfig, consumer: &RuleConfig) -> bool {
    let Some(emit) = &producer.emit else {
        return false;
    };
    if let Some(want_src) = &consumer.interest.source
        && want_src != &producer.name
    {
        return false;
    }
    if !consumer.interest.kinds.is_empty() && !consumer.interest.kinds.contains(&emit.kind) {
        return false;
    }
    if let (Some(emit_stream), Some(want_stream)) = (&emit.stream, &consumer.interest.stream)
        && emit_stream != want_stream
    {
        return false;
    }
    true
}

fn check_rule_dag_acyclic(rules: &[RuleConfig]) -> Result<()> {
    let enabled: Vec<&RuleConfig> = rules.iter().filter(|r| r.enabled).collect();
    let n = enabled.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        for j in 0..n {
            if rule_can_trigger(enabled[i], enabled[j]) {
                adj[i].push(j);
            }
        }
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = done.
    let mut color = vec![0u8; n];
    let mut stack = Vec::new();
    for start in 0..n {
        if color[start] == 0 {
            dfs_rule_cycle(start, &enabled, &adj, &mut color, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_rule_cycle(
    node: usize,
    rules: &[&RuleConfig],
    adj: &[Vec<usize>],
    color: &mut [u8],
    stack: &mut Vec<usize>,
) -> Result<()> {
    color[node] = 1;
    stack.push(node);
    for &next in &adj[node] {
        if color[next] == 1 {
            let cycle_start = stack.iter().position(|&idx| idx == next).unwrap_or(0);
            let mut path: Vec<&str> = stack[cycle_start..]
                .iter()
                .map(|&idx| rules[idx].name.as_ref())
                .collect();
            path.push(rules[next].name.as_ref());
            return Err(anyhow!(
                "declarative rule cycle detected: {}",
                path.join(" -> ")
            ));
        }
        if color[next] == 0 {
            dfs_rule_cycle(next, rules, adj, color, stack)?;
        }
    }
    stack.pop();
    color[node] = 2;
    Ok(())
}

fn validate_api_section(api: &ApiSection) -> Result<()> {
    if api.tls_cert.is_some() != api.tls_key.is_some() {
        return Err(anyhow!("api.tlsCert and api.tlsKey must both be set"));
    }
    if !api.listen.ip().is_loopback() {
        if api.tokens.is_empty() {
            return Err(anyhow!(
                "refusing to serve unauthenticated api on non-loopback address {}; configure [[api.tokens]]",
                api.listen
            ));
        }
        if api.tls_cert.is_none() && !api.allow_insecure_non_loopback {
            return Err(anyhow!(
                "refusing to bind cleartext api on non-loopback address {}; configure tlsCert/tlsKey or set allowInsecureNonLoopback = true",
                api.listen
            ));
        }
    }
    if !(1..=4_096).contains(&api.max_connections) {
        return Err(anyhow!("api.maxConnections must be between 1 and 4096"));
    }
    if !(1..=256).contains(&api.max_concurrent_uploads) {
        return Err(anyhow!(
            "api.maxConcurrentUploads must be between 1 and 256"
        ));
    }
    if !(1..=512).contains(&api.max_events_body_mib) {
        return Err(anyhow!("api.maxEventsBodyMib must be between 1 and 512"));
    }
    if !(1..=16_384).contains(&api.max_file_upload_mib) {
        return Err(anyhow!("api.maxFileUploadMib must be between 1 and 16384"));
    }
    if !(1..=4_096).contains(&api.max_stream_connections) {
        return Err(anyhow!(
            "api.maxStreamConnections must be between 1 and 4096"
        ));
    }
    if api.stream_max_replay_lag == 0 {
        return Err(anyhow!("api.streamMaxReplayLag must be >= 1"));
    }
    if api.stream_max_ttl_secs == 0 {
        return Err(anyhow!("api.streamMaxTtlSecs must be >= 1"));
    }
    if api.stream_auth_recheck_secs == 0 {
        return Err(anyhow!("api.streamAuthRecheckSecs must be >= 1"));
    }
    let mut names = HashSet::with_capacity(api.tokens.len());
    for token in &api.tokens {
        if token.name.trim().is_empty() {
            return Err(anyhow!("api token name cannot be empty"));
        }
        if !names.insert(token.name.as_str()) {
            return Err(anyhow!("duplicate api token name {:?}", token.name));
        }
        if token.token_env.is_some() == token.token_file.is_some() {
            return Err(anyhow!(
                "api token {:?} must set exactly one of tokenEnv or tokenFile",
                token.name
            ));
        }
        let _ = parse_capabilities(&token.capabilities)?;
        if let Some(sources) = &token.allowed_sources
            && sources.is_empty()
        {
            return Err(anyhow!(
                "api token {:?} allowedSources cannot be empty; omit for unrestricted",
                token.name
            ));
        }
    }
    Ok(())
}

fn validate_shapes(shapes: &[ShapeConfig]) -> Result<()> {
    let mut seen = HashSet::with_capacity(shapes.len());
    for shape in shapes {
        if shape.version == 0 {
            return Err(anyhow!("shape {} version must be >= 1", shape.kind));
        }
        if !seen.insert((shape.kind.clone(), shape.version)) {
            return Err(anyhow!(
                "duplicate shape for kind {} version {}",
                shape.kind,
                shape.version
            ));
        }
        for field in &shape.text_fields {
            if !validate_field_path(field) {
                return Err(anyhow!("invalid shape text field path {field:?}"));
            }
        }
        for field in &shape.file_hash_fields {
            if !validate_field_path(field) {
                return Err(anyhow!("invalid shape fileHash field path {field:?}"));
            }
        }
        if let Some(field) = &shape.sender_field
            && !validate_field_path(field)
        {
            return Err(anyhow!("invalid shape senderField path {field:?}"));
        }
        if let Some(field) = &shape.dedup_field
            && !validate_field_path(field)
        {
            return Err(anyhow!("invalid shape dedupField path {field:?}"));
        }
    }
    Ok(())
}

fn load_api_token_secret(token: &ApiTokenConfig) -> Result<String> {
    if let Some(env_name) = &token.token_env {
        let value = env::var(env_name).with_context(|| {
            format!(
                "missing environment variable {} for api token {:?}",
                env_name, token.name
            )
        })?;
        return Ok(value.trim_end_matches(['\r', '\n']).to_owned());
    }
    if let Some(path) = &token.token_file {
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat api token file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(anyhow!(
                    "api token file {} has overly permissive mode {:04o}; expected 0600",
                    path.display(),
                    mode
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read api token file {}", path.display()))?;
        return Ok(raw.trim_end_matches(['\r', '\n']).to_owned());
    }
    Err(anyhow!("api token {:?} has no secret source", token.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_compaction_workers_parses_and_defaults_to_auto() {
        let default_cfg: NodeConfig = "".parse().unwrap();
        assert_eq!(default_cfg.storage.compaction_workers, 0);
        let default_store = default_cfg.to_store_config(Path::new("/tmp/enola-default"));
        assert_eq!(default_store.compaction_workers, 0);
        assert_eq!(default_store.reader_cache_entries, 4_096);
        assert_eq!(default_store.block_cache_entries, 8_192);
        assert_eq!(default_store.posting_page_cache_entries, 8_192);
        assert_eq!(default_store.ingested_page_cache_entries, 4_096);
        assert_eq!(default_store.key_filter_cache_entries, 4_096);
        assert_eq!(
            default_store.reader_cache_max_bytes,
            DEFAULT_READER_CACHE_MAX_BYTES
        );
        assert_eq!(
            default_store.block_cache_max_bytes,
            DEFAULT_BLOCK_CACHE_MAX_BYTES
        );
        assert_eq!(
            default_store.posting_page_cache_max_bytes,
            DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES
        );
        assert_eq!(
            default_store.ingested_page_cache_max_bytes,
            DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES
        );
        assert_eq!(
            default_store.key_filter_cache_max_bytes,
            DEFAULT_KEY_FILTER_CACHE_MAX_BYTES
        );

        let partial_cfg: NodeConfig = "[storage]\ncompactionWorkers = 3\n".parse().unwrap();
        let partial_store = partial_cfg.to_store_config(Path::new("/tmp/enola-partial"));
        assert_eq!(
            partial_store.reader_cache_max_bytes,
            DEFAULT_READER_CACHE_MAX_BYTES
        );
        assert_eq!(
            partial_store.block_cache_max_bytes,
            DEFAULT_BLOCK_CACHE_MAX_BYTES
        );
        assert_eq!(
            partial_store.posting_page_cache_max_bytes,
            DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES
        );
        assert_eq!(
            partial_store.ingested_page_cache_max_bytes,
            DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES
        );
        assert_eq!(
            partial_store.key_filter_cache_max_bytes,
            DEFAULT_KEY_FILTER_CACHE_MAX_BYTES
        );

        let custom_cfg: NodeConfig = "\
[storage]
compactionWorkers = 6
readerCacheEntries = 2048
blockCacheEntries = 8192
postingPageCacheEntries = 1024
ingestedPageCacheEntries = 512
keyFilterCacheEntries = 512
readerCacheMaxBytes = 67108864
blockCacheMaxBytes = 134217728
postingPageCacheMaxBytes = 16777216
ingestedPageCacheMaxBytes = 8388608
keyFilterCacheMaxBytes = 4194304
"
        .parse()
        .unwrap();
        assert_eq!(custom_cfg.storage.compaction_workers, 6);
        let custom_store = custom_cfg.to_store_config(Path::new("/tmp/enola-custom"));
        assert_eq!(custom_store.compaction_workers, 6);
        assert_eq!(custom_store.reader_cache_entries, 2_048);
        assert_eq!(custom_store.block_cache_entries, 8_192);
        assert_eq!(custom_store.posting_page_cache_entries, 1_024);
        assert_eq!(custom_store.ingested_page_cache_entries, 512);
        assert_eq!(custom_store.key_filter_cache_entries, 512);
        assert_eq!(custom_store.reader_cache_max_bytes, 64 << 20);
        assert_eq!(custom_store.block_cache_max_bytes, 128 << 20);
        assert_eq!(custom_store.posting_page_cache_max_bytes, 16 << 20);
        assert_eq!(custom_store.ingested_page_cache_max_bytes, 8 << 20);
        assert_eq!(custom_store.key_filter_cache_max_bytes, 4 << 20);
    }

    #[test]
    fn node_max_threads_parses_defaults_and_validates_bounds() {
        let default_cfg: NodeConfig = "".parse().unwrap();
        assert_eq!(default_cfg.node.max_threads, None);

        let valid_cfg: NodeConfig = "[node]\nmaxThreads = 8\n".parse().unwrap();
        assert_eq!(valid_cfg.node.max_threads, Some(8));

        let min_cfg: NodeConfig = "[node]\nmaxThreads = 1\n".parse().unwrap();
        assert_eq!(min_cfg.node.max_threads, Some(1));

        let max_cfg: NodeConfig = format!("[node]\nmaxThreads = {MAX_NODE_THREADS}\n")
            .parse()
            .unwrap();
        assert_eq!(max_cfg.node.max_threads, Some(MAX_NODE_THREADS));

        assert!("[node]\nmaxThreads = 0\n".parse::<NodeConfig>().is_err());
        assert!(
            format!("[node]\nmaxThreads = {}\n", MAX_NODE_THREADS + 1)
                .parse::<NodeConfig>()
                .is_err()
        );
    }

    #[test]
    fn text_codec_defaults_to_zstd_and_gates_chat_codecs() {
        let default_cfg: NodeConfig = "".parse().unwrap();
        assert_eq!(default_cfg.storage.text_codec, "zstd");
        assert!(
            "[storage]\ntextCodec = \"raw\"\n"
                .parse::<NodeConfig>()
                .is_ok()
        );
        assert!(
            "[storage]\ntextCodec = \"zstd\"\n"
                .parse::<NodeConfig>()
                .is_ok()
        );
        assert!(
            "[storage]\ntextCodec = \"unknown\"\n"
                .parse::<NodeConfig>()
                .is_err()
        );

        #[cfg(feature = "chat-codecs")]
        {
            assert!(
                "[storage]\ntextCodec = \"chat-1\"\n"
                    .parse::<NodeConfig>()
                    .is_ok()
            );
            assert!(
                "[storage]\ntextCodec = \"chat-2\"\n"
                    .parse::<NodeConfig>()
                    .is_ok()
            );
        }
        #[cfg(not(feature = "chat-codecs"))]
        {
            let err = "[storage]\ntextCodec = \"chat-1\"\n"
                .parse::<NodeConfig>()
                .unwrap_err()
                .to_string();
            assert!(err.contains("--features chat-codecs"), "{err}");
            let err2 = "[storage]\ntextCodec = \"chat-2\"\n"
                .parse::<NodeConfig>()
                .unwrap_err()
                .to_string();
            assert!(err2.contains("--features chat-codecs"), "{err2}");
        }
    }

    #[test]
    fn load_unvalidated_defers_validation_for_cli_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("non_loopback.toml");
        fs::write(
            &cfg_path,
            r#"
[api]
listen = "0.0.0.0:8080"

[[api.tokens]]
name = "ingest"
tokenEnv = "ENOLA_API_TOKEN"
capabilities = ["emit"]
"#,
        )
        .unwrap();

        assert!(NodeConfig::load(&cfg_path).is_err());

        let mut cfg = NodeConfig::load_unvalidated(&cfg_path).unwrap();
        assert!(cfg.validate().is_err());
        cfg.api.as_mut().unwrap().allow_insecure_non_loopback = true;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn build_api_tokens_sorts_and_dedups_allowed_sources() {
        let dir = tempfile::tempdir().unwrap();
        let tok_file = dir.path().join("tok.secret");
        fs::write(&tok_file, "super-secret-api-token-value\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mk_cfg = |sources: &[&str]| -> NodeConfig {
            let mut cfg = NodeConfig::default();
            let mut api = ApiSection::with_listen("127.0.0.1:0".parse().unwrap());
            api.tokens = vec![ApiTokenConfig {
                name: "reader".to_owned(),
                token_env: None,
                token_file: Some(tok_file.clone()),
                capabilities: vec!["readJournal".to_owned()],
                allowed_sources: Some(
                    sources
                        .iter()
                        .map(|s| InstanceName::try_from(*s).unwrap())
                        .collect(),
                ),
            }];
            cfg.api = Some(api);
            cfg
        };

        let a = mk_cfg(&["zeta", "alpha", "zeta", "mid"])
            .build_api_tokens()
            .unwrap();
        let b = mk_cfg(&["alpha", "mid", "zeta"])
            .build_api_tokens()
            .unwrap();
        assert_eq!(a[0].allowed_sources, b[0].allowed_sources);
        let expected: Vec<InstanceName> = ["alpha", "mid", "zeta"]
            .into_iter()
            .map(|s| InstanceName::try_from(s).unwrap())
            .collect();
        assert_eq!(a[0].allowed_sources.as_deref(), Some(expected.as_slice()));
    }
}
