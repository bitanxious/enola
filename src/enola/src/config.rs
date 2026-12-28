use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bus::{NodePublicKey, NodeSecret, PeerPolicy, PeerRole, RelayEndpoint, TrustedPeers};
use clap::ValueEnum;
use codec::DictId;
use kernel::{Capabilities, Config, InstanceName, KernelConfig, ModuleConfig};
use parking_lot::RwLock;
use serde::Deserialize;
use store::{
    DEFAULT_CHUNK_SIZE, DEFAULT_LARGE_BLOB_THRESHOLD, DEFAULT_PACK_TARGET_BYTES, DurabilityMode,
    FileStoreConfig, PartitionSpec, PeerNodeBackend, PeerNodeConfig, PeerTarget, PlacementPolicy,
    R2Config, StoreConfig, TieringPolicy,
};

const DEFAULT_STILL_QUALITY: u8 = 55;
const DEFAULT_RPC_TIMEOUT_SECS: u64 = 30;
const DEFAULT_HEDGE_DELAY_MS: u64 = 50;
const DEFAULT_READ_CACHE_BYTES: u64 = 512 << 20;
const DEFAULT_DEDUP_WINDOW: usize = 100_000;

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
    pub kernel: KernelConfig,
    pub modules: BTreeMap<InstanceName, ModuleConfig>,
    pub storage: StorageSection,
    pub cluster: ClusterSection,
    pub r2: Option<R2Section>,
    pub relay: RelaySection,
    pub maintenance: MaintenanceSection,
    pub tiering: TieringPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct NodeSection {
    pub data_dir: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub listen: Option<SocketAddr>,
    pub metrics_listen: Option<SocketAddr>,
    pub log_format: LogFormat,
    pub partition: PartitionSpec,
    pub initial_epoch: u64,
    pub still_quality: u8,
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
    pub text_codec: String,
    pub pack_target_bytes: u64,
    pub large_blob_threshold: usize,
    pub chunk_size: usize,
    pub sync_per_blob: bool,
    pub hydrated_cache_max_bytes: u64,
    pub read_cache_max_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedPeerConfig {
    pub public_key: NodePublicKey,
    pub role: PeerRole,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
}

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DurabilityKind {
    #[default]
    LocalThenAsync,
    SyncRemote,
}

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
}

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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayEndpointConfig {
    pub unix: Option<PathBuf>,
    pub addr: Option<SocketAddr>,
    pub server_key: Option<NodePublicKey>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayTargetConfig {
    pub name: String,
    pub endpoints: Vec<RelayEndpointConfig>,
    pub max_bandwidth_bps: Option<u64>,
}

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
    pub pack_seal_interval_secs: u64,
    pub scrub_interval_secs: u64,
    pub tier_interval_secs: u64,
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            data_dir: None,
            key_path: None,
            socket: None,
            listen: None,
            metrics_listen: None,
            log_format: LogFormat::Pretty,
            partition: PartitionSpec::default(),
            initial_epoch: 1,
            still_quality: DEFAULT_STILL_QUALITY,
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
            text_codec: "chat-1".to_owned(),
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES,
            large_blob_threshold: DEFAULT_LARGE_BLOB_THRESHOLD,
            chunk_size: DEFAULT_CHUNK_SIZE,
            sync_per_blob: true,
            hydrated_cache_max_bytes: DEFAULT_READ_CACHE_BYTES,
            read_cache_max_bytes: DEFAULT_READ_CACHE_BYTES,
        }
    }
}

impl Default for ClusterSection {
    fn default() -> Self {
        Self {
            trusted_peers: Vec::new(),
            storage_peers: Vec::new(),
            vps_replicas: 2,
            use_r2: true,
            durability: DurabilityKind::LocalThenAsync,
            min_sync_replicas: 1,
            hedge_delay_ms: DEFAULT_HEDGE_DELAY_MS,
        }
    }
}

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
            pack_seal_interval_secs: 300,
            scrub_interval_secs: 3_600,
            tier_interval_secs: 3_600,
        }
    }
}

impl FromStr for NodeConfig {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).context("failed to parse node configuration")?;
        cfg.validate()?;
        Ok(cfg)
    }
}

impl NodeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        text.parse()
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
        if self.node.still_quality == 0 || self.node.still_quality > 100 {
            return Err(anyhow!("stillQuality must be between 1 and 100"));
        }
        if let Some(hex) = &self.node.active_chat2_dict {
            DictId::from_str(hex).map_err(|_| anyhow!("invalid activeChat2Dict hex: {hex}"))?;
        }
        if self.storage.block_events == 0 {
            return Err(anyhow!("storage.blockEvents must be positive"));
        }
        if self.storage.wal_rotate_bytes < 1_024 {
            return Err(anyhow!("storage.walRotateBytes must be at least 1024"));
        }
        if !matches!(
            self.storage.text_codec.as_str(),
            "chat-1" | "chat-2" | "zstd" | "raw"
        ) {
            return Err(anyhow!(
                "unsupported storage.textCodec {:?}",
                self.storage.text_codec
            ));
        }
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
        Ok(())
    }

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
        cfg.text_codec.clone_from(&self.storage.text_codec);
        cfg.hydrated_cache_max_bytes = self.storage.hydrated_cache_max_bytes;
        cfg.initial_epoch = self.node.initial_epoch.max(1);
        cfg
    }

    pub fn to_file_store_config(&self, data_dir: &Path) -> FileStoreConfig {
        let mut cfg = FileStoreConfig::new(data_dir);
        cfg.pack_target_bytes = self.storage.pack_target_bytes;
        cfg.large_blob_threshold = self.storage.large_blob_threshold;
        cfg.chunk_size = self.storage.chunk_size;
        cfg.sync_per_blob = self.storage.sync_per_blob;
        cfg
    }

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

const fn default_peer_weight() -> u32 {
    100
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_RPC_TIMEOUT_SECS
}

fn default_r2_region() -> String {
    "auto".to_owned()
}
