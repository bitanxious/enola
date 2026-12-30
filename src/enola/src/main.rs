#[cfg(feature = "mesh")]
use std::collections::{HashMap, VecDeque};
use std::env;
#[cfg(any(feature = "files", feature = "mesh"))]
use std::fs;
use std::fs::File;
#[cfg(feature = "mesh")]
use std::io::Read as _;
use std::io::{self, BufRead, BufReader, BufWriter, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
#[cfg(feature = "mesh")]
use bus::{
    BusClient, BusServer, EmitStream, HelloOptions, NodePublicKey, NodeSecret, ObjectHandler,
    PeerRole, RelayReceiverConfig, RelaySender, RelaySenderConfig,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(feature = "files")]
use enola::api::parse_media_hint;
use enola::api::{
    ApiServerConfig, ApiServerHandle, IngestBatchBuilder, IngestDefaults, IngestRecordRef,
    parse_ingress_lane, parse_origin_str, parse_timestamp_str, write_stored_event_json,
};
use enola::config::{ApiSection, LogFormat, MAX_NODE_THREADS, NodeConfig};
use enola::http_client::{HttpClient, HttpClientConfig, HttpIngestParams};
use enola::maintenance::{MaintenanceDeps, MaintenanceRunner};
use enola::metrics::{MetricsServerHandle, MetricsSource};
use enola::ops::{
    DataDirLock, build_codecs, export_snapshot, load_or_create_local_node_id, restore_from_dir,
    verify_data_dir,
};
#[cfg(all(feature = "mesh", feature = "chat-codecs"))]
use enola::ops::{DistributedDictFetcher, register_active_dict_distributed};
#[cfg(feature = "chat-codecs")]
use enola::ops::{build_codecs_with_dicts, register_active_dict, train_dict_hardened};
#[cfg(feature = "mesh")]
use enola::ops::{build_distributed_storage, restore_from_snapshot, scoped_local_object_handler};
#[cfg(feature = "files")]
use enola::shapes::parse_file_hash_hex;
#[cfg(all(feature = "files", feature = "mesh"))]
use kernel::FileHash;
#[cfg(feature = "mesh")]
use kernel::{Capabilities, Draft, Manifest, NodeId, Payload, StartPosition};
use kernel::{
    Cursor, Event, Files, InstanceName, JournalReader, JournalWriter, Kernel, Key, Kind,
    MAX_PAYLOAD_BYTES, MemoryFiles, MemoryJournal, MemoryState, Query, Registry, Sequence, State,
    StoredEvent, Stream, StreamId, Timestamp,
};
#[cfg(all(feature = "files", feature = "mesh"))]
use sha2::{Digest, Sha256};
#[cfg(feature = "mesh")]
use store::{
    CloudflareR2Backend, ColdOffloadPolicy, DistributedStorage, ObjectBackend, TierEngine,
    TieringPolicy,
};
#[cfg(feature = "files")]
use store::{FileStore, FileStoreConfig, ManifestDb, PartitionSpec};
use store::{Store, StoreConfig};
#[cfg(feature = "mesh")]
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;

const DEFAULT_DATA_DIR: &str = "./data";
const DEFAULT_HTTP_BIND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
const DEFAULT_HTTP_URL: &str = "http://127.0.0.1:8080";
const DEFAULT_TOKEN_ENV: &str = "ENOLA_API_TOKEN";
#[cfg(feature = "mesh")]
const DEFAULT_KEY_PATH: &str = "node.key";
const DEFAULT_CLI_TIMEOUT_SECS: u64 = 30;
const INGEST_BATCH_WIRE_BUDGET: usize = 4 << 20;
const DEFAULT_TOKIO_BLOCKING_CAP: usize = 512;
const MIN_BLOCKING_THREADS: usize = 64;
const MAX_BLOCKING_THREADS: usize = 256;
#[cfg(feature = "mesh")]
const MAX_BUS_CONCURRENT_UPLOADS: usize = 32;
#[cfg(feature = "mesh")]
const CLI_EMIT_PIPELINE_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum QueryOutputFormat {
    #[default]
    Jsonl,
    Pretty,
}

#[derive(Debug, Parser)]
#[command(name = "enola", version)]
struct Cli {
    #[arg(long, value_enum, global = true)]
    log_format: Option<LogFormat>,
    #[arg(long, global = true)]
    max_threads: Option<usize>,
    #[command(subcommand)]
    action: Action,
}

struct OpenedStorage {
    writer: Arc<dyn JournalWriter>,
    reader: Arc<dyn JournalReader>,
    state: Arc<dyn State>,
    files: Arc<dyn Files>,
    store: Option<Arc<Store>>,
    #[cfg(feature = "files")]
    file_store: Option<FileStore>,
    #[cfg(feature = "mesh")]
    distributed: Option<Arc<DistributedStorage>>,
    #[cfg(feature = "mesh")]
    objects: Option<Arc<dyn ObjectHandler>>,
    #[cfg(feature = "mesh")]
    wal_hwms: HashMap<NodeId, Sequence>,
}

#[derive(Debug, Args)]
struct TargetArgs {
    #[arg(short, long)]
    data: Option<PathBuf>,
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    token_env: Option<String>,
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    socket: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    connect: Option<SocketAddr>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    client_key: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    server_key: Option<NodePublicKey>,
    #[arg(long, default_value_t = DEFAULT_CLI_TIMEOUT_SECS)]
    timeout_secs: u64,
}

enum ResolvedTarget {
    Local(PathBuf),
    Http(HttpClientConfig),
    #[cfg(feature = "mesh")]
    Mesh(MeshTarget),
}

#[cfg(feature = "mesh")]
enum MeshTarget {
    Unix {
        socket: PathBuf,
        timeout: Duration,
    },
    Mtls {
        addr: SocketAddr,
        key: PathBuf,
        server_key: NodePublicKey,
        timeout: Duration,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(short, long)]
    data: Option<PathBuf>,
    #[arg(long)]
    http: Option<SocketAddr>,
    #[arg(long)]
    no_http: bool,
    #[arg(long)]
    memory: bool,
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
    #[arg(long)]
    allow_insecure_non_loopback: bool,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    socket: Option<PathBuf>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[cfg(feature = "mesh")]
    #[arg(long)]
    key: Option<PathBuf>,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Args)]
struct TierArgs {
    #[arg(short, long)]
    data: PathBuf,
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    offload_after_days: Option<u64>,
    #[arg(long)]
    local_budget_mib: Option<u64>,
}

#[derive(Debug, Args)]
struct RestoreArgs {
    #[arg(long)]
    snapshot: PathBuf,
    #[arg(short, long)]
    data: PathBuf,
    #[cfg(feature = "mesh")]
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    source_dir: Option<PathBuf>,
    #[arg(long)]
    force: bool,
}

#[cfg(feature = "mesh")]
#[derive(Debug, Args)]
struct CommandArgs {
    #[command(flatten)]
    target: TargetArgs,
    module: String,
    name: String,
    #[arg(default_value = "")]
    payload: String,
    #[arg(long)]
    payload_file: Option<PathBuf>,
    #[arg(long)]
    payload_stdin: bool,
}

#[derive(Debug, Args)]
struct IngestArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long)]
    source: String,
    #[arg(long)]
    stream: Option<String>,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long, default_value_t = 1)]
    version: u16,
    #[arg(long, default_value = "live")]
    lane: String,
    #[arg(short, long)]
    file: Option<PathBuf>,
    #[arg(long, default_value_t = 4_096)]
    batch_size: usize,
    #[arg(long)]
    plain_text: bool,
}

#[derive(Debug, Args)]
struct QueryArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    stream: Option<String>,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    sender: Option<i64>,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    until: Option<String>,
    #[arg(long)]
    ingested_since: Option<String>,
    #[arg(long)]
    ingested_until: Option<String>,
    #[arg(long)]
    parent: Option<String>,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    #[arg(long, value_enum, default_value_t = QueryOutputFormat::Jsonl)]
    format: QueryOutputFormat,
}

#[derive(Debug, Args)]
struct LatestArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long)]
    source: String,
    #[arg(long)]
    stream: String,
    #[arg(long)]
    before_at: Option<String>,
    #[arg(long)]
    before_seq: Option<u64>,
    #[arg(long, default_value_t = 50)]
    limit: u32,
    #[arg(long, value_enum, default_value_t = QueryOutputFormat::Jsonl)]
    format: QueryOutputFormat,
}

#[derive(Debug, Args)]
struct FindArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long)]
    source: String,
    #[arg(long)]
    stream: String,
    #[arg(long)]
    key: String,
    #[arg(long, value_enum, default_value_t = QueryOutputFormat::Jsonl)]
    format: QueryOutputFormat,
}

#[cfg(feature = "files")]
#[derive(Debug, Args)]
struct PutFileArgs {
    #[command(flatten)]
    target: TargetArgs,
    path: PathBuf,
    #[arg(long, default_value = "auto")]
    hint: String,
}

#[cfg(feature = "files")]
#[derive(Debug, Args)]
struct GetFileArgs {
    #[command(flatten)]
    target: TargetArgs,
    hash: String,
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Action {
    Serve(ServeArgs),
    Ingest(IngestArgs),
    Query(QueryArgs),
    Streams {
        #[command(flatten)]
        target: TargetArgs,
    },
    Latest(LatestArgs),
    Find(FindArgs),
    #[cfg(feature = "files")]
    PutFile(PutFileArgs),
    #[cfg(feature = "files")]
    GetFile(GetFileArgs),
    Compact {
        #[arg(short, long)]
        data: PathBuf,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    Verify {
        #[arg(short, long)]
        data: PathBuf,
    },
    Snapshot {
        #[arg(short, long)]
        data: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    Restore(RestoreArgs),
    #[cfg(feature = "chat-codecs")]
    TrainDict {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 4_096)]
        max_phrases: usize,
    },
    #[cfg(feature = "mesh")]
    Tier(TierArgs),
    #[cfg(feature = "mesh")]
    NodeKey {
        #[arg(long, default_value = DEFAULT_KEY_PATH)]
        path: PathBuf,
    },
    Status {
        #[command(flatten)]
        target: TargetArgs,
    },
    #[cfg(feature = "mesh")]
    Command(CommandArgs),
    Codecs,
}

impl TargetArgs {
    fn resolve(&self) -> Result<ResolvedTarget> {
        #[cfg_attr(not(feature = "mesh"), allow(unused_mut))]
        let mut selected = usize::from(self.data.is_some()) + usize::from(self.url.is_some());
        #[cfg(feature = "mesh")]
        {
            selected += usize::from(self.socket.is_some()) + usize::from(self.connect.is_some());
        }
        if selected > 1 {
            #[cfg(feature = "mesh")]
            return Err(anyhow!(
                "target transports are mutually exclusive: specify at most one of --data, --url, --socket, or --connect"
            ));
            #[cfg(not(feature = "mesh"))]
            return Err(anyhow!("--data and --url are mutually exclusive"));
        }
        if self.token.is_some() && self.token_env.is_some() {
            return Err(anyhow!("--token and --token-env are mutually exclusive"));
        }
        let op_timeout = Duration::from_secs(self.timeout_secs.max(1));

        #[cfg(feature = "mesh")]
        if (self.client_key.is_some() || self.server_key.is_some()) && self.connect.is_none() {
            return Err(anyhow!("--client-key and --server-key require --connect"));
        }

        if let Some(dir) = &self.data {
            if self.token.is_some() || self.token_env.is_some() || self.ca_cert.is_some() {
                return Err(anyhow!(
                    "--token, --token-env, and --ca-cert apply only to --url"
                ));
            }
            return Ok(ResolvedTarget::Local(dir.clone()));
        }

        #[cfg(feature = "mesh")]
        if let Some(sock) = &self.socket {
            if self.token.is_some() || self.token_env.is_some() || self.ca_cert.is_some() {
                return Err(anyhow!(
                    "--token, --token-env, and --ca-cert apply only to --url"
                ));
            }
            return Ok(ResolvedTarget::Mesh(MeshTarget::Unix {
                socket: sock.clone(),
                timeout: op_timeout,
            }));
        }

        #[cfg(feature = "mesh")]
        if let Some(addr) = self.connect {
            if self.token.is_some() || self.token_env.is_some() || self.ca_cert.is_some() {
                return Err(anyhow!(
                    "--token, --token-env, and --ca-cert apply only to --url"
                ));
            }
            let key = self
                .client_key
                .clone()
                .ok_or_else(|| anyhow!("--client-key is required with --connect"))?;
            let server_key = self
                .server_key
                .ok_or_else(|| anyhow!("--server-key is required with --connect"))?;
            return Ok(ResolvedTarget::Mesh(MeshTarget::Mtls {
                addr,
                key,
                server_key,
                timeout: op_timeout,
            }));
        }

        let token = if let Some(raw) = &self.token {
            Some(raw.clone())
        } else if let Some(var) = &self.token_env {
            let val =
                env::var(var).with_context(|| format!("environment variable {var} is not set"))?;
            if val.is_empty() {
                return Err(anyhow!("environment variable {var} is empty"));
            }
            Some(val)
        } else {
            env::var(DEFAULT_TOKEN_ENV).ok().filter(|v| !v.is_empty())
        };

        let base_url = self
            .url
            .clone()
            .unwrap_or_else(|| DEFAULT_HTTP_URL.to_owned());
        Ok(ResolvedTarget::Http(HttpClientConfig {
            base_url,
            token,
            ca_cert: self.ca_cert.clone(),
            timeout: op_timeout,
        }))
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg_boot =
        action_config_path(&cli.action).and_then(|path| NodeConfig::load_unvalidated(path).ok());
    let format = cli
        .log_format
        .or_else(|| cfg_boot.as_ref().map(|c| c.node.log_format))
        .unwrap_or(LogFormat::Pretty);
    init_logging(format);

    let max_threads = cli
        .max_threads
        .or_else(|| cfg_boot.as_ref().and_then(|c| c.node.max_threads));
    if let Some(threads) = max_threads {
        if !(1..=MAX_NODE_THREADS).contains(&threads) {
            return Err(anyhow!(
                "max-threads must be between 1 and {MAX_NODE_THREADS}"
            ));
        }
        store::configure_max_threads(threads);
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    let effective_blocking_cap = if let Some(threads) = max_threads {
        let blocking_cap = threads
            .saturating_mul(4)
            .clamp(MIN_BLOCKING_THREADS, MAX_BLOCKING_THREADS);
        rt_builder
            .worker_threads(threads)
            .max_blocking_threads(blocking_cap);
        blocking_cap
    } else {
        DEFAULT_TOKIO_BLOCKING_CAP
    };
    let runtime = rt_builder
        .build()
        .context("failed to build async runtime")?;
    runtime.block_on(dispatch_cli(cli.action, effective_blocking_cap))
}

fn action_config_path(action: &Action) -> Option<&Path> {
    match action {
        Action::Serve(args) => args.config.as_deref(),
        Action::Compact { config, .. } => config.as_deref(),
        #[cfg(feature = "mesh")]
        Action::Tier(args) => args.config.as_deref(),
        #[cfg(feature = "mesh")]
        Action::Restore(args) => args.config.as_deref(),
        _ => None,
    }
}

async fn dispatch_cli(action: Action, effective_blocking_cap: usize) -> Result<()> {
    match action {
        Action::Serve(args) => serve(&args, effective_blocking_cap).await,
        Action::Ingest(args) => run_ingest(&args).await,
        Action::Query(args) => run_query(&args).await,
        Action::Streams { target } => run_streams(&target).await,
        Action::Latest(args) => run_latest(&args).await,
        Action::Find(args) => run_find(&args).await,
        #[cfg(feature = "files")]
        Action::PutFile(args) => run_put_file(&args).await,
        #[cfg(feature = "files")]
        Action::GetFile(args) => run_get_file(&args).await,
        Action::Compact { data, config } => compact_store(&data, config.as_deref()),
        Action::Verify { data } => run_verify(&data),
        Action::Snapshot { data, output } => run_snapshot(&data, &output),
        #[cfg(feature = "mesh")]
        Action::Restore(args) => run_restore(&args).await,
        #[cfg(not(feature = "mesh"))]
        Action::Restore(args) => run_restore(&args),
        #[cfg(feature = "chat-codecs")]
        Action::TrainDict {
            input,
            output,
            max_phrases,
        } => {
            let (id, bytes_len, samples) = train_dict_hardened(&input, &output, max_phrases)?;
            println!(
                "dict_id={id} bytes={bytes_len} samples={samples} output={}",
                output.display()
            );
            Ok(())
        }
        #[cfg(feature = "mesh")]
        Action::Tier(args) => run_tier(&args),
        #[cfg(feature = "mesh")]
        Action::NodeKey { path } => show_node_key(&path),
        Action::Status { target } => show_status(&target).await,
        #[cfg(feature = "mesh")]
        Action::Command(args) => send_command(&args).await,
        Action::Codecs => list_codecs(),
    }
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Pretty => {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
        }
        LogFormat::Json => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .try_init();
        }
    }
}

fn list_codecs() -> Result<()> {
    let codecs = build_codecs(None)?;
    for name in ["raw", "zstd", "chat-1", "chat-2"] {
        if let Some(exact) = codecs.named(name) {
            println!("exact  {:>2}  {}", exact.id(), exact.name());
        }
    }
    Ok(())
}

fn run_verify(data_dir: &Path) -> Result<()> {
    let report = verify_data_dir(data_dir)?;
    println!(
        "segments={} packs={} shards={} dicts={} errors={}",
        report.segments_verified,
        report.packs_verified,
        report.shards_verified,
        report.dicts_verified,
        report.errors.len()
    );
    for err in &report.errors {
        eprintln!("error: {err}");
    }
    if !report.errors.is_empty() {
        return Err(anyhow!(
            "verification failed with {} errors",
            report.errors.len()
        ));
    }
    Ok(())
}

fn run_snapshot(data_dir: &Path, output: &Path) -> Result<()> {
    let snap = export_snapshot(data_dir, output)?;
    println!(
        "generation={} segments={} packs={} dicts={} output={}",
        snap.generation,
        snap.segments.len(),
        snap.packs.len(),
        snap.dicts.len(),
        output.display()
    );
    Ok(())
}

#[cfg(feature = "mesh")]
async fn run_restore(args: &RestoreArgs) -> Result<()> {
    let report = if let Some(src_dir) = &args.source_dir {
        restore_from_dir(&args.snapshot, &args.data, src_dir, args.force)
            .context("restore failed")?
    } else if let Some(cfg_path) = &args.config {
        let cfg = NodeConfig::load(cfg_path)?;
        let r2_cfg = cfg.build_r2_config()?.ok_or_else(|| {
            anyhow!("restore with --config requires [r2] section or --source-dir")
        })?;
        let source_backend: Arc<dyn ObjectBackend> =
            Arc::new(CloudflareR2Backend::new(r2_cfg).context("failed to initialize r2 backend")?);
        restore_from_snapshot(&args.snapshot, &args.data, source_backend, args.force)
            .await
            .context("restore failed")?
    } else {
        return Err(anyhow!(
            "restore requires either --source-dir or --config with [r2]"
        ));
    };

    println!(
        "segments_restored={} packs_restored={} dicts_restored={}",
        report.segments_restored, report.packs_restored, report.dicts_restored
    );
    Ok(())
}

#[cfg(not(feature = "mesh"))]
fn run_restore(args: &RestoreArgs) -> Result<()> {
    let src_dir = args.source_dir.as_deref().ok_or_else(|| {
        anyhow!("restore requires --source-dir (or rebuild with --features mesh for --config [r2])")
    })?;
    let report = restore_from_dir(&args.snapshot, &args.data, src_dir, args.force)
        .context("restore failed")?;
    println!(
        "segments_restored={} packs_restored={} dicts_restored={}",
        report.segments_restored, report.packs_restored, report.dicts_restored
    );
    Ok(())
}

#[cfg(feature = "mesh")]
fn run_tier(args: &TierArgs) -> Result<()> {
    let _lock = DataDirLock::acquire(&args.data)?;
    let cfg = match &args.config {
        Some(path) => NodeConfig::load(path)?,
        None => NodeConfig::default(),
    };
    #[cfg(feature = "chat-codecs")]
    let active_dict = cfg.active_chat2_dict_id()?;
    #[cfg(feature = "chat-codecs")]
    let (codecs, dict_store) = build_codecs_with_dicts(Some(&args.data), active_dict)?;
    #[cfg(not(feature = "chat-codecs"))]
    let codecs = build_codecs(Some(&args.data))?;
    let codecs = Arc::new(codecs);
    let store = Arc::new(
        Store::open(
            cfg.to_store_config(&args.data),
            Arc::clone(&codecs),
            cfg.build_shapes(),
        )
        .with_context(|| format!("failed to open store at {}", args.data.display()))?,
    );
    let secret = if cfg.node.key_path.is_some() || !cfg.cluster.storage_peers.is_empty() {
        let key_path = cfg
            .node
            .key_path
            .clone()
            .unwrap_or_else(|| args.data.join(DEFAULT_KEY_PATH));
        Some(Arc::new(
            NodeSecret::load_or_create(&key_path)
                .with_context(|| format!("failed to load {}", key_path.display()))?,
        ))
    } else {
        None
    };
    let distributed = build_distributed_storage(&cfg, &args.data, secret.as_ref())?;
    let rt = tokio::runtime::Handle::current();
    if let Some(dist) = &distributed {
        store.attach_distributed(Arc::clone(dist), rt.clone());
        #[cfg(feature = "chat-codecs")]
        if let Some(ds) = &dict_store {
            ds.set_fetcher(Arc::new(DistributedDictFetcher::new(
                Arc::clone(dist),
                store.manifest_arc(),
                rt.clone(),
            )));
        }
    }
    #[cfg(feature = "chat-codecs")]
    if let Some(dict_id) = active_dict {
        register_active_dict_distributed(
            &store,
            &args.data,
            dict_id,
            distributed.as_ref(),
            Some(&rt),
        )?;
    }
    let files = if let Some(dist) = &distributed {
        FileStore::open_distributed(
            cfg.to_file_store_config(&args.data),
            codecs,
            Some(store.manifest_arc()),
            Arc::clone(dist),
            rt.clone(),
        )
        .with_context(|| format!("failed to open file store at {}", args.data.display()))?
    } else {
        FileStore::open_with_manifest(
            cfg.to_file_store_config(&args.data),
            codecs,
            store.manifest_arc(),
        )
        .with_context(|| format!("failed to open file store at {}", args.data.display()))?
    };

    let policy = TieringPolicy {
        enabled: true,
        cold_offload: args
            .offload_after_days
            .map(|after_days| ColdOffloadPolicy {
                after_days,
                local_budget_bytes: args.local_budget_mib.map(|mib| mib.saturating_mul(1 << 20)),
                ..ColdOffloadPolicy::default()
            })
            .or(cfg.tiering.cold_offload),
    };
    let mut engine = TierEngine::new(Some(Arc::clone(&store)), Some(files), store.manifest_arc());
    if let Some(dist) = distributed {
        engine = engine.with_distributed(dist, rt);
    }
    let report = engine
        .run_now(&policy, args.dry_run)
        .context("tiering run failed")?;
    println!(
        "dry_run={} packs_offloaded={} segments_offloaded={} freed_local={}",
        report.dry_run, report.packs_offloaded, report.segments_offloaded, report.bytes_freed_local
    );
    Ok(())
}

#[cfg(feature = "mesh")]
fn show_node_key(path: &Path) -> Result<()> {
    let secret = NodeSecret::load_or_create(path)
        .with_context(|| format!("failed to load or create {}", path.display()))?;
    let public_key = secret.public_key().context("failed to derive public key")?;
    println!("node_id     {}", public_key.node_id());
    println!("public_key  {public_key}");
    Ok(())
}

fn open_local_store(data_dir: &Path) -> Result<(DataDirLock, Store)> {
    let lock = DataDirLock::acquire(data_dir)?;
    let codecs = Arc::new(build_codecs(Some(data_dir))?);
    let store = Store::open(StoreConfig::new(data_dir), codecs, Vec::new())
        .with_context(|| format!("failed to open store at {}", data_dir.display()))?;
    Ok((lock, store))
}

#[cfg(feature = "files")]
fn open_local_file_store(data_dir: &Path) -> Result<(DataDirLock, FileStore)> {
    let lock = DataDirLock::acquire(data_dir)?;
    let codecs = Arc::new(build_codecs(Some(data_dir))?);
    let manifest = Arc::new(
        ManifestDb::open(&data_dir.join("manifest.db"), PartitionSpec::default(), 1)
            .with_context(|| format!("failed to open manifest at {}", data_dir.display()))?,
    );
    let files = FileStore::open_with_manifest(FileStoreConfig::new(data_dir), codecs, manifest)
        .with_context(|| format!("failed to open file store at {}", data_dir.display()))?;
    Ok((lock, files))
}

#[cfg(feature = "mesh")]
async fn connect_mesh(target: &MeshTarget) -> Result<(BusClient, Duration)> {
    match target {
        MeshTarget::Mtls {
            addr,
            key,
            server_key,
            timeout: op_timeout,
        } => {
            let secret = NodeSecret::load(key)
                .with_context(|| format!("failed to read {}", key.display()))?;
            let hello = HelloOptions {
                node_id: secret.node_id().context("failed to derive node id")?,
                role: PeerRole::Admin,
                instance: None,
                manifest: None,
            };
            let client = timeout(
                *op_timeout,
                BusClient::connect_mtls(*addr, &secret, *server_key, hello),
            )
            .await
            .map_err(|_| anyhow!("connection timed out after {}s", op_timeout.as_secs()))?
            .context("failed to connect over mtls")?;
            Ok((client, *op_timeout))
        }
        MeshTarget::Unix {
            socket,
            timeout: op_timeout,
        } => {
            let hello = HelloOptions {
                node_id: NodeId::from_public_key(b"enola-local-cli"),
                role: PeerRole::Admin,
                instance: None,
                manifest: None,
            };
            let client = timeout(*op_timeout, BusClient::connect_unix(socket, hello))
                .await
                .map_err(|_| anyhow!("connection timed out after {}s", op_timeout.as_secs()))?
                .with_context(|| format!("failed to connect to {}", socket.display()))?;
            Ok((client, *op_timeout))
        }
    }
}

async fn show_status(target: &TargetArgs) -> Result<()> {
    match target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, store) = open_local_store(&data_dir)?;
            let node_id = load_or_create_local_node_id(Some(&data_dir))?;
            let last = store.last().context("failed to read last sequence")?;
            let health = JournalReader::health(&store);
            println!("node     {node_id}");
            if let Some(seq) = last {
                println!("last     {seq}");
            }
            println!("segments {}", health.sealed_segments);
            println!("unsealed {}", health.unsealed_events);
            Ok(())
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            let status = client.status().await.context("failed to fetch status")?;
            println!("node     {}", status.node_id);
            println!("stored   {}", status.stored);
            if let Some(last) = status.last {
                println!("last     {last}");
            }
            if let Some(lag) = status.last_ingest_lag_ms {
                println!("lag_ms   {lag}");
            }
            println!("segments {}", status.sealed_segments);
            println!("unsealed {}", status.unsealed_events);
            for (name, module) in status.modules {
                println!(
                    "module   {name}  {}  restarts={}  dlq={}",
                    module.activity, module.restarts, module.dead_letters
                );
            }
            Ok(())
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let (client, op_timeout) = connect_mesh(&mesh).await?;
            let status = timeout(op_timeout, client.status())
                .await
                .map_err(|_| anyhow!("status request timed out"))?
                .context("failed to fetch status")?;
            println!("node     {}", status.node_id);
            println!("stored   {}", status.writer.stored);
            if let Some(last) = status.writer.last {
                println!("last     {last}");
            }
            if let Some(lag) = status.writer.last_ingest_lag_ms {
                println!("lag_ms   {lag}");
            }
            for (name, module) in status.modules {
                println!(
                    "module   {name}  {:?}  restarts={}  dlq={}",
                    module.activity, module.restarts, module.dead_letters
                );
            }
            Ok(())
        }
    }
}

#[cfg(feature = "mesh")]
async fn send_command(args: &CommandArgs) -> Result<()> {
    let ResolvedTarget::Mesh(mesh) = args.target.resolve()? else {
        return Err(anyhow!(
            "command requires ENOBUS transport (--socket or --connect)"
        ));
    };
    let payload_bytes = if let Some(path) = &args.payload_file {
        fs::read(path).with_context(|| format!("failed to read {}", path.display()))?
    } else if args.payload_stdin {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .context("failed to read payload from stdin")?;
        buf
    } else {
        args.payload.as_bytes().to_vec()
    };
    let (client, op_timeout) = connect_mesh(&mesh).await?;
    let reply = timeout(
        op_timeout,
        client.command(&args.module, &args.name, Payload::from(payload_bytes)),
    )
    .await
    .map_err(|_| anyhow!("command timed out"))?
    .context("command failed")?;
    if let Ok(text) = std::str::from_utf8(reply.as_ref()) {
        println!("{text}");
    } else {
        println!("{} bytes", reply.as_ref().len());
    }
    Ok(())
}

async fn run_ingest(args: &IngestArgs) -> Result<()> {
    let default_source = InstanceName::try_from(args.source.as_str())
        .map_err(|err| anyhow!("invalid --source: {err}"))?;
    let default_stream = args
        .stream
        .as_deref()
        .map(|s| Stream::try_from(s).map_err(|err| anyhow!("invalid --stream: {err}")))
        .transpose()?;
    let default_kind = args
        .kind
        .as_deref()
        .map(|k| Kind::try_from(k).map_err(|err| anyhow!("invalid --kind: {err}")))
        .transpose()?;
    if args.plain_text && (default_stream.is_none() || default_kind.is_none()) {
        return Err(anyhow!("--plain-text requires both --stream and --kind"));
    }
    let lane = parse_ingress_lane(&args.lane).map_err(|err| anyhow!("{err}"))?;
    let batch_limit = args.batch_size.clamp(1, 4_096);
    let defaults = IngestDefaults {
        source: Some(default_source.clone()),
        stream: default_stream.clone(),
        kind: default_kind.clone(),
        version: args.version.max(1),
    };

    let mut reader: Box<dyn BufRead> = match &args.file {
        Some(path) => {
            let file =
                File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
            Box::new(BufReader::with_capacity(64 << 10, file))
        }
        None => Box::new(BufReader::with_capacity(64 << 10, io::stdin())),
    };

    match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let _ = lane;
            run_ingest_local(
                &data_dir,
                &mut reader,
                &defaults,
                args.plain_text,
                batch_limit,
            )
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            let params = HttpIngestParams {
                source: args.source.clone(),
                default_stream: args.stream.clone(),
                default_kind: args.kind.clone(),
                default_version: args.version.max(1),
                lane: args.lane.clone(),
                batch_size: batch_limit,
                plain_text: args.plain_text,
            };
            let summary = client.ingest_ndjson_chunked(&mut reader, &params).await?;
            print_ingest_summary(
                summary.accepted,
                summary.first_sequence,
                summary.last_sequence,
            );
            Ok(())
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            run_ingest_mesh(
                &mesh,
                &mut reader,
                &defaults,
                lane,
                args.plain_text,
                batch_limit,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_ingest_local(
    data_dir: &Path,
    reader: &mut dyn BufRead,
    defaults: &IngestDefaults,
    plain_text: bool,
    batch_limit: usize,
) -> Result<()> {
    let (_lock, store) = open_local_store(data_dir)?;
    let default_source = defaults
        .source
        .clone()
        .ok_or_else(|| anyhow!("missing --source"))?;
    let mut builder = IngestBatchBuilder::new(batch_limit);
    let mut line_buf = Vec::<u8>::with_capacity(4 << 10);
    let mut line_no = 0usize;
    let mut accepted = 0u64;
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;

    let flush_local = |store: &Store,
                       src: InstanceName,
                       drafts: Vec<kernel::Draft>,
                       accepted: &mut u64,
                       first_seq: &mut Option<u64>,
                       last_seq: &mut Option<u64>|
     -> Result<()> {
        if drafts.is_empty() {
            return Ok(());
        }
        let now = Timestamp::now();
        let count = drafts.len() as u64;
        let events: Vec<Event> = drafts
            .into_iter()
            .map(|draft| draft.into_event(src.clone(), now))
            .collect();
        let first = store
            .append(&events)
            .with_context(|| format!("local append failed (committed={})", *accepted))?;
        *accepted = accepted.saturating_add(count);
        if first_seq.is_none() {
            *first_seq = Some(first.get());
        }
        *last_seq = Some(first.plus(count.saturating_sub(1)).get());
        Ok(())
    };

    let mut parse_err: Option<String> = None;
    loop {
        line_buf.clear();
        let read = reader
            .read_until(b'\n', &mut line_buf)
            .with_context(|| format!("failed reading line {}", line_no + 1))?;
        if read == 0 {
            break;
        }
        line_no += 1;
        let line_bytes = strip_line_end(&line_buf);
        if is_blank_ascii_bytes(line_bytes) {
            continue;
        }
        if plain_text {
            if line_bytes.len() > MAX_PAYLOAD_BYTES {
                parse_err = Some(format!(
                    "line {line_no}: payload exceeds {MAX_PAYLOAD_BYTES} bytes"
                ));
                break;
            }
            let (Some(st), Some(kd)) = (defaults.stream.clone(), defaults.kind.clone()) else {
                return Err(anyhow!("--plain-text requires --stream and --kind"));
            };
            let est = line_bytes.len().saturating_add(64);
            if builder.should_flush(&default_source, est, batch_limit, INGEST_BATCH_WIRE_BUDGET)
                && let Some((src, drafts)) = builder.take_batch()
            {
                flush_local(
                    &store,
                    src,
                    drafts,
                    &mut accepted,
                    &mut first_seq,
                    &mut last_seq,
                )?;
            }
            builder.push_plain_text(default_source.clone(), st, kd, defaults.version, line_bytes);
        } else {
            let rec: IngestRecordRef<'_> = match serde_json::from_slice(line_bytes) {
                Ok(rec) => rec,
                Err(err) => {
                    parse_err = Some(format!("line {line_no}: invalid json: {err}"));
                    break;
                }
            };
            let prepared = match builder.prepare_record(rec, defaults) {
                Ok(item) => item,
                Err(err) => {
                    parse_err = Some(format!("line {line_no}: {err}"));
                    break;
                }
            };
            if builder.should_flush(
                prepared.source(),
                prepared.est_bytes(),
                batch_limit,
                INGEST_BATCH_WIRE_BUDGET,
            ) && let Some((src, drafts)) = builder.take_batch()
            {
                flush_local(
                    &store,
                    src,
                    drafts,
                    &mut accepted,
                    &mut first_seq,
                    &mut last_seq,
                )?;
            }
            builder.push_prepared(prepared);
        }
    }

    if let Some((src, drafts)) = builder.take_batch() {
        flush_local(
            &store,
            src,
            drafts,
            &mut accepted,
            &mut first_seq,
            &mut last_seq,
        )?;
    }
    if accepted > 0 {
        store
            .seal_wal()
            .context("failed to seal wal after ingest")?;
    }
    if let Some(reason) = parse_err {
        return Err(anyhow!("{reason} (committed={accepted})"));
    }
    print_ingest_summary(accepted, first_seq, last_seq);
    Ok(())
}

#[cfg(feature = "mesh")]
#[allow(clippy::too_many_lines)]
async fn run_ingest_mesh(
    mesh: &MeshTarget,
    reader: &mut dyn BufRead,
    defaults: &IngestDefaults,
    lane: kernel::IngressLane,
    plain_text: bool,
    batch_limit: usize,
) -> Result<()> {
    let default_source = defaults
        .source
        .clone()
        .ok_or_else(|| anyhow!("missing --source"))?;
    let (client, op_timeout) = connect_mesh(mesh).await?;
    let mut emit_stream = client.open_emit_stream();
    let mut in_flight: VecDeque<u64> = VecDeque::with_capacity(CLI_EMIT_PIPELINE_DEPTH);
    let mut builder = IngestBatchBuilder::new(batch_limit);
    let mut line_buf = Vec::<u8>::with_capacity(4 << 10);
    let mut line_no = 0usize;
    let mut accepted = 0u64;
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;

    loop {
        line_buf.clear();
        let read = reader
            .read_until(b'\n', &mut line_buf)
            .with_context(|| format!("failed reading line {}", line_no + 1))?;
        if read == 0 {
            break;
        }
        line_no += 1;
        let line_bytes = strip_line_end(&line_buf);
        if is_blank_ascii_bytes(line_bytes) {
            continue;
        }
        if plain_text {
            if line_bytes.len() > MAX_PAYLOAD_BYTES {
                drain_cli_emit_acks(
                    &mut emit_stream,
                    op_timeout,
                    &mut in_flight,
                    &mut accepted,
                    &mut first_seq,
                    &mut last_seq,
                )
                .await?;
                return Err(anyhow!(
                    "line {line_no}: payload exceeds {MAX_PAYLOAD_BYTES} bytes (committed={accepted})"
                ));
            }
            let (Some(st), Some(kd)) = (defaults.stream.clone(), defaults.kind.clone()) else {
                return Err(anyhow!("--plain-text requires --stream and --kind"));
            };
            let est = line_bytes.len().saturating_add(64);
            if builder.should_flush(&default_source, est, batch_limit, INGEST_BATCH_WIRE_BUDGET)
                && let Some((src, drafts)) = builder.take_batch()
            {
                send_cli_emit_batch(
                    &mut emit_stream,
                    src,
                    lane,
                    drafts,
                    false,
                    op_timeout,
                    &mut in_flight,
                    &mut accepted,
                    &mut first_seq,
                    &mut last_seq,
                )
                .await?;
            }
            builder.push_plain_text(default_source.clone(), st, kd, defaults.version, line_bytes);
        } else {
            let rec: IngestRecordRef<'_> = match serde_json::from_slice(line_bytes) {
                Ok(rec) => rec,
                Err(err) => {
                    drain_cli_emit_acks(
                        &mut emit_stream,
                        op_timeout,
                        &mut in_flight,
                        &mut accepted,
                        &mut first_seq,
                        &mut last_seq,
                    )
                    .await?;
                    return Err(anyhow!(
                        "line {line_no}: invalid json (committed={accepted}): {err}"
                    ));
                }
            };
            let prepared = match builder.prepare_record(rec, defaults) {
                Ok(item) => item,
                Err(err) => {
                    drain_cli_emit_acks(
                        &mut emit_stream,
                        op_timeout,
                        &mut in_flight,
                        &mut accepted,
                        &mut first_seq,
                        &mut last_seq,
                    )
                    .await?;
                    return Err(anyhow!("line {line_no}: {err} (committed={accepted})"));
                }
            };
            if builder.should_flush(
                prepared.source(),
                prepared.est_bytes(),
                batch_limit,
                INGEST_BATCH_WIRE_BUDGET,
            ) && let Some((src, drafts)) = builder.take_batch()
            {
                send_cli_emit_batch(
                    &mut emit_stream,
                    src,
                    lane,
                    drafts,
                    false,
                    op_timeout,
                    &mut in_flight,
                    &mut accepted,
                    &mut first_seq,
                    &mut last_seq,
                )
                .await?;
            }
            builder.push_prepared(prepared);
        }
    }

    if let Some((src, drafts)) = builder.take_batch() {
        send_cli_emit_batch(
            &mut emit_stream,
            src,
            lane,
            drafts,
            true,
            op_timeout,
            &mut in_flight,
            &mut accepted,
            &mut first_seq,
            &mut last_seq,
        )
        .await?;
    } else if !in_flight.is_empty() {
        send_cli_emit_batch(
            &mut emit_stream,
            default_source,
            lane,
            Vec::new(),
            true,
            op_timeout,
            &mut in_flight,
            &mut accepted,
            &mut first_seq,
            &mut last_seq,
        )
        .await?;
    }

    drain_cli_emit_acks(
        &mut emit_stream,
        op_timeout,
        &mut in_flight,
        &mut accepted,
        &mut first_seq,
        &mut last_seq,
    )
    .await?;

    print_ingest_summary(accepted, first_seq, last_seq);
    Ok(())
}

fn print_ingest_summary(accepted: u64, first_seq: Option<u64>, last_seq: Option<u64>) {
    println!(
        "accepted={accepted} first_sequence={} last_sequence={}",
        first_seq.map_or_else(|| "none".to_owned(), |s| s.to_string()),
        last_seq.map_or_else(|| "none".to_owned(), |s| s.to_string())
    );
}

#[cfg(feature = "mesh")]
#[allow(clippy::too_many_arguments)]
async fn send_cli_emit_batch(
    stream: &mut EmitStream,
    source: InstanceName,
    lane: kernel::IngressLane,
    batch: Vec<Draft>,
    end_stream: bool,
    op_timeout: Duration,
    in_flight: &mut VecDeque<u64>,
    accepted: &mut u64,
    first_seq: &mut Option<u64>,
    last_seq: &mut Option<u64>,
) -> Result<()> {
    while in_flight.len() >= CLI_EMIT_PIPELINE_DEPTH {
        recv_cli_emit_ack(stream, op_timeout, in_flight, accepted, first_seq, last_seq).await?;
    }
    let count = batch.len() as u64;
    timeout(
        op_timeout,
        stream.send_as(source, lane, batch, true, end_stream),
    )
    .await
    .map_err(|_| anyhow!("ingest send timed out (committed={})", *accepted))?
    .with_context(|| format!("ingest send failed (committed={})", *accepted))?;
    in_flight.push_back(count);
    Ok(())
}

#[cfg(feature = "mesh")]
async fn recv_cli_emit_ack(
    stream: &mut EmitStream,
    op_timeout: Duration,
    in_flight: &mut VecDeque<u64>,
    accepted: &mut u64,
    first_seq: &mut Option<u64>,
    last_seq: &mut Option<u64>,
) -> Result<()> {
    let Some(count) = in_flight.pop_front() else {
        return Ok(());
    };
    let first = timeout(op_timeout, stream.recv_ack())
        .await
        .map_err(|_| anyhow!("ingest ack timed out (committed={})", *accepted))?
        .with_context(|| format!("ingest batch failed (committed={})", *accepted))?;
    if count > 0 {
        *accepted = accepted.saturating_add(count);
        if let Some(seq) = first {
            if first_seq.is_none() {
                *first_seq = Some(seq.get());
            }
            *last_seq = Some(seq.plus(count.saturating_sub(1)).get());
        }
    }
    Ok(())
}

#[cfg(feature = "mesh")]
async fn drain_cli_emit_acks(
    stream: &mut EmitStream,
    op_timeout: Duration,
    in_flight: &mut VecDeque<u64>,
    accepted: &mut u64,
    first_seq: &mut Option<u64>,
    last_seq: &mut Option<u64>,
) -> Result<()> {
    while !in_flight.is_empty() {
        recv_cli_emit_ack(stream, op_timeout, in_flight, accepted, first_seq, last_seq).await?;
    }
    Ok(())
}

fn strip_line_end(bytes: &[u8]) -> &[u8] {
    let without_lf = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn is_blank_ascii_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

async fn run_query(args: &QueryArgs) -> Result<()> {
    let source = args
        .source
        .as_deref()
        .map(|s| InstanceName::try_from(s).map_err(|e| anyhow!("invalid --source: {e}")))
        .transpose()?;
    let stream = match &args.stream {
        None => None,
        Some(raw) => {
            let src = source
                .clone()
                .ok_or_else(|| anyhow!("--source is required when --stream is specified"))?;
            let st =
                Stream::try_from(raw.as_str()).map_err(|e| anyhow!("invalid --stream: {e}"))?;
            Some(StreamId {
                source: src,
                stream: st,
            })
        }
    };
    let kind = args
        .kind
        .as_deref()
        .map(|k| Kind::try_from(k).map_err(|e| anyhow!("invalid --kind: {e}")))
        .transpose()?;
    let since = args
        .since
        .as_deref()
        .map(|s| parse_timestamp_str(s).map_err(|e| anyhow!("{e}")))
        .transpose()?;
    let until = args
        .until
        .as_deref()
        .map(|s| parse_timestamp_str(s).map_err(|e| anyhow!("{e}")))
        .transpose()?;
    let ingested_since = args
        .ingested_since
        .as_deref()
        .map(|s| parse_timestamp_str(s).map_err(|e| anyhow!("{e}")))
        .transpose()?;
    let ingested_until = args
        .ingested_until
        .as_deref()
        .map(|s| parse_timestamp_str(s).map_err(|e| anyhow!("{e}")))
        .transpose()?;
    let parent = args
        .parent
        .as_deref()
        .map(|p| parse_origin_str(p).map_err(|e| anyhow!("{e}")))
        .transpose()?;

    let query = Query {
        source,
        stream,
        kind,
        sender: args.sender,
        text: args.text.clone(),
        since,
        until,
        ingested_since,
        ingested_until,
        parent,
        limit: args.limit,
    };

    let events = match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, store) = open_local_store(&data_dir)?;
            store.query(&query).context("query failed")?
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            client.query_events(&query).await.context("query failed")?
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let (client, op_timeout) = connect_mesh(&mesh).await?;
            timeout(op_timeout, client.query(query))
                .await
                .map_err(|_| anyhow!("query timed out"))?
                .context("query failed")?
        }
    };
    print_events(&events, args.format)
}

async fn run_streams(target: &TargetArgs) -> Result<()> {
    let streams = match target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, store) = open_local_store(&data_dir)?;
            store.streams().context("streams request failed")?
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            client
                .list_streams()
                .await
                .context("streams request failed")?
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let (client, op_timeout) = connect_mesh(&mesh).await?;
            timeout(op_timeout, client.streams())
                .await
                .map_err(|_| anyhow!("streams request timed out"))?
                .context("streams request failed")?
        }
    };
    for sid in streams {
        println!("{}/{}", sid.source, sid.stream);
    }
    Ok(())
}

async fn run_latest(args: &LatestArgs) -> Result<()> {
    let source = InstanceName::try_from(args.source.as_str())
        .map_err(|e| anyhow!("invalid --source: {e}"))?;
    let stream =
        Stream::try_from(args.stream.as_str()).map_err(|e| anyhow!("invalid --stream: {e}"))?;
    let before = match (&args.before_at, args.before_seq) {
        (None, None) => None,
        (Some(at_raw), Some(seq_u64)) => {
            let at = parse_timestamp_str(at_raw).map_err(|e| anyhow!("{e}"))?;
            let seq = NonZeroU64::new(seq_u64)
                .map(Sequence::new)
                .ok_or_else(|| anyhow!("--before-seq must be >= 1"))?;
            Some(Cursor { at, sequence: seq })
        }
        _ => {
            return Err(anyhow!(
                "--before-at and --before-seq must both be provided"
            ));
        }
    };
    let sid = StreamId { source, stream };
    let events = match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, store) = open_local_store(&data_dir)?;
            let limit = NonZeroUsize::new(usize::try_from(args.limit.max(1)).unwrap_or(50))
                .unwrap_or(NonZeroUsize::MIN);
            store
                .latest(&sid, before, limit)
                .context("latest request failed")?
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            client
                .latest_events(&sid, before, args.limit)
                .await
                .context("latest request failed")?
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let (client, op_timeout) = connect_mesh(&mesh).await?;
            timeout(op_timeout, client.latest(sid, before, args.limit))
                .await
                .map_err(|_| anyhow!("latest request timed out"))?
                .context("latest request failed")?
        }
    };
    print_events(&events, args.format)
}

async fn run_find(args: &FindArgs) -> Result<()> {
    let source = InstanceName::try_from(args.source.as_str())
        .map_err(|e| anyhow!("invalid --source: {e}"))?;
    let stream =
        Stream::try_from(args.stream.as_str()).map_err(|e| anyhow!("invalid --stream: {e}"))?;
    let key = Key::try_from(args.key.as_str()).map_err(|e| anyhow!("invalid --key: {e}"))?;
    let sid = StreamId { source, stream };
    let events = match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, store) = open_local_store(&data_dir)?;
            store.find(&sid, &key).context("find request failed")?
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            client
                .find_by_key(&sid, &key)
                .await
                .context("find request failed")?
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let (client, op_timeout) = connect_mesh(&mesh).await?;
            timeout(op_timeout, client.find(sid, key))
                .await
                .map_err(|_| anyhow!("find request timed out"))?
                .context("find request failed")?
        }
    };
    print_events(&events, args.format)
}

fn print_events(events: &[StoredEvent], format: QueryOutputFormat) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 << 10, stdout.lock());
    for stored in events {
        match format {
            QueryOutputFormat::Jsonl => {
                write_stored_event_json(&mut out, stored, false, false)?;
                out.write_all(b"\n")?;
            }
            QueryOutputFormat::Pretty => {
                let ev = &stored.event;
                let body = std::str::from_utf8(ev.payload.as_ref()).map_or_else(
                    |_| format!("<{} binary bytes>", ev.payload.len()),
                    ToOwned::to_owned,
                );
                writeln!(
                    out,
                    "#{} [{}/{}] {}:v{} at={} key={} {}",
                    stored.sequence.get(),
                    ev.source,
                    ev.stream,
                    ev.kind,
                    ev.version,
                    ev.at.as_millis(),
                    ev.key.as_ref().map_or("-", AsRef::as_ref),
                    body
                )?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(feature = "files")]
async fn run_put_file(args: &PutFileArgs) -> Result<()> {
    let hint = parse_media_hint(&args.hint).map_err(|e| anyhow!("{e}"))?;
    match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => {
            let (_lock, files) = open_local_file_store(&data_dir)?;
            let mut file = File::open(&args.path)
                .with_context(|| format!("failed to open {}", args.path.display()))?;
            let saved = files
                .put_stream(&mut file, hint)
                .context("file upload failed")?;
            println!(
                "hash={} packed_size={} is_new={}",
                saved.hash, saved.packed_size, saved.is_new
            );
            Ok(())
        }
        ResolvedTarget::Http(cfg) => {
            let client = HttpClient::new(cfg)?;
            let saved = client.put_file(&args.path, &args.hint).await?;
            println!(
                "hash={} packed_size={} is_new={}",
                saved.hash, saved.packed_size, saved.is_new
            );
            Ok(())
        }
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => {
            let path = args.path.clone();
            let (hash, total_size) =
                tokio::task::spawn_blocking(move || -> Result<(FileHash, u64)> {
                    let mut file = File::open(&path)
                        .with_context(|| format!("failed to open {}", path.display()))?;
                    let mut hasher = Sha256::new();
                    let mut buf = vec![0u8; 64 << 10];
                    let mut total = 0u64;
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        total = total.saturating_add(n as u64);
                    }
                    let digest: [u8; 32] = hasher.finalize().into();
                    Ok((FileHash::from(digest), total))
                })
                .await
                .context("hash task interrupted")??;

            let (client, op_timeout) = connect_mesh(&mesh).await?;
            let missing = timeout(op_timeout, client.file_check(&[hash]))
                .await
                .map_err(|_| anyhow!("file check timed out"))?
                .context("file check failed")?;
            if missing.is_empty() {
                let packed_size = client
                    .file_head(hash)
                    .await
                    .ok()
                    .flatten()
                    .map_or(total_size, |m| m.packed_size);
                println!("hash={hash} packed_size={packed_size} is_new=false");
                return Ok(());
            }
            let file = File::open(&args.path)
                .with_context(|| format!("failed to open {}", args.path.display()))?;
            let saved = client
                .put_file_reader(hash, hint, total_size, file, None)
                .await
                .context("file upload failed")?;
            println!(
                "hash={} packed_size={} is_new={}",
                saved.hash, saved.packed_size, saved.is_new
            );
            Ok(())
        }
    }
}

#[cfg(feature = "files")]
fn temp_download_path(output: &Path) -> Result<PathBuf> {
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("enola-download"),
        std::process::id()
    );
    Ok(output.with_file_name(tmp_name))
}

#[cfg(feature = "files")]
async fn run_get_file(args: &GetFileArgs) -> Result<()> {
    let hash =
        parse_file_hash_hex(&args.hash).ok_or_else(|| anyhow!("invalid 64-char sha256 hash"))?;
    match args.target.resolve()? {
        ResolvedTarget::Local(data_dir) => run_get_file_local(&data_dir, hash, &args.output),
        ResolvedTarget::Http(cfg) => run_get_file_http(cfg, hash, &args.output).await,
        #[cfg(feature = "mesh")]
        ResolvedTarget::Mesh(mesh) => run_get_file_mesh(&mesh, hash, &args.output).await,
    }
}

#[cfg(feature = "files")]
fn run_get_file_local(data_dir: &Path, hash: kernel::FileHash, output: &Path) -> Result<()> {
    let (_lock, files) = open_local_file_store(data_dir)?;
    let Some(mut reader) = files.open(&hash).context("failed to open file")? else {
        return Err(anyhow!("file {hash} not found"));
    };
    let meta = reader.meta();
    if output.as_os_str() == "-" {
        let mut stdout = io::stdout().lock();
        io::copy(&mut reader, &mut stdout).context("failed writing file to stdout")?;
        return Ok(());
    }
    let tmp_path = temp_download_path(output)?;
    let copy_res = (|| -> Result<()> {
        let mut tmp_file = File::create(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        io::copy(&mut reader, &mut tmp_file).context("failed writing file")?;
        let _ = tmp_file.sync_all();
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fs::rename(&tmp_path, output).with_context(|| {
        format!(
            "failed to move {} to {}",
            tmp_path.display(),
            output.display()
        )
    })?;
    println!(
        "hash={} raw_size={} exact={} output={}",
        meta.hash,
        meta.raw_size,
        meta.is_exact,
        output.display()
    );
    Ok(())
}

#[cfg(feature = "files")]
async fn run_get_file_http(
    cfg: HttpClientConfig,
    hash: kernel::FileHash,
    output: &Path,
) -> Result<()> {
    let client = HttpClient::new(cfg)?;
    if output.as_os_str() == "-" {
        let mut stdout = io::stdout();
        let res = client
            .get_file(hash, &mut stdout)
            .await
            .context("file download failed")?;
        if res.is_none() {
            return Err(anyhow!("file {hash} not found"));
        }
        return Ok(());
    }
    let tmp_path = temp_download_path(output)?;
    let mut tmp_file = File::create(&tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    match client.get_file(hash, &mut tmp_file).await {
        Ok(Some(meta)) => {
            let _ = tmp_file.sync_all();
            drop(tmp_file);
            fs::rename(&tmp_path, output).with_context(|| {
                format!(
                    "failed to move {} to {}",
                    tmp_path.display(),
                    output.display()
                )
            })?;
            println!(
                "hash={} raw_size={} exact={} output={}",
                meta.hash,
                meta.raw_size,
                meta.is_exact,
                output.display()
            );
            Ok(())
        }
        Ok(None) => {
            let _ = fs::remove_file(&tmp_path);
            Err(anyhow!("file {hash} not found"))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err).context("file download failed")
        }
    }
}

#[cfg(all(feature = "files", feature = "mesh"))]
async fn run_get_file_mesh(mesh: &MeshTarget, hash: kernel::FileHash, output: &Path) -> Result<()> {
    let (client, _) = connect_mesh(mesh).await?;
    if output.as_os_str() == "-" {
        let res = client
            .get_file_to_writer(hash, io::stdout())
            .await
            .context("file download failed")?;
        if res.is_none() {
            return Err(anyhow!("file {hash} not found"));
        }
        return Ok(());
    }
    let tmp_path = temp_download_path(output)?;
    let tmp_file = File::create(&tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    match client.get_file_to_writer(hash, tmp_file).await {
        Ok(Some((meta, file))) => {
            let _ = file.sync_all();
            drop(file);
            fs::rename(&tmp_path, output).with_context(|| {
                format!(
                    "failed to move {} to {}",
                    tmp_path.display(),
                    output.display()
                )
            })?;
            println!(
                "hash={} raw_size={} exact={} output={}",
                meta.hash,
                meta.raw_size,
                meta.is_exact,
                output.display()
            );
            Ok(())
        }
        Ok(None) => {
            let _ = fs::remove_file(&tmp_path);
            Err(anyhow!("file {hash} not found"))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err).context("file download failed")
        }
    }
}

fn compact_store(data_dir: &Path, config_path: Option<&Path>) -> Result<()> {
    let _lock = DataDirLock::acquire(data_dir)?;
    let cfg = match config_path {
        Some(path) => NodeConfig::load(path)?,
        None => NodeConfig::default(),
    };
    #[cfg(feature = "chat-codecs")]
    let active_dict = cfg.active_chat2_dict_id()?;
    #[cfg(feature = "chat-codecs")]
    let (codecs, _) = build_codecs_with_dicts(Some(data_dir), active_dict)?;
    #[cfg(not(feature = "chat-codecs"))]
    let codecs = build_codecs(Some(data_dir))?;
    let store = Store::open(
        cfg.to_store_config(data_dir),
        Arc::new(codecs),
        cfg.build_shapes(),
    )
    .with_context(|| format!("failed to open store at {}", data_dir.display()))?;
    #[cfg(feature = "chat-codecs")]
    if let Some(dict_id) = active_dict {
        register_active_dict(&store, data_dir, dict_id)?;
    }
    store.compact_all().context("failed to compact store")?;
    let health = JournalReader::health(&store);
    println!(
        "segments={} unsealed={} generation={}",
        health.sealed_segments,
        health.unsealed_events,
        store.manifest().generation().unwrap_or(0)
    );
    Ok(())
}

fn resolve_serve_config(args: &ServeArgs) -> Result<NodeConfig> {
    if args.memory && args.data.is_some() {
        return Err(anyhow!("--memory and --data are mutually exclusive"));
    }
    if args.no_http && args.http.is_some() {
        return Err(anyhow!("--no-http and --http are mutually exclusive"));
    }

    let mut cfg = match &args.config {
        Some(path) => NodeConfig::load_unvalidated(path)?,
        None => NodeConfig::default(),
    };
    if args.memory {
        cfg.node.data_dir = None;
    } else if let Some(dir) = &args.data {
        cfg.node.data_dir = Some(dir.clone());
    } else if cfg.node.data_dir.is_none() {
        cfg.node.data_dir = Some(PathBuf::from(DEFAULT_DATA_DIR));
    }

    if args.no_http {
        cfg.api = None;
    } else if let Some(addr) = args.http {
        if let Some(api) = &mut cfg.api {
            api.listen = addr;
        } else {
            cfg.api = Some(ApiSection::with_listen(addr));
        }
    } else if cfg.api.is_none() {
        cfg.api = Some(ApiSection::with_listen(DEFAULT_HTTP_BIND));
    }
    if args.allow_insecure_non_loopback
        && let Some(api) = &mut cfg.api
    {
        api.allow_insecure_non_loopback = true;
    }

    #[cfg(feature = "mesh")]
    {
        if let Some(key) = &args.key {
            cfg.node.key_path = Some(key.clone());
        }
        if let Some(sock) = &args.socket {
            cfg.node.socket = Some(sock.clone());
        }
        if let Some(listen) = args.listen {
            cfg.node.listen = Some(listen);
        }
    }
    if let Some(metrics_listen) = args.metrics_listen {
        cfg.node.metrics_listen = Some(metrics_listen);
    }

    cfg.validate()?;
    Ok(cfg)
}

#[allow(clippy::too_many_lines)]
async fn serve(args: &ServeArgs, effective_blocking_cap: usize) -> Result<()> {
    let cfg = resolve_serve_config(args)?;
    let api_tokens = cfg.build_api_tokens()?;
    let api_tls = cfg.build_api_tls();

    let data_dir = cfg.node.data_dir.clone();
    let _data_lock = data_dir.as_deref().map(DataDirLock::acquire).transpose()?;

    #[cfg(feature = "mesh")]
    let (node_id, secret, public_key) = {
        let needs_mesh_identity = cfg.node.listen.is_some()
            || cfg.node.key_path.is_some()
            || !cfg.cluster.storage_peers.is_empty()
            || !cfg.relay.targets.is_empty();
        if needs_mesh_identity {
            let key_path = cfg
                .node
                .key_path
                .clone()
                .or_else(|| data_dir.as_ref().map(|d| d.join(DEFAULT_KEY_PATH)));
            let sec = Arc::new(match key_path.as_deref() {
                Some(path) => NodeSecret::load_or_create(path)
                    .with_context(|| format!("failed to load {}", path.display()))?,
                None => NodeSecret::generate().context("failed to generate ephemeral node key")?,
            });
            let pk = sec.public_key().context("failed to derive public key")?;
            (pk.node_id(), Some(sec), Some(pk))
        } else {
            (
                load_or_create_local_node_id(data_dir.as_deref())?,
                None,
                None,
            )
        }
    };
    #[cfg(not(feature = "mesh"))]
    let node_id = load_or_create_local_node_id(data_dir.as_deref())?;

    #[cfg(feature = "chat-codecs")]
    let active_dict = cfg.active_chat2_dict_id()?;
    #[cfg(all(feature = "mesh", feature = "chat-codecs"))]
    let (codecs, dict_store) = build_codecs_with_dicts(data_dir.as_deref(), active_dict)?;
    #[cfg(all(not(feature = "mesh"), feature = "chat-codecs"))]
    let (codecs, _) = build_codecs_with_dicts(data_dir.as_deref(), active_dict)?;
    #[cfg(not(feature = "chat-codecs"))]
    let codecs = build_codecs(data_dir.as_deref())?;
    let codecs = Arc::new(codecs);

    let mut registry = Registry::default();
    for shape in cfg.build_json_shapes() {
        registry.register_shape(shape);
    }
    #[cfg_attr(not(feature = "mesh"), allow(unused_mut))]
    let mut kernel_cfg = cfg.to_kernel_config();
    #[cfg(feature = "mesh")]
    if let Some(sec_ref) = &secret {
        for target in &cfg.relay.targets {
            let endpoints: Vec<_> = target
                .endpoints
                .iter()
                .map(enola::config::RelayEndpointConfig::to_relay_endpoint)
                .collect::<Result<Vec<_>>>()?;
            let name = target.name.clone();
            let max_bw = target.max_bandwidth_bps;
            let sec = Arc::clone(sec_ref);
            let shapes = registry.shapes().to_vec();
            registry
                .subscriber(
                    Manifest {
                        name: std::borrow::Cow::Owned(name.clone()),
                        version: std::borrow::Cow::Borrowed("1.0.0"),
                        capabilities: Capabilities::READ_FILES,
                        emits: std::borrow::Cow::Borrowed(&[]),
                        commands: std::borrow::Cow::Borrowed(&[]),
                    },
                    move |_| {
                        Ok(Box::new(RelaySender::new(RelaySenderConfig {
                            name: name.clone(),
                            endpoints: endpoints.clone(),
                            secret: Arc::clone(&sec),
                            shapes: shapes.clone(),
                            max_bandwidth_bps: max_bw,
                            spool: None,
                            start_position: StartPosition::Earliest,
                        })))
                    },
                )
                .with_context(|| format!("failed to register relay target {}", target.name))?;
            let inst = InstanceName::try_from(target.name.as_str())
                .map_err(|err| anyhow!("invalid relay target name {:?}: {err}", target.name))?;
            kernel_cfg
                .modules
                .entry(inst)
                .or_insert(kernel::ModuleConfig {
                    module: Some(target.name.clone()),
                    enabled: true,
                    settings: kernel::Settings::default(),
                });
        }
    }

    #[cfg(feature = "mesh")]
    let rt = tokio::runtime::Handle::current();
    let opened = if let Some(dir) = data_dir.as_deref() {
        let store = Arc::new(
            Store::open(
                cfg.to_store_config(dir),
                Arc::clone(&codecs),
                registry.shapes().to_vec(),
            )
            .with_context(|| format!("failed to open store at {}", dir.display()))?,
        );
        #[cfg(feature = "mesh")]
        let distributed = build_distributed_storage(&cfg, dir, secret.as_ref())?;
        #[cfg(feature = "mesh")]
        if let Some(dist) = &distributed {
            store.attach_distributed(Arc::clone(dist), rt.clone());
            #[cfg(feature = "chat-codecs")]
            if let Some(ds) = &dict_store {
                ds.set_fetcher(Arc::new(DistributedDictFetcher::new(
                    Arc::clone(dist),
                    store.manifest_arc(),
                    rt.clone(),
                )));
            }
        }
        #[cfg(all(feature = "mesh", feature = "chat-codecs"))]
        if let Some(dict_id) = active_dict {
            register_active_dict_distributed(
                &store,
                dir,
                dict_id,
                distributed.as_ref(),
                Some(&rt),
            )?;
        }
        #[cfg(all(not(feature = "mesh"), feature = "chat-codecs"))]
        if let Some(dict_id) = active_dict {
            register_active_dict(&store, dir, dict_id)?;
        }
        #[cfg(feature = "files")]
        let file_store = {
            #[cfg(feature = "mesh")]
            let opened_fs = if let Some(dist) = &distributed {
                FileStore::open_distributed(
                    cfg.to_file_store_config(dir),
                    codecs,
                    Some(store.manifest_arc()),
                    Arc::clone(dist),
                    rt.clone(),
                )
                .with_context(|| format!("failed to open file store at {}", dir.display()))?
            } else {
                FileStore::open_with_manifest(
                    cfg.to_file_store_config(dir),
                    codecs,
                    store.manifest_arc(),
                )
                .with_context(|| format!("failed to open file store at {}", dir.display()))?
            };
            #[cfg(not(feature = "mesh"))]
            let opened_fs = FileStore::open_with_manifest(
                cfg.to_file_store_config(dir),
                codecs,
                store.manifest_arc(),
            )
            .with_context(|| format!("failed to open file store at {}", dir.display()))?;
            opened_fs
        };
        #[cfg(feature = "mesh")]
        let objects: Arc<dyn ObjectHandler> = scoped_local_object_handler(dir)?;
        #[cfg(feature = "mesh")]
        let wal_hwms = store.wal_origin_hwms();
        let state = store.state() as Arc<dyn State>;
        #[cfg(feature = "files")]
        let files: Arc<dyn Files> = Arc::new(file_store.clone());
        #[cfg(not(feature = "files"))]
        let files: Arc<dyn Files> = Arc::new(MemoryFiles::default());
        OpenedStorage {
            writer: Arc::clone(&store) as Arc<dyn JournalWriter>,
            reader: Arc::clone(&store) as Arc<dyn JournalReader>,
            state,
            files,
            store: Some(store),
            #[cfg(feature = "files")]
            file_store: Some(file_store),
            #[cfg(feature = "mesh")]
            distributed,
            #[cfg(feature = "mesh")]
            objects: Some(objects),
            #[cfg(feature = "mesh")]
            wal_hwms,
        }
    } else {
        let journal = Arc::new(MemoryJournal::default());
        OpenedStorage {
            writer: Arc::clone(&journal) as Arc<dyn JournalWriter>,
            reader: journal as Arc<dyn JournalReader>,
            state: Arc::new(MemoryState::default()) as Arc<dyn State>,
            files: Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
            store: None,
            #[cfg(feature = "files")]
            file_store: None,
            #[cfg(feature = "mesh")]
            distributed: None,
            #[cfg(feature = "mesh")]
            objects: None,
            #[cfg(feature = "mesh")]
            wal_hwms: HashMap::new(),
        }
    };

    let kernel = Kernel::new(
        node_id,
        registry,
        kernel_cfg,
        opened.writer,
        opened.reader,
        opened.state,
        opened.files,
    )
    .context("failed to build kernel")?;
    let handle = kernel.start();

    #[cfg(feature = "mesh")]
    let socket_path = cfg.node.socket.clone();
    #[cfg(feature = "mesh")]
    let (bus_handle, bound_addr) = {
        let tls_bind = cfg.node.listen.zip(secret.as_deref());
        if socket_path.is_some() || tls_bind.is_some() {
            let trusted = cfg.build_trusted_peers()?;
            let relay_cfg = RelayReceiverConfig {
                dedup_window_capacity: cfg.relay.dedup_window_capacity,
                enforce_media_present: cfg.relay.enforce_media_present,
            };
            let bus_upload_cap = (effective_blocking_cap / 2).clamp(1, MAX_BUS_CONCURRENT_UPLOADS);
            let mut server = BusServer::new(handle.client(), trusted, relay_cfg)
                .with_max_concurrent_uploads(bus_upload_cap);
            server.seed_relay_hwms(opened.wal_hwms);
            if let Some(objects) = opened.objects {
                server = server.with_object_handler(objects);
            }
            let (bh, addr) = server
                .start(socket_path.as_deref(), tls_bind)
                .await
                .context("failed to start enobus server")?;
            (Some(Arc::new(bh)), addr)
        } else {
            (None, None)
        }
    };

    #[cfg(feature = "mesh")]
    let bus_enabled = bus_handle.is_some();
    #[cfg(not(feature = "mesh"))]
    let bus_enabled = false;

    let api_handle = if let Some(api_section) = &cfg.api {
        let mut api_cfg = ApiServerConfig::from_section(api_section, api_tls, api_tokens);
        if let Some(configured) =
            api_cfg.clamp_uploads_for_blocking_cap(effective_blocking_cap, bus_enabled)
        {
            tracing::warn!(
                configured,
                clamped = api_cfg.max_concurrent_uploads,
                blocking_cap = effective_blocking_cap,
                bus_enabled,
                "clamping http max_concurrent_uploads to preserve blocking-pool headroom"
            );
        }
        let ah = ApiServerHandle::start(api_cfg, handle.client())
            .await
            .context("failed to start http api server")?;
        Some(ah)
    } else {
        None
    };

    let maintenance = MaintenanceRunner::start(
        &cfg.maintenance,
        MaintenanceDeps {
            store: opened.store.clone(),
            #[cfg(feature = "files")]
            files: opened.file_store.clone(),
            #[cfg(feature = "mesh")]
            distributed: opened.distributed.clone(),
            #[cfg(feature = "mesh")]
            tier_policy: cfg.tiering.clone(),
        },
    );

    let ready = Arc::new(AtomicBool::new(true));
    let metrics_handle = if let Some(metrics_bind) = cfg.node.metrics_listen {
        #[cfg(feature = "mesh")]
        let active_sessions_fn: Arc<dyn Fn() -> usize + Send + Sync> = match &bus_handle {
            Some(bh) => {
                let bh_c = Arc::clone(bh);
                Arc::new(move || bh_c.active_remote_sessions())
            }
            None => Arc::new(|| 0),
        };
        #[cfg(not(feature = "mesh"))]
        let active_sessions_fn: Arc<dyn Fn() -> usize + Send + Sync> = Arc::new(|| 0);
        let source = Arc::new(MetricsSource {
            kernel: handle.client(),
            store: opened.store.clone(),
            maintenance: maintenance.stats(),
            ready: Arc::clone(&ready),
            active_sessions_fn,
        });
        let mh = MetricsServerHandle::start(metrics_bind, source)
            .await
            .context("failed to start metrics http server")?;
        Some(mh)
    } else {
        None
    };

    let api_addr = api_handle.as_ref().map(ApiServerHandle::local_addr);
    let metrics_addr = metrics_handle.as_ref().map(MetricsServerHandle::local_addr);
    #[cfg(feature = "mesh")]
    {
        let public_key_str = public_key.map(|k| k.to_string());
        tracing::info!(
            %node_id,
            public_key = ?public_key_str,
            ?socket_path,
            ?bound_addr,
            ?api_addr,
            ?metrics_addr,
            "enola started"
        );
    }
    #[cfg(not(feature = "mesh"))]
    tracing::info!(%node_id, ?api_addr, ?metrics_addr, "enola started");

    wait_for_shutdown().await?;
    ready.store(false, Ordering::Release);
    if let Some(ah) = api_handle {
        ah.stop().await;
    }
    if let Some(mh) = metrics_handle {
        mh.stop().await;
    }
    #[cfg(feature = "mesh")]
    if let Some(bh) = bus_handle {
        match Arc::try_unwrap(bh) {
            Ok(owned) => owned.stop().await,
            Err(shared) => {
                tracing::warn!(
                    strong_count = Arc::strong_count(&shared),
                    "bus server handle remained shared during shutdown"
                );
            }
        }
    }
    handle
        .stop()
        .await
        .context("failed to stop kernel cleanly")?;
    maintenance.stop_and_flush().await;
    #[cfg(feature = "mesh")]
    if let Some(path) = socket_path {
        let _ = fs::remove_file(path);
    }
    tracing::info!(%node_id, "enola stopped");
    Ok(())
}

async fn wait_for_shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).context("failed to hook sigterm")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.context("failed to wait for ctrl-c")?;
            }
            _ = terminate.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("failed to wait for ctrl-c")
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_command_tree_has_no_flag_collisions() {
        Cli::command().debug_assert();
    }

    #[test]
    fn serve_cli_overrides_apply_before_config_validation() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("enola.toml");
        std::fs::write(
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

        let base_args = ServeArgs {
            config: Some(cfg_path.clone()),
            data: Some(dir.path().to_path_buf()),
            http: None,
            no_http: false,
            memory: false,
            metrics_listen: None,
            allow_insecure_non_loopback: false,
            #[cfg(feature = "mesh")]
            socket: None,
            #[cfg(feature = "mesh")]
            listen: None,
            #[cfg(feature = "mesh")]
            key: None,
        };
        assert!(resolve_serve_config(&base_args).is_err());

        let allow_insecure_args = ServeArgs {
            allow_insecure_non_loopback: true,
            ..base_args
        };
        let resolved = resolve_serve_config(&allow_insecure_args).unwrap();
        assert!(resolved.api.unwrap().allow_insecure_non_loopback);

        let no_http_args = ServeArgs {
            config: Some(cfg_path.clone()),
            data: Some(dir.path().to_path_buf()),
            http: None,
            no_http: true,
            memory: false,
            metrics_listen: None,
            allow_insecure_non_loopback: false,
            #[cfg(feature = "mesh")]
            socket: None,
            #[cfg(feature = "mesh")]
            listen: None,
            #[cfg(feature = "mesh")]
            key: None,
        };
        assert!(resolve_serve_config(&no_http_args).unwrap().api.is_none());

        let loopback_override = ServeArgs {
            config: Some(cfg_path),
            data: Some(dir.path().to_path_buf()),
            http: Some(DEFAULT_HTTP_BIND),
            no_http: false,
            memory: false,
            metrics_listen: None,
            allow_insecure_non_loopback: false,
            #[cfg(feature = "mesh")]
            socket: None,
            #[cfg(feature = "mesh")]
            listen: None,
            #[cfg(feature = "mesh")]
            key: None,
        };
        let resolved_loopback = resolve_serve_config(&loopback_override).unwrap();
        assert_eq!(resolved_loopback.api.unwrap().listen, DEFAULT_HTTP_BIND);
    }

    #[test]
    fn ingest_local_reports_post_flush_committed_count_on_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let defaults = IngestDefaults {
            source: Some(InstanceName::try_from("app").unwrap()),
            stream: Some(Stream::try_from("chat-1").unwrap()),
            kind: Some(Kind::try_from("message").unwrap()),
            version: 1,
        };
        let mut input = Cursor::new(
            br#"{"payload":{"body":"one"}}
{"payload":{"body":"two"}}
{not valid json
"#
            .as_slice(),
        );
        let err = run_ingest_local(dir.path(), &mut input, &defaults, false, 16)
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 3:"), "{err}");
        assert!(err.contains("committed=2"), "{err}");

        let (_lock, store) = open_local_store(dir.path()).unwrap();
        let stored = store.query(&Query::default()).unwrap();
        assert_eq!(stored.len(), 2);
    }
}
