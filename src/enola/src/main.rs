use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read as _, Write as _};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bus::{
    BusClient, BusServer, EmitStream, HelloOptions, NodePublicKey, NodeSecret, ObjectHandler,
    PeerRole, RelayReceiverConfig, RelaySender, RelaySenderConfig,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use enola::api::{
    ApiServerConfig, ApiServerHandle, IngestBatchBuilder, IngestDefaults, IngestRecordRef,
    parse_ingress_lane, parse_media_hint, parse_origin_str, parse_timestamp_str,
    write_stored_event_json,
};
use enola::config::{LogFormat, MAX_NODE_THREADS, NodeConfig};
use enola::maintenance::MaintenanceRunner;
use enola::metrics::{MetricsServerHandle, MetricsSource};
use enola::ops::{
    DataDirLock, DistributedDictFetcher, build_codecs, build_distributed_storage, export_snapshot,
    install_media_panic_hook, register_active_dict, restore_from_snapshot,
    scoped_local_object_handler, train_dict_hardened, verify_data_dir,
};
use enola::shapes::parse_file_hash_hex;
use kernel::{
    Capabilities, Cursor, Draft, FileHash, Files, InstanceName, JournalReader, JournalWriter,
    Kernel, Key, Kind, MAX_PAYLOAD_BYTES, Manifest, MemoryFiles, MemoryJournal, MemoryState,
    NodeId, Payload, Query, Registry, Sequence, StartPosition, State, StoredEvent, Stream,
    StreamId,
};
use sha2::{Digest, Sha256};
use store::{
    CloudflareR2Backend, ColdOffloadPolicy, DistributedStorage, FileStore, LocalFsBackend,
    MediaReencodePolicy, ObjectBackend, Store, TierEngine, TieringPolicy,
};
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;

const DEFAULT_SOCKET: &str = "enola.sock";
const DEFAULT_KEY_PATH: &str = "node.key";
const DEFAULT_CLI_TIMEOUT_SECS: u64 = 30;
const INGEST_BATCH_WIRE_BUDGET: usize = 4 << 20;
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
    file_store: Option<FileStore>,
    distributed: Option<Arc<DistributedStorage>>,
    objects: Option<Arc<dyn ObjectHandler>>,
    wal_hwms: HashMap<NodeId, Sequence>,
    _lock: Option<DataDirLock>,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    #[arg(long, default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
    #[arg(long)]
    connect: Option<SocketAddr>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    server_key: Option<NodePublicKey>,
    #[arg(long, default_value_t = DEFAULT_CLI_TIMEOUT_SECS)]
    timeout_secs: u64,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(short, long)]
    data: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
}

#[derive(Debug, Args)]
struct TierArgs {
    #[arg(short, long)]
    data: PathBuf,
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    reencode_after_days: Option<u64>,
    #[arg(long, default_value = "still-1")]
    target_codec: String,
    #[arg(long)]
    confirm_irreversible: bool,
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
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    source_dir: Option<PathBuf>,
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct CommandArgs {
    #[command(flatten)]
    target: ConnectArgs,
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
    target: ConnectArgs,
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
    target: ConnectArgs,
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
    target: ConnectArgs,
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
    target: ConnectArgs,
    #[arg(long)]
    source: String,
    #[arg(long)]
    stream: String,
    #[arg(long)]
    key: String,
    #[arg(long, value_enum, default_value_t = QueryOutputFormat::Jsonl)]
    format: QueryOutputFormat,
}

#[derive(Debug, Args)]
struct PutFileArgs {
    #[command(flatten)]
    target: ConnectArgs,
    path: PathBuf,
    #[arg(long, default_value = "auto")]
    hint: String,
}

#[derive(Debug, Args)]
struct GetFileArgs {
    #[command(flatten)]
    target: ConnectArgs,
    hash: String,
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Action {
    Run(RunArgs),
    Ingest(IngestArgs),
    Query(QueryArgs),
    Streams {
        #[command(flatten)]
        target: ConnectArgs,
    },
    Latest(LatestArgs),
    Find(FindArgs),
    PutFile(PutFileArgs),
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
    TrainDict {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 4_096)]
        max_phrases: usize,
    },
    Tier(TierArgs),
    NodeKey {
        #[arg(long, default_value = DEFAULT_KEY_PATH)]
        path: PathBuf,
    },
    Status {
        #[command(flatten)]
        target: ConnectArgs,
    },
    Command(CommandArgs),
    Codecs,
}

fn main() -> Result<()> {
    install_media_panic_hook();
    let cli = Cli::parse();
    let cfg_boot = action_config_path(&cli.action).and_then(|path| NodeConfig::load(path).ok());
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
        codec::configure_max_threads(threads);
        media::configure_max_threads(threads);
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(threads) = max_threads {
        rt_builder
            .worker_threads(threads)
            .max_blocking_threads(threads.max(4));
    }
    let runtime = rt_builder
        .build()
        .context("failed to build async runtime")?;
    runtime.block_on(dispatch_cli(cli.action))
}

fn action_config_path(action: &Action) -> Option<&Path> {
    match action {
        Action::Run(args) => args.config.as_deref(),
        Action::Compact { config, .. } => config.as_deref(),
        Action::Tier(args) => args.config.as_deref(),
        Action::Restore(args) => args.config.as_deref(),
        _ => None,
    }
}

async fn dispatch_cli(action: Action) -> Result<()> {
    match action {
        Action::Run(args) => run(&args).await,
        Action::Ingest(args) => run_ingest(&args).await,
        Action::Query(args) => run_query(&args).await,
        Action::Streams { target } => run_streams(&target).await,
        Action::Latest(args) => run_latest(&args).await,
        Action::Find(args) => run_find(&args).await,
        Action::PutFile(args) => run_put_file(&args).await,
        Action::GetFile(args) => run_get_file(&args).await,
        Action::Compact { data, config } => compact_store(&data, config.as_deref()),
        Action::Verify { data } => run_verify(&data),
        Action::Snapshot { data, output } => run_snapshot(&data, &output),
        Action::Restore(args) => run_restore(&args).await,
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
        Action::Tier(args) => run_tier(&args),
        Action::NodeKey { path } => show_node_key(&path),
        Action::Status { target } => show_status(&target).await,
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
    let (codecs, _) = build_codecs(None, 55, None)?;
    for name in ["raw", "zstd", "chat-1", "photo-1", "chat-2", "photo-2"] {
        if let Some(exact) = codecs.named(name) {
            println!("exact  {:>2}  {}", exact.id(), exact.name());
        }
    }
    if let Some(close) = codecs.close_named("still-1") {
        println!("close  {:>2}  {}", close.id(), close.name());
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

async fn run_restore(args: &RestoreArgs) -> Result<()> {
    let source_backend: Arc<dyn ObjectBackend> = if let Some(src_dir) = &args.source_dir {
        Arc::new(
            LocalFsBackend::new(src_dir)
                .with_context(|| format!("failed to open source dir {}", src_dir.display()))?,
        )
    } else if let Some(cfg_path) = &args.config {
        let cfg = NodeConfig::load(cfg_path)?;
        let r2_cfg = cfg.build_r2_config()?.ok_or_else(|| {
            anyhow!("restore with --config requires [r2] section or --source-dir")
        })?;
        Arc::new(CloudflareR2Backend::new(r2_cfg).context("failed to initialize r2 backend")?)
    } else {
        return Err(anyhow!(
            "restore requires either --source-dir or --config with [r2]"
        ));
    };

    let report = restore_from_snapshot(&args.snapshot, &args.data, source_backend, args.force)
        .await
        .context("restore failed")?;
    println!(
        "segments_restored={} packs_restored={} dicts_restored={}",
        report.segments_restored, report.packs_restored, report.dicts_restored
    );
    Ok(())
}

fn run_tier(args: &TierArgs) -> Result<()> {
    let _lock = DataDirLock::acquire(&args.data)?;
    let cfg = match &args.config {
        Some(path) => NodeConfig::load(path)?,
        None => NodeConfig::default(),
    };
    let active_dict = cfg.active_chat2_dict_id()?;
    let (codecs, dict_store) = build_codecs(Some(&args.data), cfg.node.still_quality, active_dict)?;
    let codecs = Arc::new(codecs);
    let store = Arc::new(
        Store::open(
            cfg.to_store_config(&args.data),
            Arc::clone(&codecs),
            cfg.build_shapes(),
        )
        .with_context(|| format!("failed to open store at {}", args.data.display()))?,
    );
    let key_path = cfg
        .node
        .key_path
        .clone()
        .unwrap_or_else(|| args.data.join(DEFAULT_KEY_PATH));
    let secret = Arc::new(
        NodeSecret::load_or_create(&key_path)
            .with_context(|| format!("failed to load {}", key_path.display()))?,
    );
    let distributed = build_distributed_storage(&cfg, &args.data, &secret)?;
    let rt = tokio::runtime::Handle::current();
    if let Some(dist) = &distributed {
        store.attach_distributed(Arc::clone(dist), rt.clone());
        if let Some(ds) = &dict_store {
            ds.set_fetcher(Arc::new(DistributedDictFetcher::new(
                Arc::clone(dist),
                store.manifest_arc(),
                rt.clone(),
            )));
        }
    }
    if let Some(dict_id) = active_dict {
        register_active_dict(&store, &args.data, dict_id, distributed.as_ref(), Some(&rt))?;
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
        media_reencode: args
            .reencode_after_days
            .map(|after_days| MediaReencodePolicy {
                after_days,
                target_codec: args.target_codec.clone(),
                confirm_irreversible: args.confirm_irreversible,
                ..MediaReencodePolicy::default()
            })
            .or(cfg.tiering.media_reencode),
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
        "dry_run={} packs_scanned={} packs_replaced={} blobs_reencoded={} blobs_kept={} saved_bytes={} packs_offloaded={} segments_offloaded={} freed_local={}",
        report.dry_run,
        report.packs_scanned,
        report.packs_replaced,
        report.blobs_reencoded,
        report.blobs_kept_original,
        report
            .bytes_before_reencode
            .saturating_sub(report.bytes_after_reencode),
        report.packs_offloaded,
        report.segments_offloaded,
        report.bytes_freed_local
    );
    Ok(())
}

fn show_node_key(path: &Path) -> Result<()> {
    let secret = NodeSecret::load_or_create(path)
        .with_context(|| format!("failed to load or create {}", path.display()))?;
    let public_key = secret.public_key().context("failed to derive public key")?;
    println!("node_id     {}", public_key.node_id());
    println!("public_key  {public_key}");
    Ok(())
}

async fn connect_admin(args: &ConnectArgs) -> Result<BusClient> {
    let op_timeout = Duration::from_secs(args.timeout_secs.max(1));
    if let Some(addr) = args.connect {
        let key_path = args
            .key
            .as_deref()
            .ok_or_else(|| anyhow!("--key is required with --connect"))?;
        let server_key = args
            .server_key
            .ok_or_else(|| anyhow!("--server-key is required with --connect"))?;
        let secret = NodeSecret::load(key_path)
            .with_context(|| format!("failed to read {}", key_path.display()))?;
        let hello = HelloOptions {
            node_id: secret.node_id().context("failed to derive node id")?,
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        };
        return timeout(
            op_timeout,
            BusClient::connect_mtls(addr, &secret, server_key, hello),
        )
        .await
        .map_err(|_| anyhow!("connection timed out after {}s", args.timeout_secs))?
        .context("failed to connect over mtls");
    }
    let hello = HelloOptions {
        node_id: NodeId::from_public_key(b"enola-local-cli"),
        role: PeerRole::Admin,
        instance: None,
        manifest: None,
    };
    timeout(op_timeout, BusClient::connect_unix(&args.socket, hello))
        .await
        .map_err(|_| anyhow!("connection timed out after {}s", args.timeout_secs))?
        .with_context(|| format!("failed to connect to {}", args.socket.display()))
}

async fn show_status(args: &ConnectArgs) -> Result<()> {
    let op_timeout = Duration::from_secs(args.timeout_secs.max(1));
    let client = connect_admin(args).await?;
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

async fn send_command(args: &CommandArgs) -> Result<()> {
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
    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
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

#[allow(clippy::too_many_lines)]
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

    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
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
        if args.plain_text {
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
            let (Some(st), Some(kd)) = (default_stream.clone(), default_kind.clone()) else {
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
            let prepared = match builder.prepare_record(rec, &defaults) {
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

    println!(
        "accepted={accepted} first_sequence={} last_sequence={}",
        first_seq.map_or_else(|| "none".to_owned(), |s| s.to_string()),
        last_seq.map_or_else(|| "none".to_owned(), |s| s.to_string())
    );
    Ok(())
}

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
    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
    let events = timeout(op_timeout, client.query(query))
        .await
        .map_err(|_| anyhow!("query timed out"))?
        .context("query failed")?;
    print_events(&events, args.format)
}

async fn run_streams(target: &ConnectArgs) -> Result<()> {
    let op_timeout = Duration::from_secs(target.timeout_secs.max(1));
    let client = connect_admin(target).await?;
    let streams = timeout(op_timeout, client.streams())
        .await
        .map_err(|_| anyhow!("streams request timed out"))?
        .context("streams request failed")?;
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
    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
    let events = timeout(
        op_timeout,
        client.latest(StreamId { source, stream }, before, args.limit),
    )
    .await
    .map_err(|_| anyhow!("latest request timed out"))?
    .context("latest request failed")?;
    print_events(&events, args.format)
}

async fn run_find(args: &FindArgs) -> Result<()> {
    let source = InstanceName::try_from(args.source.as_str())
        .map_err(|e| anyhow!("invalid --source: {e}"))?;
    let stream =
        Stream::try_from(args.stream.as_str()).map_err(|e| anyhow!("invalid --stream: {e}"))?;
    let key = Key::try_from(args.key.as_str()).map_err(|e| anyhow!("invalid --key: {e}"))?;
    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
    let events = timeout(op_timeout, client.find(StreamId { source, stream }, key))
        .await
        .map_err(|_| anyhow!("find request timed out"))?
        .context("find request failed")?;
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

async fn run_put_file(args: &PutFileArgs) -> Result<()> {
    let hint = parse_media_hint(&args.hint).map_err(|e| anyhow!("{e}"))?;
    let path = args.path.clone();
    let (hash, total_size) = tokio::task::spawn_blocking(move || -> Result<(FileHash, u64)> {
        let mut file =
            File::open(&path).with_context(|| format!("failed to open {}", path.display()))?;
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

    let op_timeout = Duration::from_secs(args.target.timeout_secs.max(1));
    let client = connect_admin(&args.target).await?;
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

async fn run_get_file(args: &GetFileArgs) -> Result<()> {
    let hash =
        parse_file_hash_hex(&args.hash).ok_or_else(|| anyhow!("invalid 64-char sha256 hash"))?;
    let client = connect_admin(&args.target).await?;
    if args.output.as_os_str() == "-" {
        let res = client
            .get_file_to_writer(hash, io::stdout())
            .await
            .context("file download failed")?;
        if res.is_none() {
            return Err(anyhow!("file {hash} not found"));
        }
        return Ok(());
    }
    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        args.output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("enola-download"),
        std::process::id()
    );
    let tmp_path = args.output.with_file_name(tmp_name);
    let tmp_file = File::create(&tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    let download = client.get_file_to_writer(hash, tmp_file).await;
    match download {
        Ok(Some((meta, file))) => {
            let _ = file.sync_all();
            drop(file);
            fs::rename(&tmp_path, &args.output).with_context(|| {
                format!(
                    "failed to move {} to {}",
                    tmp_path.display(),
                    args.output.display()
                )
            })?;
            println!(
                "hash={} raw_size={} exact={} output={}",
                meta.hash,
                meta.raw_size,
                meta.is_exact,
                args.output.display()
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
    let active_dict = cfg.active_chat2_dict_id()?;
    let (codecs, _) = build_codecs(Some(data_dir), cfg.node.still_quality, active_dict)?;
    let store = Store::open(
        cfg.to_store_config(data_dir),
        Arc::new(codecs),
        cfg.build_shapes(),
    )
    .with_context(|| format!("failed to open store at {}", data_dir.display()))?;
    if let Some(dict_id) = active_dict {
        register_active_dict(&store, data_dir, dict_id, None, None)?;
    }
    store.compact_all().context("failed to compact store")?;
    let health = kernel::JournalReader::health(&store);
    println!(
        "segments={} unsealed={} generation={}",
        health.sealed_segments,
        health.unsealed_events,
        store.manifest().generation().unwrap_or(0)
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run(args: &RunArgs) -> Result<()> {
    let mut cfg = match &args.config {
        Some(path) => NodeConfig::load(path)?,
        None => NodeConfig::default(),
    };
    if let Some(dir) = &args.data {
        cfg.node.data_dir = Some(dir.clone());
    }
    if let Some(key) = &args.key {
        cfg.node.key_path = Some(key.clone());
    }
    if let Some(sock) = &args.socket {
        cfg.node.socket = Some(sock.clone());
    }
    if let Some(listen) = args.listen {
        cfg.node.listen = Some(listen);
    }
    if let Some(metrics_listen) = args.metrics_listen {
        cfg.node.metrics_listen = Some(metrics_listen);
    }

    let api_tokens = cfg.build_api_tokens()?;
    let api_tls = cfg.build_api_tls();

    let data_dir = cfg.node.data_dir.clone();
    let key_path = cfg
        .node
        .key_path
        .clone()
        .or_else(|| data_dir.as_ref().map(|d| d.join(DEFAULT_KEY_PATH)));
    let secret = Arc::new(match key_path.as_deref() {
        Some(path) => NodeSecret::load_or_create(path)
            .with_context(|| format!("failed to load {}", path.display()))?,
        None => NodeSecret::generate().context("failed to generate ephemeral node key")?,
    });
    let public_key = secret.public_key().context("failed to derive public key")?;
    let node_id = public_key.node_id();
    let active_dict = cfg.active_chat2_dict_id()?;
    let (codecs, dict_store) =
        build_codecs(data_dir.as_deref(), cfg.node.still_quality, active_dict)?;
    let codecs = Arc::new(codecs);

    let mut registry = Registry::default();
    for shape in cfg.build_json_shapes() {
        registry.register_shape(shape);
    }
    let mut kernel_cfg = cfg.to_kernel_config();
    for target in &cfg.relay.targets {
        let endpoints: Vec<_> = target
            .endpoints
            .iter()
            .map(enola::config::RelayEndpointConfig::to_relay_endpoint)
            .collect::<Result<Vec<_>>>()?;
        let name = target.name.clone();
        let max_bw = target.max_bandwidth_bps;
        let sec = Arc::clone(&secret);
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

    let rt = tokio::runtime::Handle::current();
    let opened = if let Some(dir) = data_dir.as_deref() {
        let lock = DataDirLock::acquire(dir)?;
        let store = Arc::new(
            Store::open(
                cfg.to_store_config(dir),
                Arc::clone(&codecs),
                registry.shapes().to_vec(),
            )
            .with_context(|| format!("failed to open store at {}", dir.display()))?,
        );
        let distributed = build_distributed_storage(&cfg, dir, &secret)?;
        if let Some(dist) = &distributed {
            store.attach_distributed(Arc::clone(dist), rt.clone());
            if let Some(ds) = &dict_store {
                ds.set_fetcher(Arc::new(DistributedDictFetcher::new(
                    Arc::clone(dist),
                    store.manifest_arc(),
                    rt.clone(),
                )));
            }
        }
        if let Some(dict_id) = active_dict {
            register_active_dict(&store, dir, dict_id, distributed.as_ref(), Some(&rt))?;
        }
        let file_store = if let Some(dist) = &distributed {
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
        let objects: Arc<dyn ObjectHandler> = scoped_local_object_handler(dir)?;
        let wal_hwms = store.wal_origin_hwms();
        let state = store.state() as Arc<dyn State>;
        OpenedStorage {
            writer: Arc::clone(&store) as Arc<dyn JournalWriter>,
            reader: Arc::clone(&store) as Arc<dyn JournalReader>,
            state,
            files: Arc::new(file_store.clone()) as Arc<dyn Files>,
            store: Some(store),
            file_store: Some(file_store),
            distributed,
            objects: Some(objects),
            wal_hwms,
            _lock: Some(lock),
        }
    } else {
        let journal = Arc::new(MemoryJournal::default());
        OpenedStorage {
            writer: Arc::clone(&journal) as Arc<dyn JournalWriter>,
            reader: journal as Arc<dyn JournalReader>,
            state: Arc::new(MemoryState::default()) as Arc<dyn State>,
            files: Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
            store: None,
            file_store: None,
            distributed: None,
            objects: None,
            wal_hwms: HashMap::new(),
            _lock: None,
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

    let trusted = cfg.build_trusted_peers()?;
    let relay_cfg = RelayReceiverConfig {
        dedup_window_capacity: cfg.relay.dedup_window_capacity,
        enforce_media_present: cfg.relay.enforce_media_present,
    };
    let mut server = BusServer::new(handle.client(), trusted, relay_cfg);
    server.seed_relay_hwms(opened.wal_hwms);
    if let Some(objects) = opened.objects {
        server = server.with_object_handler(objects);
    }
    let socket_path = cfg.node.socket.clone();
    let tls_bind = cfg.node.listen.map(|addr| (addr, secret.as_ref()));
    let (bus_handle, bound_addr) = if socket_path.is_some() || tls_bind.is_some() {
        let (bh, addr) = server
            .start(socket_path.as_deref(), tls_bind)
            .await
            .context("failed to start enobus server")?;
        (Some(Arc::new(bh)), addr)
    } else {
        (None, None)
    };

    let api_handle = if let Some(api_section) = &cfg.api {
        let api_cfg = ApiServerConfig::from_section(api_section, api_tls, api_tokens);
        let ah = ApiServerHandle::start(api_cfg, handle.client())
            .await
            .context("failed to start http api server")?;
        Some(ah)
    } else {
        None
    };

    let maintenance = MaintenanceRunner::start(
        &cfg.maintenance,
        cfg.tiering.clone(),
        opened.store.clone(),
        opened.file_store.clone(),
        opened.distributed.clone(),
    );

    let ready = Arc::new(AtomicBool::new(true));
    let metrics_handle = if let Some(metrics_bind) = cfg.node.metrics_listen {
        let active_sessions_fn: Arc<dyn Fn() -> usize + Send + Sync> = match &bus_handle {
            Some(bh) => {
                let bh_c = Arc::clone(bh);
                Arc::new(move || bh_c.active_remote_sessions())
            }
            None => Arc::new(|| 0),
        };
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
    tracing::info!(
        %node_id,
        %public_key,
        ?socket_path,
        ?bound_addr,
        ?api_addr,
        ?metrics_addr,
        "enola started"
    );
    wait_for_shutdown().await?;
    ready.store(false, Ordering::Release);
    if let Some(ah) = api_handle {
        ah.stop().await;
    }
    if let Some(bh) = bus_handle
        && let Ok(owned) = Arc::try_unwrap(bh)
    {
        owned.stop().await;
    }
    if let Some(mh) = metrics_handle {
        mh.stop().await;
    }
    handle
        .stop()
        .await
        .context("failed to stop kernel cleanly")?;
    maintenance.stop_and_flush().await;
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
