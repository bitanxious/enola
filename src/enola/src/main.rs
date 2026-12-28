use std::collections::HashMap;
use std::fs;
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bus::{
    BusClient, BusServer, HelloOptions, NodePublicKey, NodeSecret, ObjectHandler, PeerRole,
    RelayReceiverConfig, RelaySender, RelaySenderConfig,
};
use clap::{Args, Parser, Subcommand};
use enola::config::{LogFormat, NodeConfig};
use enola::maintenance::MaintenanceRunner;
use enola::metrics::{MetricsServerHandle, MetricsSource};
use enola::ops::{
    DataDirLock, DistributedDictFetcher, build_codecs, build_distributed_storage, export_snapshot,
    install_media_panic_hook, restore_from_snapshot, scoped_local_object_handler,
    train_dict_hardened, verify_data_dir,
};
use kernel::{
    Capabilities, Files, JournalReader, JournalWriter, Kernel, Manifest, MemoryFiles,
    MemoryJournal, MemoryState, NodeId, Payload, Registry, StartPosition, State,
};
use store::{
    CloudflareR2Backend, ColdOffloadPolicy, DistributedStorage, FileStore, LocalFsBackend,
    MediaReencodePolicy, ObjectBackend, Store, StoreConfig, TierEngine, TieringPolicy,
};
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;

const DEFAULT_SOCKET: &str = "enola.sock";
const DEFAULT_KEY_PATH: &str = "node.key";
const DEFAULT_CLI_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Parser)]
#[command(name = "enola", version)]
struct Cli {
    #[arg(long, value_enum, global = true)]
    log_format: Option<LogFormat>,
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
    wal_hwms: HashMap<NodeId, kernel::Sequence>,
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

#[derive(Debug, Subcommand)]
enum Action {
    Run(RunArgs),
    Compact {
        #[arg(short, long)]
        data: PathBuf,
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

#[tokio::main]
async fn main() -> Result<()> {
    install_media_panic_hook();
    let cli = Cli::parse();
    let cfg_log_format = if let Action::Run(ref args) = cli.action
        && let Some(path) = &args.config
    {
        NodeConfig::load(path).ok().map(|c| c.node.log_format)
    } else {
        None
    };
    let format = cli
        .log_format
        .or(cfg_log_format)
        .unwrap_or(LogFormat::Pretty);
    init_logging(format);

    match cli.action {
        Action::Run(args) => run(&args).await,
        Action::Compact { data } => compact_store(&data),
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
            "verification failed with {} error(s)",
            report.errors.len()
        ));
    }
    Ok(())
}

fn run_snapshot(data_dir: &Path, output: &Path) -> Result<()> {
    let snap = export_snapshot(data_dir, output)?;
    println!(
        "partition={} epoch={} generation={} segments={} packs={} dicts={} output={}",
        snap.partition.partition_id,
        snap.epoch,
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
    let (codecs, _) = build_codecs(Some(&args.data), cfg.node.still_quality, active_dict)?;
    let codecs = Arc::new(codecs);
    let store = Arc::new(
        Store::open(
            cfg.to_store_config(&args.data),
            Arc::clone(&codecs),
            Vec::new(),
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

fn compact_store(data_dir: &Path) -> Result<()> {
    let _lock = DataDirLock::acquire(data_dir)?;
    let (codecs, _) = build_codecs(Some(data_dir), 55, None)?;
    let store = Store::open(StoreConfig::new(data_dir), Arc::new(codecs), Vec::new())
        .with_context(|| format!("failed to open store at {}", data_dir.display()))?;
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
        let inst = kernel::InstanceName::try_from(target.name.as_str())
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

    let metrics_addr = metrics_handle.as_ref().map(MetricsServerHandle::local_addr);
    tracing::info!(
        %node_id,
        %public_key,
        ?socket_path,
        ?bound_addr,
        ?metrics_addr,
        "enola started"
    );
    wait_for_shutdown().await?;
    ready.store(false, Ordering::Release);
    if let Some(mh) = metrics_handle {
        mh.stop().await;
    }
    if let Some(bh) = bus_handle
        && let Ok(owned) = Arc::try_unwrap(bh)
    {
        owned.stop().await;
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
