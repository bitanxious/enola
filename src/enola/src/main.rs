use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bus::{
    BusClient, BusServer, HelloOptions, NodePublicKey, NodeSecret, ObjectHandler, PeerRole,
    RelayReceiverConfig, TrustedPeers,
};
use clap::{Args, Parser, Subcommand};
use codec::{DictId, DictStore, Photo2, TrainConfig, train_chat_dict};
use kernel::{
    Codecs, Config, Files, JournalReader, JournalWriter, Kernel, MemoryFiles, MemoryJournal,
    MemoryState, NodeId, Payload, Registry, State,
};
use media::Quality;
use parking_lot::RwLock;
use store::{
    ColdOffloadPolicy, FileStore, FileStoreConfig, LocalFsBackend, LocalObjectHandler,
    MediaReencodePolicy, Store, StoreConfig, TierEngine, TieringPolicy,
};
use tracing_subscriber::EnvFilter;

const DEFAULT_STILL_QUALITY: u8 = 55;
const DEFAULT_SOCKET: &str = "enola.sock";
const DEFAULT_KEY_PATH: &str = "node.key";
const DEFAULT_DICT_CACHE: usize = 32;

#[derive(Debug, Parser)]
#[command(name = "enola", version)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

struct OpenedStorage {
    writer: Arc<dyn JournalWriter>,
    reader: Arc<dyn JournalReader>,
    state: Arc<dyn State>,
    files: Arc<dyn Files>,
    objects: Option<Arc<dyn ObjectHandler>>,
    wal_hwms: HashMap<NodeId, kernel::Sequence>,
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
}

#[derive(Debug, Args)]
struct TierArgs {
    #[arg(short, long)]
    data: PathBuf,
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

#[derive(Debug, Subcommand)]
enum Action {
    Run {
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
    },
    Compact {
        #[arg(short, long)]
        data: PathBuf,
    },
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
    Command {
        #[command(flatten)]
        target: ConnectArgs,
        module: String,
        name: String,
        #[arg(default_value = "")]
        payload: String,
    },
    Codecs,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();
    match cli.action {
        Action::Run {
            config,
            data,
            key,
            socket,
            listen,
        } => {
            run(
                config.as_deref(),
                data.as_deref(),
                key.as_deref(),
                socket.as_deref(),
                listen,
            )
            .await
        }
        Action::Compact { data } => compact_store(&data),
        Action::TrainDict {
            input,
            output,
            max_phrases,
        } => train_dict(&input, &output, max_phrases),
        Action::Tier(args) => run_tier(&args),
        Action::NodeKey { path } => show_node_key(&path),
        Action::Status { target } => show_status(&target).await,
        Action::Command {
            target,
            module,
            name,
            payload,
        } => send_command(&target, &module, &name, &payload).await,
        Action::Codecs => list_codecs(),
    }
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn build_codecs(data_dir: Option<&Path>) -> Result<Codecs> {
    let mut codecs = Codecs::default();
    if let Some(dir) = data_dir {
        let dicts_dir = dir.join("dicts");
        let dicts = Arc::new(
            DictStore::open(&dicts_dir, DEFAULT_DICT_CACHE)
                .with_context(|| format!("failed to open {}", dicts_dir.display()))?,
        );
        let photo2 = Photo2::open_or_cache_zstd(&dicts_dir.join("photo-2.zst"))
            .unwrap_or_else(|_| Photo2::new());
        codec::register_with_dicts(&mut codecs, dicts, None, photo2)
            .context("failed to register exact codecs")?;
    } else {
        codec::register(&mut codecs).context("failed to register exact codecs")?;
    }
    let quality =
        Quality::new(DEFAULT_STILL_QUALITY).ok_or_else(|| anyhow!("invalid default quality"))?;
    media::register(&mut codecs, quality).context("failed to register close codecs")?;
    Ok(codecs)
}

fn list_codecs() -> Result<()> {
    let codecs = build_codecs(None)?;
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

fn train_dict(input: &Path, output: &Path, max_phrases: usize) -> Result<()> {
    let mut buffers = Vec::new();
    collect_samples(input, &mut buffers)?;
    if buffers.is_empty() {
        return Err(anyhow!("no sample bytes found under {}", input.display()));
    }
    let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    let config = TrainConfig {
        max_phrases,
        ..TrainConfig::default()
    };
    let bytes = train_chat_dict(&slices, &config).context("failed to train chat-2 dictionary")?;
    let id = DictId::of(&bytes);
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let tmp = output.with_extension("dict.tmp");
    fs::write(&tmp, &bytes).with_context(|| format!("failed to write {}", tmp.display()))?;
    fs::rename(&tmp, output).with_context(|| format!("failed to rename {}", output.display()))?;
    println!(
        "dict_id={} bytes={} samples={} output={}",
        id,
        bytes.len(),
        buffers.len(),
        output.display()
    );
    Ok(())
}

fn collect_samples(path: &Path, out: &mut Vec<Vec<u8>>) -> Result<()> {
    let meta =
        fs::metadata(path).with_context(|| format!("failed to inspect {}", path.display()))?;
    if meta.is_file() {
        let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        if !bytes.is_empty() {
            out.push(bytes);
        }
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in
            fs::read_dir(path).with_context(|| format!("failed to read {}", path.display()))?
        {
            entries.push(entry?.path());
        }
        entries.sort();
        for entry in entries {
            collect_samples(&entry, out)?;
        }
    }
    Ok(())
}

fn run_tier(args: &TierArgs) -> Result<()> {
    let codecs = Arc::new(build_codecs(Some(&args.data))?);
    let store = Arc::new(
        Store::open(
            StoreConfig::new(&args.data),
            Arc::clone(&codecs),
            Vec::new(),
        )
        .with_context(|| format!("failed to open store at {}", args.data.display()))?,
    );
    let files = FileStore::open_with_manifest(
        FileStoreConfig::new(&args.data),
        codecs,
        store.manifest_arc(),
    )
    .with_context(|| format!("failed to open file store at {}", args.data.display()))?;

    let policy = TieringPolicy {
        enabled: true,
        media_reencode: args
            .reencode_after_days
            .map(|after_days| MediaReencodePolicy {
                after_days,
                target_codec: args.target_codec.clone(),
                confirm_irreversible: args.confirm_irreversible,
                ..MediaReencodePolicy::default()
            }),
        cold_offload: args.offload_after_days.map(|after_days| ColdOffloadPolicy {
            after_days,
            local_budget_bytes: args.local_budget_mib.map(|mib| mib.saturating_mul(1 << 20)),
            ..ColdOffloadPolicy::default()
        }),
    };
    let engine = TierEngine::new(Some(Arc::clone(&store)), Some(files), store.manifest_arc());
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
    if let Some(addr) = args.connect {
        let key_path = args
            .key
            .as_deref()
            .ok_or_else(|| anyhow!("--key is required with --connect"))?;
        let server_key = args
            .server_key
            .ok_or_else(|| anyhow!("--server-key is required with --connect"))?;
        let secret = NodeSecret::load_or_create(key_path)
            .with_context(|| format!("failed to read {}", key_path.display()))?;
        let hello = HelloOptions {
            node_id: secret.node_id().context("failed to derive node id")?,
            role: PeerRole::Admin,
            instance: None,
            manifest: None,
        };
        return BusClient::connect_mtls(addr, &secret, server_key, hello)
            .await
            .context("failed to connect over mtls");
    }
    let hello = HelloOptions {
        node_id: NodeId::from_public_key(b"enola-local-cli"),
        role: PeerRole::Admin,
        instance: None,
        manifest: None,
    };
    BusClient::connect_unix(&args.socket, hello)
        .await
        .with_context(|| format!("failed to connect to {}", args.socket.display()))
}

async fn show_status(args: &ConnectArgs) -> Result<()> {
    let client = connect_admin(args).await?;
    let status = client.status().await.context("failed to fetch status")?;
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

async fn send_command(args: &ConnectArgs, module: &str, name: &str, payload: &str) -> Result<()> {
    let client = connect_admin(args).await?;
    let reply = client
        .command(module, name, Payload::from(payload.as_bytes()))
        .await
        .context("command failed")?;
    if let Ok(text) = std::str::from_utf8(reply.as_ref()) {
        println!("{text}");
    } else {
        println!("{} bytes", reply.as_ref().len());
    }
    Ok(())
}

fn compact_store(data_dir: &Path) -> Result<()> {
    let codecs = Arc::new(build_codecs(Some(data_dir))?);
    let store = Store::open(StoreConfig::new(data_dir), codecs, Vec::new())
        .with_context(|| format!("failed to open store at {}", data_dir.display()))?;
    store.compact_all().context("failed to compact store")?;
    let health = store.health();
    println!(
        "segments={} unsealed={} generation={}",
        health.sealed_segments,
        health.unsealed_events,
        store.manifest().generation().unwrap_or(0)
    );
    Ok(())
}

async fn run(
    config_path: Option<&Path>,
    data_dir: Option<&Path>,
    key_path: Option<&Path>,
    socket_path: Option<&Path>,
    listen: Option<SocketAddr>,
) -> Result<()> {
    let config = match config_path {
        Some(path) => {
            let text = fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            text.parse::<Config>()
                .with_context(|| format!("failed to parse {}", path.display()))?
        }
        None => Config::default(),
    };
    let codecs = Arc::new(build_codecs(data_dir)?);
    let secret = match key_path {
        Some(path) => NodeSecret::load_or_create(path)
            .with_context(|| format!("failed to load {}", path.display()))?,
        None => NodeSecret::generate().context("failed to generate ephemeral node key")?,
    };
    let public_key = secret.public_key().context("failed to derive public key")?;
    let node_id = public_key.node_id();
    let registry = Registry::default();
    let opened = if let Some(dir) = data_dir {
        let store = Arc::new(
            Store::open(
                StoreConfig::new(dir),
                Arc::clone(&codecs),
                registry.shapes().to_vec(),
            )
            .with_context(|| format!("failed to open store at {}", dir.display()))?,
        );
        let file_store =
            FileStore::open_with_manifest(FileStoreConfig::new(dir), codecs, store.manifest_arc())
                .with_context(|| format!("failed to open file store at {}", dir.display()))?;
        let local_objects = LocalFsBackend::new(dir)
            .with_context(|| format!("failed to open object root at {}", dir.display()))?;
        let objects: Arc<dyn ObjectHandler> =
            Arc::new(LocalObjectHandler::new(Arc::new(local_objects)));
        let wal_hwms = store.wal_origin_hwms();
        let state = store.state() as Arc<dyn State>;
        OpenedStorage {
            writer: Arc::clone(&store) as Arc<dyn JournalWriter>,
            reader: store as Arc<dyn JournalReader>,
            state,
            files: Arc::new(file_store) as Arc<dyn Files>,
            objects: Some(objects),
            wal_hwms,
        }
    } else {
        let journal = Arc::new(MemoryJournal::default());
        OpenedStorage {
            writer: Arc::clone(&journal) as Arc<dyn JournalWriter>,
            reader: journal as Arc<dyn JournalReader>,
            state: Arc::new(MemoryState::default()) as Arc<dyn State>,
            files: Arc::new(MemoryFiles::default()) as Arc<dyn Files>,
            objects: None,
            wal_hwms: HashMap::new(),
        }
    };
    let kernel = Kernel::new(
        node_id,
        registry,
        config,
        opened.writer,
        opened.reader,
        opened.state,
        opened.files,
    )
    .context("failed to build kernel")?;
    let handle = kernel.start();

    let trusted: TrustedPeers = Arc::new(RwLock::new(HashMap::new()));
    let mut server = BusServer::new(handle.client(), trusted, RelayReceiverConfig::default());
    server.seed_relay_hwms(opened.wal_hwms);
    if let Some(objects) = opened.objects {
        server = server.with_object_handler(objects);
    }
    let tls_bind = listen.map(|addr| (addr, &secret));
    let (bus_handle, bound_addr) = if socket_path.is_some() || tls_bind.is_some() {
        let (bh, addr) = server
            .start(socket_path, tls_bind)
            .await
            .context("failed to start enobus server")?;
        (Some(bh), addr)
    } else {
        (None, None)
    };

    tracing::info!(%node_id, %public_key, ?socket_path, ?bound_addr, "enola started");
    wait_for_shutdown().await?;
    if let Some(bh) = bus_handle {
        bh.stop().await;
    }
    handle
        .stop()
        .await
        .context("failed to stop kernel cleanly")?;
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
