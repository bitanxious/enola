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
use kernel::{
    Codecs, Config, Files, JournalReader, JournalWriter, Kernel, MemoryFiles, MemoryJournal,
    MemoryState, NodeId, Payload, Registry, State,
};
use media::Quality;
use parking_lot::RwLock;
use store::{FileStore, FileStoreConfig, LocalFsBackend, LocalObjectHandler, Store, StoreConfig};
use tracing_subscriber::EnvFilter;

const DEFAULT_STILL_QUALITY: u8 = 55;
const DEFAULT_SOCKET: &str = "enola.sock";
const DEFAULT_KEY_PATH: &str = "node.key";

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

fn build_codecs() -> Result<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).context("failed to register exact codecs")?;
    let quality =
        Quality::new(DEFAULT_STILL_QUALITY).ok_or_else(|| anyhow!("invalid default quality"))?;
    media::register(&mut codecs, quality).context("failed to register close codecs")?;
    Ok(codecs)
}

fn list_codecs() -> Result<()> {
    let codecs = build_codecs()?;
    for name in ["raw", "zstd", "chat-1", "photo-1"] {
        if let Some(exact) = codecs.named(name) {
            println!("exact  {:>2}  {}", exact.id(), exact.name());
        }
    }
    if let Some(close) = codecs.close_named("still-1") {
        println!("close  {:>2}  {}", close.id(), close.name());
    }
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
    let codecs = Arc::new(build_codecs()?);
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
    let codecs = Arc::new(build_codecs()?);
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
