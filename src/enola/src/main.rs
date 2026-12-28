use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use kernel::{
    Codecs, Config, JournalReader, JournalWriter, Kernel, MemoryFiles, MemoryJournal, MemoryState,
    NodeId, Registry,
};
use media::Quality;
use tracing_subscriber::EnvFilter;

const DEFAULT_STILL_QUALITY: u8 = 55;

#[derive(Debug, Parser)]
#[command(name = "enola", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    Codecs,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();
    match cli.command {
        Command::Run { config } => run(config.as_deref()).await,
        Command::Codecs => list_codecs(),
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

async fn run(config_path: Option<&Path>) -> Result<()> {
    let config = match config_path {
        Some(path) => {
            let text = fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            text.parse::<Config>()
                .with_context(|| format!("failed to parse {}", path.display()))?
        }
        None => Config::default(),
    };
    let _codecs = build_codecs()?;
    let node_id = NodeId::from_public_key(b"enola-local-ephemeral");
    let journal = Arc::new(MemoryJournal::default());
    let writer: Arc<dyn JournalWriter> = Arc::clone(&journal) as Arc<dyn JournalWriter>;
    let reader: Arc<dyn JournalReader> = journal;
    let state = Arc::new(MemoryState::default());
    let files = Arc::new(MemoryFiles::default());
    let kernel = Kernel::new(
        node_id,
        Registry::default(),
        config,
        writer,
        reader,
        state,
        files,
    )
    .context("failed to build kernel")?;
    let handle = kernel.start();
    tracing::info!(%node_id, "enola started");
    wait_for_shutdown().await?;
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
