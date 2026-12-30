#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor as IoCursor, Read, Seek, SeekFrom};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use kernel::{
    Activity, Actor, BatchView, Capabilities, CapabilityError, CommandError, Config, Cursor,
    DeliveryMode, Draft, DynamicError, EmitError, Event, Files, HandleOutcome, IngressLane,
    InstanceName, JournalReader, JournalWriter, Kernel, KernelConfig, Key, Kind, KindVersion,
    Manifest, MediaHint, MemoryFiles, MemoryJournal, MemoryState, ModuleContext, ModuleFailure,
    NodeId, Origin, Payload, Query, Registry, ReplayOrder, Sequence, StartPosition, State,
    StorageError, StoreHealth, StoredEvent, Stream, StreamId, Subscriber, Timestamp,
};
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const POST_KIND: &[KindVersion] = &[KindVersion::static_new("post", 1)];
const PING_COMMANDS: &[Cow<'static, str>] = &[Cow::Borrowed("ping")];

fn node(seed: &[u8]) -> NodeId {
    NodeId::from_public_key(seed)
}

fn fast_config(modules: &str) -> Config {
    let text = format!(
        "[kernel]\nflushMs = 10\nrestartMinMs = 15\nrestartMaxMs = 60\nshutdownMs = 1000\nringCapacity = 64\nreplayIoLimit = 2\ncircuitBreakerFailures = 3\n{modules}"
    );
    text.parse().unwrap()
}

fn draft(stream: &str, key: Option<&str>, text: &str) -> Draft {
    Draft {
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: key.map(|value| Key::try_from(value).unwrap()),
        at: Timestamp::from_millis(1_700_000_000_000),
        ingested_at: None,
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(text.as_bytes()),
    }
}

fn seed_event(source: &InstanceName, stream: &str, at: i64, payload: &[u8]) -> Event {
    Event {
        source: source.clone(),
        kind: Kind::try_from("post").unwrap(),
        version: 1,
        stream: Stream::try_from(stream).unwrap(),
        key: None,
        at: Timestamp::from_millis(at),
        ingested_at: Timestamp::from_millis(at + 10),
        origin: None,
        parent: None,
        dedup_key: None,
        payload: Payload::from(payload),
    }
}

struct CountingReader {
    inner: Arc<MemoryJournal>,
    reads: Arc<AtomicUsize>,
    orders: Arc<Mutex<Vec<ReplayOrder>>>,
}

impl JournalReader for CountingReader {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        JournalReader::last(self.inner.as_ref())
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.orders.lock().push(order);
        self.inner.read_after(position, limit, order)
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.latest(stream, before, limit)
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.find(stream, key)
    }

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        self.inner.newest_of(stream, keys)
    }

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.query(query)
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        self.inner.streams()
    }

    fn health(&self) -> StoreHealth {
        self.inner.health()
    }
}

struct Emitter {
    remote_node: NodeId,
    done: Arc<Notify>,
}

#[async_trait]
impl Actor for Emitter {
    async fn run(self: Box<Self>, ctx: ModuleContext) -> Result<(), ModuleFailure> {
        let seq1 = ctx.emit_stored(draft("s1", Some("k1"), "local")).await?;
        assert_eq!(seq1, Sequence::FIRST);

        let mut relayed = draft("s1", Some("k2"), "remote");
        relayed.origin = Some(Origin {
            node: self.remote_node,
            sequence: Sequence::new(NonZeroU64::new(99).unwrap()),
        });
        ctx.emit_lane(relayed, IngressLane::Backfill).await?;

        let batch_first = ctx
            .emit_batch(
                vec![draft("s1", Some("k3"), "b1"), draft("s1", Some("k4"), "b2")],
                IngressLane::Live,
            )
            .await?;
        assert!(batch_first.is_some());
        ctx.settle().await?;
        self.done.notify_one();
        ctx.stopped().await;
        Ok(())
    }
}

struct Recorder {
    seen: Arc<Mutex<Vec<(Sequence, DeliveryMode)>>>,
    caught_up: Arc<AtomicBool>,
    live_seen: Arc<Notify>,
}

#[async_trait]
impl Subscriber for Recorder {
    fn replay_order(&self) -> ReplayOrder {
        ReplayOrder::SegmentOrder
    }

    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        let mut seen = self.seen.lock();
        for entry in batch.events {
            seen.push((entry.sequence, batch.mode));
            ctx.stage_put(
                format!("seq-{}", entry.sequence.get()),
                entry.event.payload.as_ref().to_vec(),
            )?;
        }
        if batch.mode == DeliveryMode::Live {
            self.live_seen.notify_one();
        }
        Ok(HandleOutcome::Ack)
    }

    async fn on_caught_up(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleFailure> {
        self.caught_up.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct Unprivileged {
    checked: Arc<Notify>,
}

#[async_trait]
impl Actor for Unprivileged {
    async fn run(self: Box<Self>, ctx: ModuleContext) -> Result<(), ModuleFailure> {
        assert!(matches!(ctx.state(), Err(CapabilityError::Denied { .. })));
        assert!(matches!(ctx.journal(), Err(CapabilityError::Denied { .. })));
        assert!(matches!(
            ctx.stage_put("k", b"v".to_vec()),
            Err(CapabilityError::Denied { .. })
        ));
        assert_eq!(
            ctx.emit(draft("s", None, "nope")).await,
            Err(EmitError::Denied)
        );
        assert!(
            ctx.save_file_bytes(b"abc".to_vec(), MediaHint::Raw)
                .await
                .is_err()
        );
        assert!(
            ctx.read_file_bytes(kernel::FileHash::of(b"abc"))
                .await
                .is_err()
        );
        assert!(matches!(
            ctx.next_request().await,
            Err(CapabilityError::Denied { .. })
        ));
        self.checked.notify_one();
        ctx.stopped().await;
        Ok(())
    }
}

struct PoisonHandler {
    done: Arc<Notify>,
}

#[async_trait]
impl Subscriber for PoisonHandler {
    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        for entry in batch.events {
            if entry.event.payload.as_ref() == b"poison" {
                return Ok(HandleOutcome::DeadLetter {
                    sequence: entry.sequence,
                    reason: "bad payload".to_owned(),
                });
            }
            ctx.stage_put(
                format!("ok-{}", entry.sequence.get()),
                entry.event.payload.as_ref().to_vec(),
            )?;
            if entry.event.payload.as_ref() == b"after" {
                self.done.notify_one();
            }
        }
        Ok(HandleOutcome::Ack)
    }
}

struct Flaky {
    fatal: bool,
}

#[async_trait]
impl Actor for Flaky {
    async fn run(self: Box<Self>, _ctx: ModuleContext) -> Result<(), ModuleFailure> {
        if self.fatal {
            Err(ModuleFailure::fatal("bad credentials"))
        } else {
            Err(ModuleFailure::transient("temporary outage"))
        }
    }
}

struct LatestOnly {
    received: Arc<Mutex<Vec<Sequence>>>,
    got_live: Arc<Notify>,
}

#[async_trait]
impl Subscriber for LatestOnly {
    fn start_position(&self) -> StartPosition {
        StartPosition::Latest
    }

    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        _ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        let mut list = self.received.lock();
        for entry in batch.events {
            list.push(entry.sequence);
        }
        self.got_live.notify_one();
        Ok(HandleOutcome::Ack)
    }
}

#[tokio::test]
async fn actor_emits_lanes_batches_and_preserves_remote_origin() {
    let local_node = node(b"local");
    let remote_node = node(b"remote");
    let done = Arc::new(Notify::new());
    let done_clone = Arc::clone(&done);
    let mut registry = Registry::default();
    registry
        .actor(
            Manifest::static_new("emitter", "1.0.0", Capabilities::EMIT, POST_KIND, &[]),
            move |_| {
                Ok(Box::new(Emitter {
                    remote_node,
                    done: Arc::clone(&done_clone),
                }))
            },
        )
        .unwrap();

    let journal = Arc::new(MemoryJournal::default());
    let writer: Arc<dyn JournalWriter> = Arc::clone(&journal) as Arc<dyn JournalWriter>;
    let reader: Arc<dyn JournalReader> = Arc::clone(&journal) as Arc<dyn JournalReader>;
    let kernel = Kernel::new(
        local_node,
        registry,
        fast_config("[modules.emitter]\n"),
        writer,
        reader,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    timeout(Duration::from_secs(2), done.notified())
        .await
        .unwrap();
    handle.stop().await.unwrap();

    let stored = journal
        .read_after(
            None,
            NonZeroUsize::new(16).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(stored.len(), 4);
    assert_eq!(
        stored[0].event.origin,
        Some(Origin {
            node: local_node,
            sequence: Sequence::FIRST,
        })
    );
    let remote_event = stored
        .iter()
        .find(|entry| entry.event.payload.as_ref() == b"remote")
        .unwrap();
    assert_eq!(
        remote_event.event.origin,
        Some(Origin {
            node: remote_node,
            sequence: Sequence::new(NonZeroU64::new(99).unwrap()),
        })
    );
}

#[tokio::test]
async fn subscriber_replays_historically_then_switches_to_live_ring() {
    let journal = Arc::new(MemoryJournal::default());
    let src = InstanceName::try_from("seed").unwrap();
    let historical: Vec<Event> = (0..5i64)
        .map(|i| seed_event(&src, "chat", i, format!("old-{i}").as_bytes()))
        .collect();
    journal.append(&historical).unwrap();

    let reads = Arc::new(AtomicUsize::new(0));
    let orders = Arc::new(Mutex::new(Vec::new()));
    let counting_reader: Arc<dyn JournalReader> = Arc::new(CountingReader {
        inner: Arc::clone(&journal),
        reads: Arc::clone(&reads),
        orders: Arc::clone(&orders),
    });
    let state = Arc::new(MemoryState::default());

    let seen = Arc::new(Mutex::new(Vec::new()));
    let caught_up = Arc::new(AtomicBool::new(false));
    let live_seen = Arc::new(Notify::new());
    let (seen_c, caught_c, live_c) = (
        Arc::clone(&seen),
        Arc::clone(&caught_up),
        Arc::clone(&live_seen),
    );

    let mut registry = Registry::default();
    registry
        .subscriber(
            Manifest::static_new("rec", "1.0.0", Capabilities::STATE, &[], &[]),
            move |_| {
                Ok(Box::new(Recorder {
                    seen: Arc::clone(&seen_c),
                    caught_up: Arc::clone(&caught_c),
                    live_seen: Arc::clone(&live_c),
                }))
            },
        )
        .unwrap();

    let kernel = Kernel::new(
        node(b"hub"),
        registry,
        fast_config("[modules.rec]\n"),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        counting_reader,
        Arc::clone(&state) as Arc<dyn State>,
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();

    timeout(Duration::from_secs(2), async {
        while !caught_up.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    let reads_after_replay = reads.load(Ordering::SeqCst);
    assert!(reads_after_replay >= 1);
    assert!(
        orders
            .lock()
            .iter()
            .all(|order| *order == ReplayOrder::SegmentOrder)
    );

    let dyn_manifest = Manifest::static_new("dyn_src", "1.0.0", Capabilities::EMIT, POST_KIND, &[]);
    let session = handle
        .client()
        .register_dynamic(
            InstanceName::try_from("dyn_src").unwrap(),
            &dyn_manifest,
            CancellationToken::new(),
        )
        .unwrap();
    let seq6 = session
        .context()
        .emit_stored(draft("chat", None, "live-6"))
        .await
        .unwrap();
    assert_eq!(seq6.get(), 6);

    timeout(Duration::from_secs(2), live_seen.notified())
        .await
        .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), reads_after_replay);

    drop(session);
    handle.stop().await.unwrap();

    let recorded = seen.lock().clone();
    assert_eq!(recorded.len(), 6);
    assert!(
        recorded[..5]
            .iter()
            .all(|(_, mode)| *mode == DeliveryMode::Replay)
    );
    assert_eq!(recorded[5].1, DeliveryMode::Live);
    assert_eq!(
        state.get("module/rec", "seq-6").unwrap().unwrap(),
        b"live-6"
    );
}

#[tokio::test]
async fn capabilities_are_enforced_for_unprivileged_modules() {
    let checked = Arc::new(Notify::new());
    let checked_c = Arc::clone(&checked);
    let mut registry = Registry::default();
    registry
        .actor(
            Manifest::static_new("bare", "1.0.0", Capabilities::NONE, &[], &[]),
            move |_| {
                Ok(Box::new(Unprivileged {
                    checked: Arc::clone(&checked_c),
                }))
            },
        )
        .unwrap();

    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        node(b"cap"),
        registry,
        fast_config("[modules.bare]\n"),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        journal,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    timeout(Duration::from_secs(2), checked.notified())
        .await
        .unwrap();
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn dead_letter_commits_prior_state_and_supports_management() {
    let journal = Arc::new(MemoryJournal::default());
    let src = InstanceName::try_from("ingest").unwrap();
    let events = vec![
        seed_event(&src, "s", 1, b"before"),
        seed_event(&src, "s", 2, b"poison"),
        seed_event(&src, "s", 3, b"after"),
    ];
    journal.append(&events).unwrap();

    let state = Arc::new(MemoryState::default());
    let done = Arc::new(Notify::new());
    let done_c = Arc::clone(&done);
    let mut registry = Registry::default();
    registry
        .subscriber(
            Manifest::static_new("worker", "1.0.0", Capabilities::STATE, &[], &[]),
            move |_| {
                Ok(Box::new(PoisonHandler {
                    done: Arc::clone(&done_c),
                }))
            },
        )
        .unwrap();

    let kernel = Kernel::new(
        node(b"dlq"),
        registry,
        fast_config("[modules.worker]\n"),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        journal,
        Arc::clone(&state) as Arc<dyn State>,
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    timeout(Duration::from_secs(2), done.notified())
        .await
        .unwrap();

    let client = handle.client();
    let worker = InstanceName::try_from("worker").unwrap();
    let letters = client.dead_letters(&worker).await.unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].sequence.get(), 2);
    assert_eq!(letters[0].reason, "bad payload");

    assert_eq!(
        state.get("module/worker", "ok-1").unwrap().unwrap(),
        b"before"
    );
    assert!(state.get("module/worker", "ok-2").unwrap().is_none());
    assert_eq!(
        state.get("module/worker", "ok-3").unwrap().unwrap(),
        b"after"
    );

    client
        .drop_dead_letter(&worker, letters[0].sequence)
        .await
        .unwrap();
    assert!(client.dead_letters(&worker).await.unwrap().is_empty());
    assert_eq!(client.status().modules[&worker].dead_letters, 1);

    handle.stop().await.unwrap();

    client.seek_subscriber(&worker, None).await.unwrap();
    assert!(state.get("position/worker", "sequence").unwrap().is_none());
}

#[tokio::test]
async fn circuit_breaker_halts_fatal_and_repeated_transient_failures_including_panics() {
    let builds = Arc::new(AtomicU32::new(0));
    let builds_c = Arc::clone(&builds);
    let mut registry = Registry::default();
    registry
        .actor(
            Manifest::static_new("fatal_mod", "1.0.0", Capabilities::NONE, &[], &[]),
            |_| Ok(Box::new(Flaky { fatal: true })),
        )
        .unwrap();
    registry
        .actor(
            Manifest::static_new("flaky_mod", "1.0.0", Capabilities::NONE, &[], &[]),
            move |_| {
                let attempt = builds_c.fetch_add(1, Ordering::SeqCst);
                assert!(attempt != 1, "constructor panic on restart");
                Ok(Box::new(Flaky { fatal: false }))
            },
        )
        .unwrap();

    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        node(b"cb"),
        registry,
        fast_config("[modules.fatal_mod]\n[modules.flaky_mod]\n"),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        journal,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    let fatal_name = InstanceName::try_from("fatal_mod").unwrap();
    let flaky_name = InstanceName::try_from("flaky_mod").unwrap();

    timeout(Duration::from_secs(3), async {
        loop {
            let status = handle.status();
            if status.modules[&fatal_name].activity == Activity::Halted
                && status.modules[&flaky_name].activity == Activity::Halted
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let status = handle.status();
    assert_eq!(status.modules[&fatal_name].restarts, 0);
    assert_eq!(status.modules[&flaky_name].restarts, 2);
    assert_eq!(builds.load(Ordering::SeqCst), 3);

    handle.stop().await.unwrap();
}

#[tokio::test]
async fn dynamic_sessions_enforce_uniqueness_handle_commands_and_cleanup_on_drop() {
    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        node(b"dyn"),
        Registry::default(),
        fast_config(""),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        journal,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    let client = handle.client();
    let name = InstanceName::try_from("edge_1").unwrap();
    let manifest = Manifest::static_new(
        "edge_1",
        "1.0.0",
        Capabilities::EMIT.union(Capabilities::COMMANDS),
        POST_KIND,
        PING_COMMANDS,
    );

    let session = client
        .register_dynamic(name.clone(), &manifest, CancellationToken::new())
        .unwrap();
    assert!(matches!(
        client.register_dynamic(name.clone(), &manifest, CancellationToken::new()),
        Err(DynamicError::AlreadyRegistered(_))
    ));

    let ctx = session.context().clone();
    let responder = tokio::spawn(async move {
        let request = ctx.next_request().await.unwrap();
        assert_eq!(request.command(), "ping");
        request.answer(Ok(Payload::from(b"pong".as_slice())));
    });
    let reply = client
        .command("edge_1", "ping", Payload::from(b"hello".as_slice()))
        .await
        .unwrap();
    assert_eq!(reply.as_ref(), b"pong");
    responder.await.unwrap();

    drop(session);
    assert_eq!(
        client.status().modules[&name].activity,
        Activity::Disconnected
    );
    assert!(matches!(
        client.command("edge_1", "ping", Payload::default()).await,
        Err(CommandError::UnknownTarget(_))
    ));

    let reconnected = client
        .register_dynamic(name, &manifest, CancellationToken::new())
        .unwrap();
    drop(reconnected);
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn streaming_files_and_start_position_latest_work_end_to_end() {
    let files = Arc::new(MemoryFiles::default());
    let payload = b"0123456789abcdef";
    let mut cursor = IoCursor::new(payload.as_slice());
    let saved = files.put_stream(&mut cursor, MediaHint::Document).unwrap();
    assert!(saved.is_new);
    let duplicate = files.put_bytes(payload, MediaHint::Document).unwrap();
    assert!(!duplicate.is_new);
    assert_eq!(saved.hash, duplicate.hash);

    let meta = files.exists(&saved.hash).unwrap().unwrap();
    assert_eq!(meta.raw_size, 16);

    let mut reader = files.open(&saved.hash).unwrap().unwrap();
    reader.seek(SeekFrom::Start(10)).unwrap();
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"abcdef");

    let journal = Arc::new(MemoryJournal::default());
    let seed = InstanceName::try_from("seed").unwrap();
    journal
        .append(&[seed_event(&seed, "s", 1, b"past")])
        .unwrap();

    let received = Arc::new(Mutex::new(Vec::new()));
    let got_live = Arc::new(Notify::new());
    let (rec_c, live_c) = (Arc::clone(&received), Arc::clone(&got_live));
    let mut registry = Registry::default();
    registry
        .subscriber(
            Manifest::static_new("tail", "1.0.0", Capabilities::NONE, &[], &[]),
            move |_| {
                Ok(Box::new(LatestOnly {
                    received: Arc::clone(&rec_c),
                    got_live: Arc::clone(&live_c),
                }))
            },
        )
        .unwrap();

    let kernel = Kernel::new(
        node(b"latest"),
        registry,
        Config {
            kernel: KernelConfig {
                flush_ms: 10,
                shutdown_ms: 500,
                ..KernelConfig::default()
            },
            ..fast_config("[modules.tail]\n")
        },
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        journal,
        Arc::new(MemoryState::default()),
        files,
    )
    .unwrap();
    let handle = kernel.start();
    sleep(Duration::from_millis(30)).await;
    assert!(received.lock().is_empty());

    let session = handle
        .client()
        .register_dynamic(
            InstanceName::try_from("sender").unwrap(),
            &Manifest::static_new("sender", "1.0.0", Capabilities::EMIT, POST_KIND, &[]),
            CancellationToken::new(),
        )
        .unwrap();
    let seq2 = session
        .context()
        .emit_stored(draft("s", None, "future"))
        .await
        .unwrap();
    assert_eq!(seq2.get(), 2);

    timeout(Duration::from_secs(2), got_live.notified())
        .await
        .unwrap();
    assert_eq!(*received.lock(), vec![seq2]);

    drop(session);
    handle.stop().await.unwrap();
}

const DERIVED_KINDS: &[KindVersion] = &[
    KindVersion::static_new("post", 1),
    KindVersion::static_new("ocr", 1),
    KindVersion::static_new("entity", 1),
];

struct OcrDeriver {
    derived_done: Arc<Notify>,
}

#[async_trait]
impl Subscriber for OcrDeriver {
    async fn handle(
        &mut self,
        batch: BatchView<'_>,
        ctx: &ModuleContext,
    ) -> Result<HandleOutcome, ModuleFailure> {
        for entry in batch.events {
            if entry.event.kind.as_ref() == "post" {
                let mut ocr = Draft {
                    kind: Kind::try_from("ocr").unwrap(),
                    version: 1,
                    stream: entry.event.stream.clone(),
                    key: None,
                    at: entry.event.at,
                    ingested_at: None,
                    origin: None,
                    parent: entry.event.origin,
                    dedup_key: None,
                    payload: Payload::from(b"extracted text".as_slice()),
                };
                ocr.ingested_at = Some(Timestamp::from_millis(1_700_000_005_000));
                ctx.emit_stored(ocr).await?;
            } else if entry.event.kind.as_ref() == "ocr" {
                let entity = Draft {
                    kind: Kind::try_from("entity").unwrap(),
                    version: 1,
                    stream: entry.event.stream.clone(),
                    key: None,
                    at: entry.event.at,
                    ingested_at: Some(Timestamp::from_millis(1_700_000_006_000)),
                    origin: None,
                    parent: entry.event.origin,
                    dedup_key: None,
                    payload: Payload::from(b"person:alice".as_slice()),
                };
                ctx.emit_stored(entity).await?;
                self.derived_done.notify_one();
            }
        }
        Ok(HandleOutcome::Ack)
    }
}

#[tokio::test]
async fn ingested_at_preserves_remote_time_stamps_local_and_filters_queries() {
    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        node(b"hub-time"),
        Registry::default(),
        fast_config(""),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    let client = handle.client();
    let ingest = client
        .register_dynamic(
            InstanceName::try_from("relay_in").unwrap(),
            &Manifest::static_new("relay_in", "1.0.0", Capabilities::EMIT, POST_KIND, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    let mut relayed = draft("s1", Some("m1"), "relayed");
    relayed.at = Timestamp::from_millis(1_700_000_000_000);
    relayed.ingested_at = Some(Timestamp::from_millis(1_700_000_001_500));
    let seq1 = ingest.context().emit_stored(relayed).await.unwrap();
    assert_eq!(seq1, Sequence::FIRST);
    assert_eq!(client.status().writer.last_ingest_lag_ms, Some(1_500));

    let seq2 = ingest
        .context()
        .emit_stored(draft("s1", Some("m2"), "local"))
        .await
        .unwrap();

    let all = journal
        .read_after(
            None,
            NonZeroUsize::new(8).unwrap(),
            ReplayOrder::StrictSequence,
        )
        .unwrap();
    assert_eq!(
        all[0].event.ingested_at,
        Timestamp::from_millis(1_700_000_001_500)
    );
    assert_eq!(all[0].event.ingest_lag_ms(), 1_500);
    let local = all.iter().find(|entry| entry.sequence == seq2).unwrap();
    assert!(local.event.ingested_at.as_millis() > 1_700_000_001_500);

    let window = journal
        .query(&Query {
            ingested_since: Some(Timestamp::from_millis(1_700_000_001_000)),
            ingested_until: Some(Timestamp::from_millis(1_700_000_002_000)),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(window.len(), 1);
    assert_eq!(window[0].sequence, seq1);

    drop(ingest);
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn parent_links_derived_events_cryptographically_and_rejects_cycles() {
    let derived_done = Arc::new(Notify::new());
    let done_c = Arc::clone(&derived_done);
    let mut registry = Registry::default();
    registry
        .subscriber(
            Manifest::static_new("deriver", "1.0.0", Capabilities::EMIT, DERIVED_KINDS, &[]),
            move |_| {
                Ok(Box::new(OcrDeriver {
                    derived_done: Arc::clone(&done_c),
                }))
            },
        )
        .unwrap();

    let edge_node = node(b"edge-alpha");
    let hub_node = node(b"hub-core");
    let journal = Arc::new(MemoryJournal::default());
    let kernel = Kernel::new(
        hub_node,
        registry,
        fast_config("[modules.deriver]\n"),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap();
    let handle = kernel.start();
    let ingest = handle
        .client()
        .register_dynamic(
            InstanceName::try_from("relay_in").unwrap(),
            &Manifest::static_new("relay_in", "1.0.0", Capabilities::EMIT, DERIVED_KINDS, &[]),
            CancellationToken::new(),
        )
        .unwrap();

    let raw_origin = Origin {
        node: edge_node,
        sequence: Sequence::new(NonZeroU64::new(42).unwrap()),
    };
    let mut cyclic = draft("s1", None, "loop");
    cyclic.origin = Some(raw_origin);
    cyclic.parent = Some(raw_origin);
    assert_eq!(
        ingest.context().emit(cyclic).await,
        Err(EmitError::SelfParent)
    );

    let mut raw = draft("s1", Some("m1"), "photo-bytes");
    raw.origin = Some(raw_origin);
    ingest.context().emit_stored(raw).await.unwrap();
    timeout(Duration::from_secs(2), derived_done.notified())
        .await
        .unwrap();

    let ocr_children = journal
        .query(&Query {
            parent: Some(raw_origin),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(ocr_children.len(), 1);
    assert_eq!(ocr_children[0].event.kind.as_ref(), "ocr");
    let ocr_origin = ocr_children[0].event.origin.unwrap();
    assert_eq!(ocr_origin.node, hub_node);

    let entity_children = journal
        .query(&Query {
            parent: Some(ocr_origin),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(entity_children.len(), 1);
    assert_eq!(entity_children[0].event.kind.as_ref(), "entity");
    assert_eq!(entity_children[0].event.parent, Some(ocr_origin));

    drop(ingest);
    handle.stop().await.unwrap();
}

#[tokio::test]
async fn ingest_drafts_allows_concurrent_writers_and_strips_client_provenance() {
    let hub_node = NodeId::from_public_key(b"hub-ingest-drafts");
    let journal = Arc::new(MemoryJournal::default());
    let handle = Kernel::new(
        hub_node,
        Registry::default(),
        Config::default(),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let client = handle.client();
    let spoof_node = NodeId::from_public_key(b"spoofed-peer");
    let real_parent = Origin {
        node: spoof_node,
        sequence: Sequence::new(NonZeroU64::new(77).unwrap()),
    };
    let src = InstanceName::try_from("friend").unwrap();

    let mut d1 = draft("s1", Some("k1"), "alpha");
    d1.origin = Some(Origin {
        node: spoof_node,
        sequence: Sequence::new(NonZeroU64::new(999).unwrap()),
    });
    d1.ingested_at = Some(Timestamp::from_millis(1234));
    d1.parent = Some(real_parent);

    let d2 = draft("s2", Some("k2"), "beta");

    let c1 = client.clone();
    let c2 = client.clone();
    let s1 = src.clone();
    let s2 = src.clone();
    let (r1, r2) = tokio::join!(
        c1.ingest_drafts(s1, vec![d1], IngressLane::Live),
        c2.ingest_drafts(s2, vec![d2], IngressLane::Backfill),
    );
    assert!(r1.unwrap().is_some());
    assert!(r2.unwrap().is_some());

    let empty = journal
        .query(&Query {
            source: Some(src.clone()),
            kind: Some(Kind::try_from("note").unwrap()),
            ..Query::default()
        })
        .unwrap();
    assert!(empty.is_empty());

    let found = journal
        .query(&Query {
            source: Some(src),
            kind: Some(Kind::try_from("post").unwrap()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(found.len(), 2);
    for stored in &found {
        let origin = stored.event.origin.unwrap();
        assert_eq!(origin.node, hub_node);
        assert_eq!(origin.sequence, stored.sequence);
        assert!(stored.event.ingested_at.as_millis() > 1_000_000_000_000);
    }
    let alpha = found
        .iter()
        .find(|s| s.event.payload.as_ref() == b"alpha")
        .unwrap();
    assert_eq!(alpha.event.parent, Some(real_parent));

    handle.stop().await.unwrap();
}

struct ThreadRecordingJournal {
    inner: MemoryJournal,
    append_threads: Mutex<Vec<Option<String>>>,
}

impl JournalWriter for ThreadRecordingJournal {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        self.append_threads
            .lock()
            .push(std::thread::current().name().map(str::to_owned));
        self.inner.append(events)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        JournalWriter::last(&self.inner)
    }
}

impl JournalReader for ThreadRecordingJournal {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        JournalReader::last(&self.inner)
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.read_after(position, limit, order)
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.latest(stream, before, limit)
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.find(stream, key)
    }

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        self.inner.newest_of(stream, keys)
    }

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        self.inner.query(query)
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        self.inner.streams()
    }

    fn health(&self) -> StoreHealth {
        self.inner.health()
    }
}

#[tokio::test]
async fn wal_writer_lane_persists_on_dedicated_thread_and_joins_before_stop_returns() {
    let journal = Arc::new(ThreadRecordingJournal {
        inner: MemoryJournal::default(),
        append_threads: Mutex::new(Vec::new()),
    });
    let handle = Kernel::new(
        node(b"wal-lane-node"),
        Registry::default(),
        fast_config(""),
        Arc::clone(&journal) as Arc<dyn JournalWriter>,
        Arc::clone(&journal) as Arc<dyn JournalReader>,
        Arc::new(MemoryState::default()),
        Arc::new(MemoryFiles::default()),
    )
    .unwrap()
    .start();

    let src = InstanceName::try_from("wal_probe").unwrap();
    let seq1 = handle
        .client()
        .ingest_drafts(
            src.clone(),
            vec![draft("s1", Some("k1"), "first")],
            IngressLane::Live,
        )
        .await
        .unwrap();
    let seq2 = handle
        .client()
        .ingest_drafts(
            src,
            vec![draft("s1", Some("k2"), "second")],
            IngressLane::Live,
        )
        .await
        .unwrap();
    assert_eq!(seq1, Some(Sequence::FIRST));
    assert_eq!(seq2, Some(Sequence::FIRST.plus(1)));

    handle.stop().await.unwrap();

    // `enola-wal-writer` must have joined and dropped its `Arc<dyn JournalWriter>`
    // before `KernelHandle::stop()` returned.
    assert_eq!(Arc::strong_count(&journal), 1);

    let threads = journal.append_threads.lock().clone();
    assert!(!threads.is_empty());
    assert!(
        threads
            .iter()
            .all(|name| name.as_deref() == Some("enola-wal-writer")),
        "expected all appends on enola-wal-writer, got {threads:?}"
    );
    assert_eq!(journal.inner.query(&Query::default()).unwrap().len(), 2);
}
