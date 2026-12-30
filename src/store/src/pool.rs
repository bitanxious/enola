use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

use parking_lot::{Condvar, Mutex, RwLock};

const MAX_POOL_WORKERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum PoolError {
    #[error("segment worker panicked")]
    WorkerPanicked,
}

type WorkFn = dyn Fn(&BatchState) + Send + Sync + 'static;
type CollectBuckets<T> = Arc<Mutex<Vec<Vec<(usize, T)>>>>;

#[repr(align(128))]
struct PaddedAtomicUsize(AtomicUsize);

struct BatchState {
    count: usize,
    next: PaddedAtomicUsize,
    remaining: PaddedAtomicUsize,
    panicked: AtomicBool,
    done_mu: Mutex<()>,
    done_cv: Condvar,
    work: RwLock<Option<Box<WorkFn>>>,
}

struct WorkerFlushGuard<'a> {
    batch: &'a BatchState,
    done: usize,
}

struct BackgroundDoneGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
    finished_cleanly: Arc<AtomicBool>,
    clean: bool,
}

#[derive(Default)]
struct PoolQueue {
    jobs: VecDeque<(Arc<BatchState>, usize)>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

pub(crate) struct PoolHandle {
    done: Arc<(Mutex<bool>, Condvar)>,
    cancel: Arc<AtomicBool>,
    finished_cleanly: Arc<AtomicBool>,
}

pub(crate) struct SegmentWorkerPool {
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
}

static GLOBAL_POOL: OnceLock<SegmentWorkerPool> = OnceLock::new();
static MAX_THREADS_LIMIT: AtomicUsize = AtomicUsize::new(0);

impl BatchState {
    #[inline]
    fn claim_next(&self) -> Option<usize> {
        let idx = self.next.0.fetch_add(1, Ordering::Relaxed);
        (idx < self.count).then_some(idx)
    }

    #[inline]
    fn is_exhausted(&self) -> bool {
        self.next.0.load(Ordering::Relaxed) >= self.count
    }
}

impl Drop for WorkerFlushGuard<'_> {
    fn drop(&mut self) {
        if self.done > 0 {
            let prev = self
                .batch
                .remaining
                .0
                .fetch_sub(self.done, Ordering::AcqRel);
            if prev == self.done {
                let _lock = self.batch.done_mu.lock();
                self.batch.done_cv.notify_all();
            }
        }
    }
}

impl Drop for BackgroundDoneGuard {
    fn drop(&mut self) {
        if self.clean {
            self.finished_cleanly.store(true, Ordering::Release);
        }
        let mut done = self.done.0.lock();
        *done = true;
        self.done.1.notify_all();
    }
}

impl PoolHandle {
    /// Signals cancellation without blocking.
    #[cfg(feature = "files")]
    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// Signals cancellation, waits for completion, and returns whether the task finished cleanly.
    pub(crate) fn cancel_and_join(&self) -> bool {
        self.cancel.store(true, Ordering::Release);
        let mut done = self.done.0.lock();
        while !*done {
            self.done.1.wait(&mut done);
        }
        self.finished_cleanly.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn join(&self) -> bool {
        let mut done = self.done.0.lock();
        while !*done {
            self.done.1.wait(&mut done);
        }
        self.finished_cleanly.load(Ordering::Acquire)
    }
}

impl SegmentWorkerPool {
    pub(crate) fn new(worker_count: usize) -> Self {
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(PoolQueue::default()),
            cv: Condvar::new(),
        });
        let count = worker_count.min(MAX_POOL_WORKERS);
        let mut workers = Vec::with_capacity(count);
        for idx in 0..count {
            let shared_ref = Arc::clone(&shared);
            let spawned = thread::Builder::new()
                .name(format!("enola-seg-{idx}"))
                .spawn(move || worker_loop(&shared_ref));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(_) => break,
            }
        }
        Self { shared, workers }
    }

    #[cfg(test)]
    pub(crate) fn run_batch(
        &self,
        count: usize,
        max_workers: usize,
        task: impl Fn(usize) + Send + Sync + 'static,
    ) -> Result<(), PoolError> {
        if count == 0 {
            return Ok(());
        }
        let workers = max_workers.clamp(1, MAX_POOL_WORKERS).min(count);
        if workers <= 1 || self.workers.is_empty() {
            for idx in 0..count {
                if catch_unwind(AssertUnwindSafe(|| task(idx))).is_err() {
                    return Err(PoolError::WorkerPanicked);
                }
            }
            return Ok(());
        }

        self.run_work(count, workers, move |batch| {
            let mut flush = WorkerFlushGuard { batch, done: 0 };
            while let Some(idx) = batch.claim_next() {
                flush.done += 1;
                if batch.panicked.load(Ordering::Acquire) {
                    continue;
                }
                if catch_unwind(AssertUnwindSafe(|| task(idx))).is_err() {
                    batch.panicked.store(true, Ordering::Release);
                }
            }
        })
    }

    pub(crate) fn run_collect<T: Send + 'static>(
        &self,
        count: usize,
        max_workers: usize,
        task: impl Fn(usize) -> T + Send + Sync + 'static,
    ) -> Result<Vec<T>, PoolError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let workers = max_workers.clamp(1, MAX_POOL_WORKERS).min(count);
        if workers <= 1 || self.workers.is_empty() {
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                match catch_unwind(AssertUnwindSafe(|| task(idx))) {
                    Ok(val) => out.push(val),
                    Err(_) => return Err(PoolError::WorkerPanicked),
                }
            }
            return Ok(out);
        }

        let buckets: CollectBuckets<T> = Arc::new(Mutex::new(Vec::with_capacity(workers)));
        let buckets_for_workers = Arc::clone(&buckets);
        self.run_work(count, workers, move |batch| {
            let mut local: Vec<(usize, T)> = Vec::new();
            let mut flush = WorkerFlushGuard { batch, done: 0 };
            while let Some(idx) = batch.claim_next() {
                flush.done += 1;
                if batch.panicked.load(Ordering::Acquire) {
                    continue;
                }
                match catch_unwind(AssertUnwindSafe(|| task(idx))) {
                    Ok(val) => local.push((idx, val)),
                    Err(_) => batch.panicked.store(true, Ordering::Release),
                }
            }
            if !local.is_empty() && !batch.panicked.load(Ordering::Acquire) {
                buckets_for_workers.lock().push(local);
            }
            drop(flush);
        })?;

        let mut slots: Vec<Option<T>> = (0..count).map(|_| None).collect();
        for bucket in std::mem::take(&mut *buckets.lock()) {
            for (idx, val) in bucket {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(val);
                }
            }
        }
        let mut out = Vec::with_capacity(count);
        for slot in slots {
            let Some(val) = slot else {
                return Err(PoolError::WorkerPanicked);
            };
            out.push(val);
        }
        Ok(out)
    }

    fn run_work(
        &self,
        count: usize,
        workers: usize,
        work: impl Fn(&BatchState) + Send + Sync + 'static,
    ) -> Result<(), PoolError> {
        let batch = Arc::new(BatchState {
            count,
            next: PaddedAtomicUsize(AtomicUsize::new(0)),
            remaining: PaddedAtomicUsize(AtomicUsize::new(count)),
            panicked: AtomicBool::new(false),
            done_mu: Mutex::new(()),
            done_cv: Condvar::new(),
            work: RwLock::new(Some(Box::new(work))),
        });

        let helpers = (workers - 1).min(self.workers.len());
        {
            let mut queue = self.shared.queue.lock();
            while let Some((front, _)) = queue.jobs.front() {
                if front.is_exhausted() {
                    queue.jobs.pop_front();
                } else {
                    break;
                }
            }
            if queue.jobs.len() > MAX_POOL_WORKERS * 4 {
                queue.jobs.retain(|(job, _)| !job.is_exhausted());
            }
            queue.jobs.push_back((Arc::clone(&batch), helpers));
            for _ in 0..helpers {
                self.shared.cv.notify_one();
            }
        }

        drain_batch(&batch);

        if batch.remaining.0.load(Ordering::Acquire) != 0 {
            let mut lock = batch.done_mu.lock();
            while batch.remaining.0.load(Ordering::Acquire) != 0 {
                batch.done_cv.wait(&mut lock);
            }
        }

        *batch.work.write() = None;

        if batch.panicked.load(Ordering::Acquire) {
            return Err(PoolError::WorkerPanicked);
        }
        Ok(())
    }

    /// Enqueues a non-blocking single-item background task on the pool and returns a cancel/join handle.
    pub(crate) fn spawn_background(
        &self,
        task: impl FnOnce(&AtomicBool) -> bool + Send + 'static,
    ) -> PoolHandle {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let finished_cleanly = Arc::new(AtomicBool::new(false));

        if self.workers.is_empty() {
            let mut guard = BackgroundDoneGuard {
                done: Arc::clone(&done),
                finished_cleanly: Arc::clone(&finished_cleanly),
                clean: false,
            };
            if let Ok(clean) = catch_unwind(AssertUnwindSafe(|| task(&cancel))) {
                guard.clean = clean;
            }
            drop(guard);
            return PoolHandle {
                done,
                cancel,
                finished_cleanly,
            };
        }

        let guard = BackgroundDoneGuard {
            done: Arc::clone(&done),
            finished_cleanly: Arc::clone(&finished_cleanly),
            clean: false,
        };
        let slot = Mutex::new(Some((task, guard)));
        let cancel_ref = Arc::clone(&cancel);
        let batch = Arc::new(BatchState {
            count: 1,
            next: PaddedAtomicUsize(AtomicUsize::new(0)),
            remaining: PaddedAtomicUsize(AtomicUsize::new(1)),
            panicked: AtomicBool::new(false),
            done_mu: Mutex::new(()),
            done_cv: Condvar::new(),
            work: RwLock::new(Some(Box::new(move |batch| {
                let mut flush = WorkerFlushGuard { batch, done: 0 };
                if batch.claim_next().is_some() {
                    flush.done += 1;
                    if let Some((work, mut done_guard)) = slot.lock().take()
                        && let Ok(clean) = catch_unwind(AssertUnwindSafe(|| work(&cancel_ref)))
                    {
                        done_guard.clean = clean;
                    }
                }
            }))),
        });
        {
            let mut queue = self.shared.queue.lock();
            while let Some((front, _)) = queue.jobs.front() {
                if front.is_exhausted() {
                    queue.jobs.pop_front();
                } else {
                    break;
                }
            }
            queue.jobs.push_back((batch, 1));
            self.shared.cv.notify_one();
        }
        PoolHandle {
            done,
            cancel,
            finished_cleanly,
        }
    }
}

impl Drop for SegmentWorkerPool {
    fn drop(&mut self) {
        {
            let mut queue = self.shared.queue.lock();
            queue.shutdown = true;
            self.shared.cv.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

pub fn configure_max_threads(limit: usize) {
    MAX_THREADS_LIMIT.store(limit, Ordering::Release);
}

pub fn max_threads() -> usize {
    let hw = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    resolve_max_threads(MAX_THREADS_LIMIT.load(Ordering::Acquire), hw)
}

pub(crate) fn configured_max_threads() -> Option<usize> {
    let cap = MAX_THREADS_LIMIT.load(Ordering::Acquire);
    (cap > 0).then(|| cap.clamp(1, MAX_POOL_WORKERS))
}

pub(crate) fn effective_threads(default_cap: usize) -> usize {
    max_threads().min(default_cap.max(1))
}

pub(crate) fn segment_pool() -> &'static SegmentWorkerPool {
    GLOBAL_POOL.get_or_init(|| SegmentWorkerPool::new(max_threads()))
}

fn resolve_max_threads(configured: usize, hardware: usize) -> usize {
    let base = if configured > 0 { configured } else { hardware };
    base.clamp(1, MAX_POOL_WORKERS)
}

fn worker_loop(shared: &PoolShared) {
    loop {
        let batch = {
            let mut queue = shared.queue.lock();
            loop {
                let mut picked = None;
                while let Some((front, helpers_left)) = queue.jobs.front_mut() {
                    if front.is_exhausted() || *helpers_left == 0 {
                        queue.jobs.pop_front();
                        continue;
                    }
                    if *helpers_left <= 1 {
                        picked = queue.jobs.pop_front().map(|(job, _)| job);
                    } else {
                        *helpers_left -= 1;
                        picked = Some(Arc::clone(front));
                    }
                    break;
                }
                if let Some(job) = picked {
                    break Some(job);
                }
                if queue.shutdown {
                    break None;
                }
                shared.cv.wait(&mut queue);
            }
        };
        let Some(batch) = batch else {
            return;
        };
        drain_batch(&batch);
    }
}

fn drain_batch(batch: &BatchState) {
    if batch.is_exhausted() {
        return;
    }
    let guard = batch.work.read();
    let Some(work) = guard.as_deref() else {
        return;
    };
    if catch_unwind(AssertUnwindSafe(|| work(batch))).is_err() {
        batch.panicked.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicU64;

    use super::*;

    thread_local! {
        static TL_COUNTER: Cell<u64> = const { Cell::new(0) };
    }

    #[test]
    fn pool_executes_batches_reuses_thread_locals_and_drops_cleanly() {
        let pool = SegmentWorkerPool::new(4);
        let sum = Arc::new(AtomicU64::new(0));
        let max_reuse = Arc::new(AtomicU64::new(0));

        for _ in 0..8 {
            let sum_ref = Arc::clone(&sum);
            let reuse_ref = Arc::clone(&max_reuse);
            pool.run_batch(64, 4, move |idx| {
                sum_ref.fetch_add(idx as u64, Ordering::Relaxed);
                TL_COUNTER.with(|c| {
                    let next = c.get() + 1;
                    c.set(next);
                    reuse_ref.fetch_max(next, Ordering::Relaxed);
                });
            })
            .unwrap();
        }

        let expected_per_round: u64 = (0..64).sum();
        assert_eq!(sum.load(Ordering::Acquire), expected_per_round * 8);
        assert!(max_reuse.load(Ordering::Acquire) > 1);

        let collected = pool.run_collect(100, 4, |idx| idx * 3 + 1).unwrap();
        assert_eq!(collected.len(), 100);
        for (idx, val) in collected.into_iter().enumerate() {
            assert_eq!(val, idx * 3 + 1);
        }

        drop(pool);
    }

    #[test]
    fn pool_nested_batches_never_deadlock_when_saturated() {
        let pool = Arc::new(SegmentWorkerPool::new(2));
        let outer_pool = Arc::clone(&pool);
        let totals = pool
            .run_collect(8, 2, move |outer| {
                let inner = outer_pool
                    .run_collect(16, 4, move |i| outer * 100 + i)
                    .unwrap();
                inner.into_iter().sum::<usize>()
            })
            .unwrap();
        assert_eq!(totals.len(), 8);
        for (outer, total) in totals.into_iter().enumerate() {
            let expected: usize = (0..16).map(|i| outer * 100 + i).sum();
            assert_eq!(total, expected);
        }
        assert!(pool.shared.queue.lock().jobs.len() <= MAX_POOL_WORKERS * 4 + 2);
    }

    #[test]
    fn pool_catches_panics_without_hanging_and_stays_usable() {
        let pool = SegmentWorkerPool::new(4);
        let res = pool.run_batch(32, 4, |idx| {
            assert!(idx != 13, "intentional test panic");
        });
        assert_eq!(res, Err(PoolError::WorkerPanicked));

        let res_collect = pool.run_collect(16, 4, |idx| {
            assert!(idx != 5, "intentional collect panic");
            idx
        });
        assert_eq!(res_collect, Err(PoolError::WorkerPanicked));

        let res_single = pool.run_batch(4, 1, |idx| {
            assert!(idx != 2, "intentional single-thread panic");
        });
        assert_eq!(res_single, Err(PoolError::WorkerPanicked));

        let ok = pool.run_collect(24, 4, |idx| idx + 10).unwrap();
        let set: HashSet<usize> = ok.into_iter().collect();
        assert_eq!(set.len(), 24);
    }

    #[test]
    fn pool_reuses_thread_local_zstd_compressor_and_decompressor() {
        let pool = SegmentWorkerPool::new(4);
        let payload = Arc::new(b"enola persistent worker zstd reuse payload ".repeat(64));
        for _ in 0..4 {
            let src = Arc::clone(&payload);
            let round_trips = pool
                .run_collect(32, 4, move |_| {
                    let mut packed = Vec::new();
                    let ok = crate::postings::zstd_compress_tl_into(&src, 1, &mut packed);
                    assert!(ok);
                    let mut restored = Vec::new();
                    let dec_ok =
                        crate::postings::zstd_decompress_tl_into(&packed, src.len(), &mut restored);
                    assert!(dec_ok);
                    restored == *src
                })
                .unwrap();
            assert!(round_trips.into_iter().all(|ok| ok));
        }
        drop(pool);
    }

    #[test]
    fn resolve_max_threads_clamps_configured_and_auto_bounds() {
        assert_eq!(resolve_max_threads(0, 12), 12);
        assert_eq!(resolve_max_threads(0, 128), MAX_POOL_WORKERS);
        assert_eq!(resolve_max_threads(0, 0), 1);
        assert_eq!(resolve_max_threads(4, 32), 4);
        assert_eq!(resolve_max_threads(1, 32), 1);
        assert_eq!(resolve_max_threads(512, 32), MAX_POOL_WORKERS);
    }

    #[test]
    fn background_handle_reports_clean_completion_cancellation_and_panic() {
        let pool = SegmentWorkerPool::new(2);

        let clean = pool.spawn_background(|cancel| !cancel.load(Ordering::Acquire));
        assert!(clean.join());
        assert!(clean.cancel_and_join());

        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let started_ref = Arc::clone(&started);
        let cancelled = pool.spawn_background(move |cancel| {
            {
                let mut flag = started_ref.0.lock();
                *flag = true;
                started_ref.1.notify_one();
            }
            while !cancel.load(Ordering::Acquire) {
                thread::yield_now();
            }
            false
        });
        {
            let mut flag = started.0.lock();
            while !*flag {
                started.1.wait(&mut flag);
            }
        }
        assert!(!cancelled.cancel_and_join());

        let panicked = pool.spawn_background(|_| {
            panic!("intentional background panic");
        });
        assert!(!panicked.join());
    }
}
