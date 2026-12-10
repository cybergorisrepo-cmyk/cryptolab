//! Background work that keeps the window responsive.
//!
//! egui redraws the whole UI every frame, so anything slower than a few milliseconds (factoring,
//! birthday searches, Argon2id, statistical test suites) must not run inside a `ui()` call. Two
//! small building blocks cover every tab:
//!
//! * [`Job`] — run one closure on a worker thread and pick up its result later.
//! * [`Cached`] — like [`Job`], but keyed by the inputs: the work is (re)started only when the
//!   inputs change, and the last result is kept until then.
//!
//! Workers communicate through a one-shot [`mpsc`] channel. A worker that panics drops its
//! sender, which the UI sees as a disconnected channel and reports through an `on_crash` value
//! instead of waiting forever.

use std::sync::mpsc::{self, Receiver, TryRecvError};

/// A background computation: idle, or running on a worker thread until its result is collected.
pub struct Job<T> {
    rx: Option<Receiver<T>>,
}

impl<T> Default for Job<T> {
    fn default() -> Self {
        Self { rx: None }
    }
}

impl<T: Send + 'static> Job<T> {
    /// A job with nothing running.
    #[must_use]
    pub fn idle() -> Self {
        Self::default()
    }

    /// Is a worker still computing?
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.rx.is_some()
    }

    /// Start `work` on a new thread. Ignored while a previous run is still in progress, so a
    /// double click never starts two workers.
    pub fn start(&mut self, work: impl FnOnce() -> T + Send + 'static) {
        if self.is_running() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // If the tab was dropped meanwhile the receiver is gone; that's fine.
            let _ = tx.send(work());
        });
        self.rx = Some(rx);
    }

    /// Non-blocking check: `Some(result)` once the worker has finished, `None` while it runs or
    /// when idle. A worker that panicked is reported as `Some(on_crash())`.
    pub fn poll(&mut self, on_crash: impl FnOnce() -> T) -> Option<T> {
        self.take_finished().map(|result| result.unwrap_or_else(on_crash))
    }

    /// `Some(Some(v))` when the worker delivered `v`, `Some(None)` when it crashed, `None` while
    /// it is still running (or when idle).
    fn take_finished(&mut self) -> Option<Option<T>> {
        let result = match self.rx.as_ref()?.try_recv() {
            Ok(v) => Some(v),
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => None,
        };
        self.rx = None;
        Some(result)
    }

    /// [`poll`](Self::poll), and ask egui for another frame while the worker is still running so
    /// the result shows up as soon as it is ready.
    pub fn poll_and_repaint(&mut self, ctx: &egui::Context, on_crash: impl FnOnce() -> T) -> Option<T> {
        let result = self.poll(on_crash);
        if self.is_running() {
            ctx.request_repaint();
        }
        result
    }
}

/// A value computed in the background from some inputs `K`, recomputed only when they change.
///
/// Call [`get`](Self::get) every frame with the current inputs: it returns the value once it is
/// ready for exactly those inputs and `None` while it is (re)computing.
pub struct Cached<K, V> {
    /// The inputs of the most recent finished computation and its value.
    done: Option<(K, V)>,
    /// Running computation (its result carries the inputs it was computed for).
    job: Job<(K, V)>,
    /// Inputs of the running computation, so a crash can be recorded against them.
    running: Option<K>,
}

impl<K, V> Default for Cached<K, V> {
    fn default() -> Self {
        Self {
            done: None,
            job: Job { rx: None },
            running: None,
        }
    }
}

impl<K, V> Cached<K, V>
where
    K: Clone + PartialEq + Send + 'static,
    V: Send + 'static,
{
    /// The value for `key`, or `None` while it is being computed.
    ///
    /// When the inputs differ from the last finished computation and no worker is busy,
    /// `work` is started on a background thread. If a worker for older inputs is still running,
    /// it is allowed to finish first (workers cannot be cancelled), then `work` starts. A worker
    /// that panics yields `on_crash()` for its inputs, so it is not restarted in a loop.
    pub fn get(
        &mut self,
        ctx: &egui::Context,
        key: &K,
        work: impl FnOnce() -> V + Send + 'static,
        on_crash: impl FnOnce() -> V,
    ) -> Option<&V> {
        if let Some(finished) = self.job.take_finished() {
            let started_for = self.running.take();
            self.done = finished.or_else(|| started_for.map(|k| (k, on_crash())));
        }
        let fresh = self.done.as_ref().is_some_and(|(k, _)| k == key);
        if !fresh {
            if !self.job.is_running() {
                let k = key.clone();
                self.running = Some(k.clone());
                self.job.start(move || (k, work()));
            }
            ctx.request_repaint();
            return None;
        }
        self.done.as_ref().map(|(_, v)| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Poll `f` until it returns `Some`, or fail after a few seconds.
    fn wait_for<T>(mut f: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(v) = f() {
                return v;
            }
            assert!(Instant::now() < deadline, "background job did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn job_delivers_its_result_once() {
        let mut job = Job::idle();
        assert!(!job.is_running());
        job.start(|| 6 * 7);
        assert!(job.is_running());
        assert_eq!(wait_for(|| job.poll(|| -1)), 42);
        assert!(!job.is_running());
        assert_eq!(job.poll(|| -1), None);
    }

    #[test]
    fn job_reports_a_panicking_worker() {
        let mut job: Job<i32> = Job::idle();
        job.start(|| panic!("worker failed (expected in this test)"));
        assert_eq!(wait_for(|| job.poll(|| -1)), -1);
    }

    #[test]
    fn cached_recomputes_only_when_the_key_changes() {
        let ctx = egui::Context::default();
        let mut cache: Cached<u32, u32> = Cached::default();
        let first = wait_for(|| cache.get(&ctx, &3, || 9, || 0).copied());
        assert_eq!(first, 9);
        // Same key: served from the cache, the (wrong) new closure is never run.
        assert_eq!(cache.get(&ctx, &3, || 1000, || 0).copied(), Some(9));
        // New key: recomputed.
        assert_eq!(wait_for(|| cache.get(&ctx, &4, || 16, || 0).copied()), 16);
    }

    #[test]
    fn cached_records_a_crash_instead_of_retrying() {
        let ctx = egui::Context::default();
        let mut cache: Cached<u32, i32> = Cached::default();
        let v = wait_for(|| cache.get(&ctx, &1, || panic!("expected in this test"), || -1).copied());
        assert_eq!(v, -1);
    }
}
