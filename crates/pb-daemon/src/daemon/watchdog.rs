//! Internal watchdog: notices a frozen task, a frozen runtime, a silent loop or a start / stop that never
//! ends, and gets the daemon restarted.
//!
//! A plain OS thread does the watching, so it keeps working when every tokio worker is stuck. All delays are
//! measured on its own clock, which counts at most two beats per beat: a sleeping Mac, a SIGSTOP or a paused
//! VM can never look like a freeze.
//!
//! Two ways out:
//! - clean: [`Watchdog::failure`] resolves (no healthy worker needed to wake it), the caller shuts down;
//! - forced: the runtime itself is dead, or the clean way did not finish in time. The [`ForceStop`] action
//!   given by `main` ends the process. Without one (tests) the failure is only reported.

use pb_core::events::MonitorEvent;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Delays, all on the watchdog clock.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Beat of the watchdog thread.
    pub tick: Duration,
    /// Beat of the async heartbeat task.
    pub heartbeat: Duration,
    /// No heartbeat for this long: the runtime is frozen (forced stop).
    pub runtime_stall: Duration,
    /// A worker stuck in one poll for this long.
    pub worker_stall: Duration,
    /// No poll at all of a loop that wakes up by itself every few minutes at most.
    pub silent_loop: Duration,
    /// Same for the behaviour guard (its snapshots may take a while).
    pub silent_guard: Duration,
    /// Events waiting while the real-time dispatcher is not polled.
    pub dispatcher_stall: Duration,
    /// Longest start-up, then longest shutdown, before a forced stop.
    pub startup: Duration,
    pub shutdown: Duration,
    /// Normal running time after which the start is considered good (crash streak cleared).
    pub stable: Duration,
    /// How long safe mode lasts before a normal start is tried again.
    pub safe_mode: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(1),
            heartbeat: Duration::from_secs(5),
            runtime_stall: Duration::from_secs(120),
            worker_stall: Duration::from_secs(180),
            silent_loop: Duration::from_secs(15 * 60),
            silent_guard: Duration::from_secs(60 * 60),
            dispatcher_stall: Duration::from_secs(10 * 60),
            startup: Duration::from_secs(15 * 60),
            shutdown: Duration::from_secs(90),
            stable: Duration::from_secs(10 * 60),
            safe_mode: Duration::from_secs(30 * 60),
        }
    }
}

/// Ends the process whatever happens; called on the watchdog thread with the reason (French) and
/// [`Watchdog::take_exposed_freeze`].
pub type ForceStop = Box<dyn FnOnce(&str, bool) + Send>;

/// "Not set" for the instants kept in atomics (milliseconds of the watchdog clock).
const NEVER: u64 = u64::MAX;

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u128::from(NEVER - 1)) as u64
}

// ---------------------------------------------------------------------------------------------
// Pure rules (instants passed in)
// ---------------------------------------------------------------------------------------------

/// Adds up the time between beats, each counted for at most two beats.
struct Clock {
    max_step: Duration,
    last: Instant,
    total: Duration,
}

impl Clock {
    fn new(tick: Duration, now: Instant) -> Self {
        Self {
            max_step: tick * 2,
            last: now,
            total: Duration::ZERO,
        }
    }

    fn advance(&mut self, now: Instant) -> u64 {
        self.total += now.saturating_duration_since(self.last).min(self.max_step);
        self.last = now;
        ms(self.total)
    }
}

/// What tokio publishes about one worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WorkerSample {
    /// `worker_park_unpark_count`: odd = parked, even = active.
    parks: u64,
    /// `worker_total_busy_duration`: republished every `event_interval` (61) polls by a busy worker.
    busy: Duration,
}

/// One worker followed over time.
#[derive(Debug, Default)]
struct WorkerWatch {
    last: Option<(WorkerSample, u64)>,
}

impl WorkerWatch {
    /// For how long (ms) the worker has been active without any sign of progress. 0 = parked or healthy.
    fn observe(&mut self, sample: WorkerSample, now: u64) -> u64 {
        match self.last {
            Some((prev, since)) if prev == sample && sample.parks.is_multiple_of(2) => {
                now.saturating_sub(since)
            }
            _ => {
                self.last = Some((sample, now));
                0
            }
        }
    }
}

/// Dispatcher queue: how long events have been waiting without the dispatcher being polled. The wait starts
/// at the first beat that saw them: an event arriving after a quiet hour is not a freeze.
#[derive(Debug, Default)]
struct QueueWatch {
    waiting_since: Option<u64>,
}

impl QueueWatch {
    fn observe(&mut self, has_events: bool, last_poll: u64, now: u64) -> u64 {
        if !has_events {
            self.waiting_since = None;
            return 0;
        }
        let since = *self.waiting_since.get_or_insert(now);
        now.saturating_sub(since.max(last_poll))
    }
}

/// "3 min", "45 s".
fn human(ms: u64) -> String {
    match ms / 1000 {
        s if s >= 60 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tracked futures
// ---------------------------------------------------------------------------------------------

/// Poll times of one task.
#[derive(Debug)]
pub(crate) struct Activity {
    name: &'static str,
    /// Longest time without a poll; `None` for tasks that may wait for hours.
    silent_after: Option<Duration>,
    clock: Arc<AtomicU64>,
    last_poll: AtomicU64,
    /// Start of the poll in progress, or [`NEVER`].
    polling_since: AtomicU64,
    done: AtomicBool,
}

impl Activity {
    fn enter(&self) {
        self.polling_since
            .store(self.clock.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    fn leave(&self) {
        self.last_poll
            .store(self.clock.load(Ordering::Relaxed), Ordering::Relaxed);
        self.polling_since.store(NEVER, Ordering::Relaxed);
    }

    /// For how long the current poll has lasted.
    fn stuck_for(&self, now: u64) -> Option<u64> {
        match self.polling_since.load(Ordering::Relaxed) {
            NEVER => None,
            t => Some(now.saturating_sub(t)),
        }
    }

    /// `fut`, with its polls recorded.
    pub(crate) fn run<F>(self: Arc<Self>, fut: F) -> impl Future<Output = ()> + Send + 'static
    where
        F: Future<Output = ()> + Send + 'static,
    {
        /// Finished, panicked or aborted: not watched any more.
        struct Done(Arc<Activity>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.leave();
                self.0.done.store(true, Ordering::Relaxed);
            }
        }
        let done = Done(self);
        async move {
            let mut fut = std::pin::pin!(fut);
            std::future::poll_fn(|cx| {
                done.0.enter();
                let r = fut.as_mut().poll(cx);
                done.0.leave();
                r
            })
            .await
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------------------------

type Queue = (mpsc::WeakSender<MonitorEvent>, Arc<Activity>);

struct Shared {
    limits: Limits,
    clock: Arc<AtomicU64>,
    heartbeat: AtomicU64,
    /// When the start-up finished / the shutdown began, or [`NEVER`].
    started_at: AtomicU64,
    stopping_at: AtomicU64,
    activities: Mutex<Vec<Arc<Activity>>>,
    /// Weak sender: the watchdog must not keep the monitor channel open.
    queue: Mutex<Option<Queue>>,
    failure: watch::Sender<Option<String>>,
    exposed: AtomicBool,
    exposed_freeze: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    fn set_once(&self, at: &AtomicU64) {
        let _ = at.compare_exchange(NEVER, self.now(), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// A freeze was found: remember whether outside input can be the cause.
    fn note_freeze(&self) {
        if self.exposed.load(Ordering::SeqCst) {
            self.exposed_freeze.store(true, Ordering::SeqCst);
        }
    }

    /// Report a failure (the first one wins) and start the shutdown countdown.
    fn fail(&self, message: String) {
        self.failure.send_if_modified(|m| {
            let first = m.is_none();
            if first {
                *m = Some(message);
            }
            first
        });
        self.set_once(&self.stopping_at);
    }
}

/// Handle on the watchdog; its thread stops once the last clone is dropped.
#[derive(Clone)]
pub struct Watchdog {
    shared: Arc<Shared>,
    _alive: Arc<()>,
}

impl Watchdog {
    /// Start the watchdog thread and the heartbeat task on the current runtime.
    pub fn spawn(limits: Limits, force: Option<ForceStop>) -> Self {
        let shared = Arc::new(Shared {
            limits,
            clock: Arc::default(),
            heartbeat: AtomicU64::new(0),
            started_at: AtomicU64::new(NEVER),
            stopping_at: AtomicU64::new(NEVER),
            activities: Mutex::default(),
            queue: Mutex::default(),
            failure: watch::channel(None).0,
            exposed: AtomicBool::new(false),
            exposed_freeze: AtomicBool::new(false),
        });
        let alive = Arc::new(());
        let (s, weak) = (shared.clone(), Arc::downgrade(&alive));
        tokio::spawn(async move {
            while weak.strong_count() > 0 {
                s.heartbeat.store(s.now(), Ordering::Relaxed);
                tokio::time::sleep(s.limits.heartbeat).await;
            }
        });
        let (s, weak, rt) = (shared.clone(), Arc::downgrade(&alive), Handle::current());
        let thread = std::thread::Builder::new()
            .name("watchdog".into())
            .spawn(move || watch_loop(&s, &weak, &rt, force));
        if let Err(e) = thread {
            tracing::error!(error = %e, "cannot start the watchdog thread: freezes will not be noticed");
        }
        Self {
            shared,
            _alive: alive,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.shared.limits
    }

    /// The start-up is over.
    pub(crate) fn started(&self) {
        self.shared.set_once(&self.shared.started_at);
    }

    /// The daemon is going down: from now on only the shutdown deadline counts.
    pub fn stopping(&self) {
        self.shared.set_once(&self.shared.stopping_at);
    }

    /// The app can connect and the watchers are about to read paths chosen by users.
    pub(crate) fn exposed(&self) {
        self.shared.exposed.store(true, Ordering::SeqCst);
    }

    /// The failure is a freeze that came after [`Watchdog::exposed`]; true only once. Such a run answered
    /// the app: it calls for a restart, not for safe mode, or anything able to make a file access hang
    /// could switch the whole protection off.
    pub fn take_exposed_freeze(&self) -> bool {
        self.shared.exposed_freeze.swap(false, Ordering::SeqCst)
    }

    /// Time since the end of the start-up (zero before).
    pub fn running_for(&self) -> Duration {
        match self.shared.started_at.load(Ordering::SeqCst) {
            NEVER => Duration::ZERO,
            t => Duration::from_millis(self.shared.now().saturating_sub(t)),
        }
    }

    /// Resolves once the daemon has been running for `d`.
    pub async fn ran_for(&self, d: Duration) {
        loop {
            let left = d.saturating_sub(self.running_for());
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left.clamp(self.shared.limits.tick, Duration::from_secs(5))).await;
        }
    }

    /// Resolves with a short French message once something is found frozen.
    pub async fn failure(&self) -> String {
        let mut rx = self.shared.failure.subscribe();
        let found = rx.wait_for(Option::is_some).await.map(|m| m.clone());
        match found {
            Ok(Some(m)) => m,
            // The sender lives in `self.shared`: unreachable.
            _ => std::future::pending().await,
        }
    }

    /// Follow a new task (see [`Activity::run`]).
    pub(crate) fn activity(
        &self,
        name: &'static str,
        silent_after: Option<Duration>,
    ) -> Arc<Activity> {
        let a = Arc::new(Activity {
            name,
            silent_after,
            clock: self.shared.clock.clone(),
            last_poll: AtomicU64::new(self.shared.now()),
            polling_since: AtomicU64::new(NEVER),
            done: AtomicBool::new(false),
        });
        lock(&self.shared.activities).push(a.clone());
        a
    }

    /// Follow the queue read by the `dispatcher` task.
    pub(crate) fn watch_queue(
        &self,
        events: mpsc::WeakSender<MonitorEvent>,
        dispatcher: Arc<Activity>,
    ) {
        *lock(&self.shared.queue) = Some((events, dispatcher));
    }
}

/// Everything remembered between two beats.
#[derive(Default)]
struct Watch {
    workers: Vec<WorkerWatch>,
    queue: QueueWatch,
    nudge: Option<JoinHandle<()>>,
}

fn watch_loop(shared: &Shared, alive: &Weak<()>, rt: &Handle, force: Option<ForceStop>) {
    let mut clock = Clock::new(shared.limits.tick, Instant::now());
    let mut watch = Watch::default();
    loop {
        std::thread::sleep(shared.limits.tick);
        if alive.strong_count() == 0 {
            return;
        }
        let now = clock.advance(Instant::now());
        shared.clock.store(now, Ordering::Relaxed);
        watch.nudge(shared, rt, now);
        if let Some(reason) = must_force(shared, now) {
            // No logging before the action: it must not be able to block here.
            match force {
                Some(stop) => stop(&reason, shared.exposed_freeze.swap(false, Ordering::SeqCst)),
                None => tracing::error!(%reason, "forced stop needed, none configured"),
            }
            shared.fail(reason);
            return;
        }
        if shared.stopping_at.load(Ordering::SeqCst) == NEVER {
            if let Some(message) = watch.find_frozen(shared, rt, now) {
                shared.note_freeze();
                shared.fail(message);
            }
        }
    }
}

/// Cases where the async side cannot be trusted to stop the daemon.
fn must_force(shared: &Shared, now: u64) -> Option<String> {
    let l = &shared.limits;
    let stopping = shared.stopping_at.load(Ordering::SeqCst);
    if stopping != NEVER {
        return (now.saturating_sub(stopping) >= ms(l.shutdown)).then(|| {
            match shared.failure.borrow().as_deref() {
                Some(cause) => format!("arrêt du service bloqué, après : {cause}"),
                None => "arrêt du service bloqué".to_string(),
            }
        });
    }
    let silent = now.saturating_sub(shared.heartbeat.load(Ordering::Relaxed));
    if silent >= ms(l.runtime_stall) {
        shared.note_freeze();
        let culprit = stuck_task(shared, now, 0).unwrap_or("cause inconnue");
        return Some(format!("service figé depuis {} ({culprit})", human(silent)));
    }
    if shared.started_at.load(Ordering::SeqCst) == NEVER && now >= ms(l.startup) {
        shared.note_freeze();
        return Some(format!("démarrage bloqué depuis {}", human(now)));
    }
    None
}

/// Followed task whose current poll is the longest, if at least `min` ms.
fn stuck_task(shared: &Shared, now: u64, min: u64) -> Option<&'static str> {
    lock(&shared.activities)
        .iter()
        .filter_map(|a| a.stuck_for(now).map(|t| (t, a.name)))
        .filter(|(t, _)| *t >= min)
        .max_by_key(|(t, _)| *t)
        .map(|(_, name)| name)
}

impl Watch {
    /// Late heartbeat: wake a parked worker from outside. A worker that freezes in the first poll after it
    /// ran the I/O and timer driver leaves the driver with nobody (tokio only wakes a sibling when several
    /// tasks are ready), so all timers stop although other workers are fine. A task spawned from here makes
    /// one of them run, then park on the driver: the clean way out keeps working.
    fn nudge(&mut self, shared: &Shared, rt: &Handle, now: u64) {
        let late = now.saturating_sub(shared.heartbeat.load(Ordering::Relaxed));
        if late >= 2 * ms(shared.limits.heartbeat)
            && self.nudge.as_ref().is_none_or(JoinHandle::is_finished)
        {
            self.nudge = Some(rt.spawn(async {}));
        }
    }

    fn find_frozen(&mut self, shared: &Shared, rt: &Handle, now: u64) -> Option<String> {
        let l = &shared.limits;
        let metrics = rt.metrics();
        self.workers
            .resize_with(metrics.num_workers(), WorkerWatch::default);
        for (i, w) in self.workers.iter_mut().enumerate() {
            let sample = WorkerSample {
                parks: metrics.worker_park_unpark_count(i),
                busy: metrics.worker_total_busy_duration(i),
            };
            let stuck = w.observe(sample, now);
            if stuck >= ms(l.worker_stall) {
                let min = ms(l.worker_stall).saturating_sub(2 * ms(l.tick));
                let name = stuck_task(shared, now, min).unwrap_or("tâche interne");
                return Some(format!("{name} : tâche figée depuis {}", human(stuck)));
            }
        }
        {
            let mut all = lock(&shared.activities);
            all.retain(|a| !a.done.load(Ordering::Relaxed));
            for a in all.iter() {
                let silent = now.saturating_sub(a.last_poll.load(Ordering::Relaxed));
                if a.silent_after.is_some_and(|max| silent >= ms(max)) {
                    return Some(format!(
                        "{} : sans activité depuis {}",
                        a.name,
                        human(silent)
                    ));
                }
            }
        }
        if let Some((events, dispatcher)) = lock(&shared.queue).as_ref() {
            let waiting = events
                .upgrade()
                .is_some_and(|tx| tx.capacity() < tx.max_capacity());
            let last_poll = dispatcher.last_poll.load(Ordering::Relaxed);
            let stuck = self.queue.observe(waiting, last_poll, now);
            if stuck >= ms(l.dispatcher_stall) {
                return Some(format!(
                    "{} : événements en attente depuis {}",
                    dispatcher.name,
                    human(stuck)
                ));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn clock_counts_a_long_sleep_as_two_beats() {
        let t0 = Instant::now();
        let mut c = Clock::new(SEC, t0);
        assert_eq!(c.advance(t0 + SEC), 1000);
        assert_eq!(c.advance(t0 + SEC + Duration::from_millis(1500)), 2500);
        // The Mac slept for 8 hours.
        let woke = t0 + Duration::from_secs(8 * 3600);
        assert_eq!(c.advance(woke), 4500);
        assert_eq!(c.advance(woke + SEC), 5500);
        // An instant in the past never goes backwards.
        assert_eq!(c.advance(t0), 5500);
    }

    #[test]
    fn worker_is_stuck_only_when_active_without_progress() {
        let s = |parks, busy| WorkerSample {
            parks,
            busy: Duration::from_millis(busy),
        };
        // Active, nothing moves: stuck, for as long as it lasts.
        let mut w = WorkerWatch::default();
        assert_eq!(w.observe(s(4, 10), 1000), 0);
        assert_eq!(w.observe(s(4, 10), 2000), 1000);
        assert_eq!(w.observe(s(4, 10), 181_000), 180_000);
        // It moves again: healthy, and the count restarts.
        assert_eq!(w.observe(s(5, 11), 182_000), 0);
        // Parked (odd) for hours: idle, not stuck.
        assert_eq!(w.observe(s(5, 11), 9_000_000), 0);
        assert_eq!(w.observe(s(6, 11), 9_001_000), 0);
        assert_eq!(w.observe(s(6, 11), 9_002_000), 1000);
        // Busy all the time with short polls: never parks, but its busy time advances.
        let mut w = WorkerWatch::default();
        for i in 0..1000 {
            assert_eq!(w.observe(s(4, i), i * 1000), 0);
        }
    }

    #[test]
    fn dispatcher_is_stuck_only_when_events_wait() {
        let mut q = QueueWatch::default();
        // Quiet for an hour, then one event: the wait starts now.
        assert_eq!(q.observe(false, 0, 3_600_000), 0);
        assert_eq!(q.observe(true, 0, 3_601_000), 0);
        assert_eq!(q.observe(true, 0, 3_661_000), 60_000);
        // Always something queued, but the dispatcher is polled.
        assert_eq!(q.observe(true, 3_700_000, 3_701_000), 1000);
        assert_eq!(q.observe(false, 3_700_000, 3_702_000), 0);
        assert_eq!(q.observe(true, 3_700_000, 9_000_000), 0);
    }

    /// Two-worker runtime: a silent loop, a stuck queue and the start-up deadline.
    fn quick() -> Limits {
        Limits {
            tick: Duration::from_millis(20),
            heartbeat: Duration::from_millis(50),
            runtime_stall: Duration::from_secs(60),
            worker_stall: Duration::from_secs(60),
            ..Limits::default()
        }
    }

    async fn message(w: &Watchdog) -> String {
        tokio::time::timeout(Duration::from_secs(20), w.failure())
            .await
            .expect("nothing noticed")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn silent_loop_is_named_and_finished_tasks_are_forgotten() {
        let w = Watchdog::spawn(quick(), None);
        let max = Some(Duration::from_millis(500));
        tokio::spawn(w.activity("finie", max).run(async {}));
        tokio::spawn(w.activity("régulière", max).run(async {
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
        tokio::spawn(w.activity("longue", None).run(std::future::pending()));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), w.failure())
                .await
                .is_err(),
            "nothing is frozen"
        );
        tokio::spawn(w.activity("muette", max).run(std::future::pending()));
        assert!(message(&w).await.starts_with("muette"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiting_events_are_reported_and_the_channel_still_closes() {
        let w = Watchdog::spawn(
            Limits {
                dispatcher_stall: Duration::from_millis(500),
                ..quick()
            },
            None,
        );
        let (tx, mut rx) = mpsc::channel(4);
        let a = w.activity("temps réel", None);
        w.watch_queue(tx.downgrade(), a.clone());
        tokio::spawn(a.run(std::future::pending()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(w.shared.failure.borrow().is_none(), "empty queue");
        tx.send(MonitorEvent::MonitorHealth {
            monitor: "x".into(),
            ok: true,
            message: String::new(),
        })
        .await
        .unwrap();
        assert!(message(&w).await.starts_with("temps réel"));
        drop(tx);
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_none(), "the watchdog keeps no sender");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn endless_start_and_endless_stop_are_forced() {
        let forced = |limits: Limits| {
            let (tx, rx) = std::sync::mpsc::channel();
            let w = Watchdog::spawn(
                limits,
                Some(Box::new(move |m, froze| {
                    assert!(!froze, "not exposed");
                    tx.send(m.to_string()).unwrap()
                })),
            );
            (w, rx)
        };
        let short = Duration::from_millis(300);
        let wait = Duration::from_secs(20);
        let (_w, rx) = forced(Limits {
            startup: short,
            ..quick()
        });
        assert!(rx.recv_timeout(wait).unwrap().starts_with("démarrage"));

        let (w, rx) = forced(Limits {
            startup: short,
            shutdown: Duration::from_secs(1),
            ..quick()
        });
        w.started();
        assert!(rx.recv_timeout(Duration::from_secs(1)).is_err(), "started");
        w.stopping();
        assert!(rx.recv_timeout(wait).unwrap().starts_with("arrêt"));
    }

    /// The watchers start before the start-up is over: a freeze or a hang in between is already "exposed".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_that_hangs_once_exposed_is_not_a_failed_start() {
        for (exposed, startup, runtime_stall) in [(false, 1, 60), (true, 1, 60), (true, 60, 0)] {
            let (tx, rx) = std::sync::mpsc::channel();
            let w = Watchdog::spawn(
                Limits {
                    startup: Duration::from_secs(startup),
                    runtime_stall: Duration::from_secs(runtime_stall),
                    // Leaves the time to call `exposed` below.
                    tick: Duration::from_millis(200),
                    ..quick()
                },
                Some(Box::new(move |_, freeze| tx.send(freeze).unwrap())),
            );
            if exposed {
                w.exposed();
            }
            assert_eq!(rx.recv_timeout(Duration::from_secs(20)), Ok(exposed));
            assert!(!w.take_exposed_freeze(), "already given to the action");
        }
    }

    /// A worker freezing right after it ran the timer driver used to stop every timer of the runtime: the
    /// heartbeat stopped too and the clean way out was never tried.
    #[test]
    fn one_frozen_worker_does_not_stop_the_timers() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let released = release.clone();
        let w = rt.block_on(async {
            let w = Watchdog::spawn(
                Limits {
                    heartbeat: Duration::from_millis(500),
                    runtime_stall: Duration::from_secs(3),
                    worker_stall: Duration::from_secs(5),
                    ..quick()
                },
                None,
            );
            tokio::spawn(w.activity("piégée", None).run(async move {
                tokio::time::sleep(Duration::from_millis(230)).await;
                while !released.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }));
            w
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        let found = loop {
            let m = w.shared.failure.borrow().clone();
            if m.is_some() || Instant::now() > deadline {
                break m;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        release.store(true, Ordering::SeqCst);
        let found = found.expect("nothing noticed");
        assert!(found.starts_with("piégée : tâche figée"), "{found}");
    }
}
