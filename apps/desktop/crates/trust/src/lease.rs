//! Monotonic authorization lease (G2-04, G3-07, `04` §5.6, ADR-0011).
//!
//! `fetch_start` is recorded on a suspend-inclusive monotonic clock before the host-policy
//! request is sent. The lease deadline is `fetch_start + (expires_at - issued_at)` using
//! the **signed duration** (default 120 s, max 300 s). Wall-clock time, receipt time, clock
//! skew, delayed responses, backward steps, and failed refreshes never extend the lease.
//! If the deadline has passed (including because the machine was suspended), all OwnMesh
//! SSH channels/relays are closed via the `on_expire` callback before any further I/O.
//!
//! Clocks:
//! * Windows: `GetTickCount64` (suspend-inclusive 64-bit monotonic tick count).
//! * Linux: `clock_gettime(CLOCK_BOOTTIME)` (suspend-inclusive).
//! * Other platforms: `Instant` based fallback flagged `suspend_inclusive() == false`;
//!   callers on those platforms must close all channels on resume and refresh before I/O.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::error::TrustError;

pub const LEASE_TTL_DEFAULT_S: i64 = 120;
pub const LEASE_TTL_MAX_S: i64 = 300;

/// Suspend-inclusive elapsed monotonic clock in milliseconds.
pub trait MonotonicClock: Send + Sync {
    fn now_ms(&self) -> u64;
    /// Whether the clock keeps advancing across sleep/hibernation.
    fn suspend_inclusive(&self) -> bool {
        true
    }
    fn name(&self) -> &'static str;
}

/// Platform monotonic clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemMonotonicClock;

impl MonotonicClock for SystemMonotonicClock {
    #[cfg(windows)]
    fn now_ms(&self) -> u64 {
        // GetTickCount64 includes time spent in sleep/hibernation and is 64-bit.
        // QueryUnbiasedInterruptTime is explicitly rejected (G3-07).
        unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
    }

    #[cfg(target_os = "linux")]
    fn now_ms(&self) -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_BOOTTIME includes time suspended.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if rc == 0 {
            (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000)
        } else {
            // Switching clock epochs could extend an existing authorization.
            // Force expiry and reject any fetch started on this failed sample.
            u64::MAX
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    fn now_ms(&self) -> u64 {
        fallback_instant_ms()
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    fn suspend_inclusive(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        #[cfg(windows)]
        {
            "GetTickCount64"
        }
        #[cfg(target_os = "linux")]
        {
            "CLOCK_BOOTTIME"
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            "std::time::Instant (non-suspend-inclusive fallback)"
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn fallback_instant_ms() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// Deterministic test clock; advances only when the test says so (models suspend by
/// jumping forward by an arbitrary amount).
#[derive(Debug, Default)]
pub struct ManualClock {
    ms: AtomicU64,
    suspend_inclusive: bool,
}

impl ManualClock {
    pub fn new(ms: u64) -> Self {
        Self::with_suspend_inclusive(ms, true)
    }
    pub fn with_suspend_inclusive(ms: u64, suspend_inclusive: bool) -> Self {
        ManualClock {
            ms: AtomicU64::new(ms),
            suspend_inclusive,
        }
    }
    pub fn advance(&self, delta_ms: u64) {
        self.ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
    pub fn set(&self, ms: u64) {
        self.ms.store(ms, Ordering::SeqCst);
    }
    pub fn get(&self) -> u64 {
        self.ms.load(Ordering::SeqCst)
    }
}

impl MonotonicClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.ms.load(Ordering::SeqCst)
    }
    fn suspend_inclusive(&self) -> bool {
        self.suspend_inclusive
    }
    fn name(&self) -> &'static str {
        "manual-test-clock"
    }
}

/// Callbacks invoked synchronously by the lease tracker. `on_expire` must close all OwnMesh
/// SSH channels/relays immediately; `on_policy_change(old, new)` must re-check every active
/// channel/relay against the new verified policy and close affected ones.
#[derive(Clone, Default)]
pub struct LeaseCallbacks {
    pub on_expire: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_policy_change: Option<Arc<dyn Fn(u64, u64) + Send + Sync>>,
}

impl std::fmt::Debug for LeaseCallbacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseCallbacks")
            .field("on_expire", &self.on_expire.is_some())
            .field("on_policy_change", &self.on_policy_change.is_some())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeasePhase {
    Idle,
    Active,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseStatus {
    pub phase: LeasePhase,
    pub deadline_ms: Option<u64>,
    pub signed_duration_s: Option<i64>,
    pub policy_revision: Option<u64>,
    /// Remaining monotonic milliseconds (0 when expired/idle).
    pub remaining_ms: u64,
}

/// Monotonic lease state machine. Holds no grants or persistence; everything here is
/// memory-only and must be re-established after any restart by a fresh nonce-bearing fetch.
pub struct LeaseTracker {
    clock: Arc<dyn MonotonicClock>,
    ttl_max_s: i64,
    callbacks: LeaseCallbacks,
    phase: LeasePhase,
    deadline_ms: Option<u64>,
    signed_duration_s: Option<i64>,
    policy_revision: Option<u64>,
    last_applied_revision: Option<u64>,
    expire_notified: bool,
    expire_count: u64,
}

impl std::fmt::Debug for LeaseTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseTracker")
            .field("clock", &self.clock.name())
            .field("suspend_inclusive", &self.clock.suspend_inclusive())
            .field("phase", &self.phase)
            .field("deadline_ms", &self.deadline_ms)
            .field("signed_duration_s", &self.signed_duration_s)
            .field("policy_revision", &self.policy_revision)
            .field("expire_count", &self.expire_count)
            .finish()
    }
}

impl LeaseTracker {
    pub fn new(clock: Arc<dyn MonotonicClock>, callbacks: LeaseCallbacks) -> Self {
        LeaseTracker {
            clock,
            ttl_max_s: LEASE_TTL_MAX_S,
            callbacks,
            phase: LeasePhase::Idle,
            deadline_ms: None,
            signed_duration_s: None,
            policy_revision: None,
            last_applied_revision: None,
            expire_notified: false,
            expire_count: 0,
        }
    }

    /// Configure the host's `host_policy_ttl_s` ceiling, which must itself be `<= 300`.
    pub fn with_ttl_max_s(mut self, ttl_max_s: i64) -> Result<Self, TrustError> {
        if ttl_max_s <= 0 || ttl_max_s > LEASE_TTL_MAX_S {
            return Err(TrustError::PolicyDurationInvalid { seconds: ttl_max_s });
        }
        self.ttl_max_s = ttl_max_s;
        Ok(self)
    }

    pub fn ttl_max_s(&self) -> i64 {
        self.ttl_max_s
    }

    pub fn clock(&self) -> &Arc<dyn MonotonicClock> {
        &self.clock
    }

    /// Record `fetch_start = monotonic_elapsed_clock()` **before** sending the request.
    pub fn begin_fetch(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Install a lease from a freshly verified host-policy response. `fetch_start_ms` is
    /// the value returned by `begin_fetch()` before the request was sent; `signed_duration_s`
    /// is `expires_at - issued_at` from the signed payload; `policy_revision` is the signed
    /// revision.
    ///
    /// Returns `LeaseExpired` (and fires `on_expire`) if the response arrived too late for
    /// `fetch_start + duration` to still be in the future.
    pub fn install_lease(
        &mut self,
        fetch_start_ms: u64,
        signed_duration_s: i64,
        policy_revision: u64,
    ) -> Result<LeaseStatus, TrustError> {
        if signed_duration_s <= 0 || signed_duration_s > self.ttl_max_s {
            return Err(TrustError::PolicyDurationInvalid {
                seconds: signed_duration_s,
            });
        }
        if let Some(last) = self.last_applied_revision {
            if policy_revision < last {
                return Err(TrustError::PolicyRevisionRollback {
                    got: policy_revision,
                    highest: last,
                });
            }
        }
        let duration_ms = (signed_duration_s as u64).saturating_mul(1000);
        let deadline_ms = fetch_start_ms.saturating_add(duration_ms);
        let now = self.clock.now_ms();
        if now < fetch_start_ms || now >= deadline_ms {
            // Even a validly signed response cannot authorize after the lease window from
            // the recorded fetch start has elapsed (delayed response/suspend).
            self.deadline_ms = Some(deadline_ms);
            self.signed_duration_s = Some(signed_duration_s);
            self.mark_expired();
            return Err(TrustError::LeaseExpired);
        }
        // A revision change triggers an immediate per-channel grant re-check. Renewal with
        // the same revision does not rewrite pins or fire this callback.
        if let Some(prev) = self.last_applied_revision {
            if prev != policy_revision {
                if let Some(cb) = &self.callbacks.on_policy_change {
                    cb(prev, policy_revision);
                }
            }
        }
        self.phase = LeasePhase::Active;
        self.deadline_ms = Some(deadline_ms);
        self.signed_duration_s = Some(signed_duration_s);
        self.policy_revision = Some(policy_revision);
        self.last_applied_revision = Some(policy_revision);
        self.expire_notified = false;
        Ok(LeaseStatus {
            phase: self.phase,
            deadline_ms: Some(deadline_ms),
            signed_duration_s: Some(signed_duration_s),
            policy_revision: Some(policy_revision),
            remaining_ms: deadline_ms - now,
        })
    }

    /// Evaluate the monotonic deadline; if expired, fire `on_expire` (once) and fail closed.
    /// Must be called before authorizing any new SSH authentication, channel, or relay I/O,
    /// after resume from suspend, on clock-step detection, and after failed refreshes.
    pub fn ensure_valid(&mut self) -> Result<u64, TrustError> {
        match self.phase {
            LeasePhase::Idle => Err(TrustError::LeaseNotStarted),
            LeasePhase::Expired => Err(TrustError::LeaseExpired),
            LeasePhase::Active => {
                let now = self.clock.now_ms();
                let deadline = self.deadline_ms.unwrap_or(0);
                if now >= deadline {
                    self.mark_expired();
                    Err(TrustError::LeaseExpired)
                } else {
                    Ok(deadline - now)
                }
            }
        }
    }

    /// Convenience predicate: true only while a verified lease is active and unexpired.
    pub fn is_valid(&mut self) -> bool {
        self.ensure_valid().is_ok()
    }

    /// Resume-from-suspend / clock-step hook: immediately evaluate the deadline. There is
    /// no other action needed for suspend-inclusive clocks; on platforms whose clock is not
    /// suspend-inclusive all active authorization is closed and a fresh verified fetch is
    /// required before accepting I/O.
    pub fn on_resume(&mut self) -> Result<u64, TrustError> {
        if self.phase == LeasePhase::Active && !self.clock.suspend_inclusive() {
            self.mark_expired();
            return Err(TrustError::LeaseExpired);
        }
        self.ensure_valid()
    }

    /// A failed refresh never extends the lease; the last valid lease remains authoritative
    /// only until its monotonic deadline. Returns remaining ms or `LeaseExpired`
    /// (firing `on_expire`).
    pub fn on_refresh_failed(&mut self) -> Result<u64, TrustError> {
        self.ensure_valid()
    }

    /// Force-close (revocation, session end, policy change to empty grants).
    pub fn close(&mut self) {
        self.mark_expired();
    }

    fn mark_expired(&mut self) {
        self.phase = LeasePhase::Expired;
        if !self.expire_notified {
            self.expire_notified = true;
            self.expire_count = self.expire_count.saturating_add(1);
            if let Some(cb) = &self.callbacks.on_expire {
                cb();
            }
        }
    }

    pub fn phase(&self) -> LeasePhase {
        self.phase
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.deadline_ms
    }

    pub fn signed_duration_s(&self) -> Option<i64> {
        self.signed_duration_s
    }

    pub fn policy_revision(&self) -> Option<u64> {
        self.policy_revision
    }

    pub fn last_applied_revision(&self) -> Option<u64> {
        self.last_applied_revision
    }

    /// Number of times `on_expire` fired (diagnostics/tests).
    pub fn expire_count(&self) -> u64 {
        self.expire_count
    }
}

/// Compute the lease deadline from a recorded fetch start and signed duration.
pub fn lease_deadline_ms(fetch_start_ms: u64, signed_duration_s: i64) -> Result<u64, TrustError> {
    if signed_duration_s <= 0 || signed_duration_s > LEASE_TTL_MAX_S {
        return Err(TrustError::PolicyDurationInvalid {
            seconds: signed_duration_s,
        });
    }
    Ok(fetch_start_ms.saturating_add((signed_duration_s as u64).saturating_mul(1000)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn tracker(clock: &Arc<ManualClock>) -> (LeaseTracker, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<(u64, u64)>>>) {
        let expired = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(AtomicUsize::new(0));
        let changes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let e = expired.clone();
        let c = changed.clone();
        let ch = changes.clone();
        let cb = LeaseCallbacks {
            on_expire: Some(Arc::new(move || {
                e.fetch_add(1, Ordering::SeqCst);
            })),
            on_policy_change: Some(Arc::new(move |old, new| {
                c.fetch_add(1, Ordering::SeqCst);
                ch.lock().unwrap().push((old, new));
            })),
        };
        (
            LeaseTracker::new(clock.clone() as Arc<dyn MonotonicClock>, cb),
            expired,
            changed,
            changes,
        )
    }

    #[test]
    fn deadline_is_fetch_start_plus_signed_duration() {
        let clock = Arc::new(ManualClock::new(10_000));
        let (mut t, expired, _, _) = tracker(&clock);
        let fetch_start = t.begin_fetch();
        clock.advance(500);
        let status = t.install_lease(fetch_start, 120, 5).unwrap();
        assert_eq!(status.deadline_ms, Some(130_000));
        assert_eq!(status.remaining_ms, 120_000 - 500);
        assert_eq!(t.ensure_valid().unwrap(), 120_000 - 500);
        clock.advance(119_499);
        assert_eq!(t.ensure_valid().unwrap(), 1);
        clock.advance(1);
        assert_eq!(t.ensure_valid(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        // Callback does not fire twice.
        assert_eq!(t.ensure_valid(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn duration_must_be_positive_and_at_most_ttl_and_300() {
        let clock = Arc::new(ManualClock::new(0));
        let (mut t, expired, _, _) = tracker(&clock);
        assert!(matches!(
            t.install_lease(0, 0, 1),
            Err(TrustError::PolicyDurationInvalid { seconds: 0 })
        ));
        assert!(matches!(
            t.install_lease(0, 301, 1),
            Err(TrustError::PolicyDurationInvalid { seconds: 301 })
        ));
        let clock2 = Arc::new(ManualClock::new(0));
        let (mut t2, _, _, _) = tracker(&clock2);
        t2 = t2.with_ttl_max_s(60).unwrap();
        assert!(matches!(
            t2.install_lease(0, 61, 1),
            Err(TrustError::PolicyDurationInvalid { seconds: 61 })
        ));
        assert!(t2.with_ttl_max_s(301).is_err());
        assert_eq!(expired.load(Ordering::SeqCst), 0);
        assert_eq!(t.install_lease(0, 300, 1).unwrap().deadline_ms, Some(300_000));
    }

    #[test]
    fn failed_clock_read_cannot_extend_or_install_a_lease() {
        let clock = Arc::new(ManualClock::new(100));
        let (mut t, _, _, _) = tracker(&clock);
        let start = t.begin_fetch();
        clock.set(u64::MAX);
        assert!(t.install_lease(start, 120, 1).is_err());
        let failed_start = t.begin_fetch();
        clock.set(101);
        assert!(t.install_lease(failed_start, 120, 2).is_err());
    }

    #[test]
    fn delayed_response_never_extends_from_receipt() {
        let clock = Arc::new(ManualClock::new(1_000));
        let (mut t, expired, _, _) = tracker(&clock);
        let fetch_start = t.begin_fetch();
        // Response arrives 100 s later with a 120 s signed duration.
        clock.advance(100_000);
        let status = t.install_lease(fetch_start, 120, 5).unwrap();
        assert_eq!(status.deadline_ms, Some(121_000));
        assert_eq!(status.remaining_ms, 20_000);
        // Deadline is fetch_start + duration, not receipt + duration.
        clock.advance(20_000);
        assert_eq!(t.ensure_valid(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);

        // A response arriving after the window has already elapsed is unusable.
        let clock2 = Arc::new(ManualClock::new(1_000));
        let (mut t2, expired2, _, _) = tracker(&clock2);
        let fs = t2.begin_fetch();
        clock2.advance(120_000);
        assert_eq!(t2.install_lease(fs, 120, 5), Err(TrustError::LeaseExpired));
        assert_eq!(expired2.load(Ordering::SeqCst), 1);
        assert_eq!(t2.phase(), LeasePhase::Expired);
    }

    #[test]
    fn suspend_past_expiry_closes_and_fires_once() {
        let clock = Arc::new(ManualClock::new(50_000));
        let (mut t, expired, _, _) = tracker(&clock);
        let fs = t.begin_fetch();
        t.install_lease(fs, 120, 7).unwrap();
        assert!(t.is_valid());
        // Machine sleeps for one hour: monotonic clock jumps forward.
        clock.advance(3_600_000);
        assert_eq!(t.on_resume(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        assert_eq!(t.phase(), LeasePhase::Expired);
        assert!(!t.is_valid());
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        // No stale grants after wake: a new fetch starts a new deadline from the new fetch_start.
        let fs2 = t.begin_fetch();
        let status = t.install_lease(fs2, 120, 7).unwrap();
        assert_eq!(status.deadline_ms, Some(clock.get() + 120_000));
    }

    #[test]
    fn suspend_inclusive_resume_only_evaluates_the_deadline() {
        let clock = Arc::new(ManualClock::new(50_000));
        let (mut t, expired, _, _) = tracker(&clock);
        let fs = t.begin_fetch();
        t.install_lease(fs, 120, 7).unwrap();
        clock.advance(1_000);
        assert_eq!(t.on_resume().unwrap(), 119_000);
        assert_eq!(t.phase(), LeasePhase::Active);
        assert_eq!(expired.load(Ordering::SeqCst), 0);
        clock.advance(119_000);
        assert_eq!(t.on_resume(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        assert_eq!(t.phase(), LeasePhase::Expired);
        // A second resume hook does not fire the expiry callback again.
        assert_eq!(t.on_resume(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn non_suspend_inclusive_resume_closes_before_deadline_and_requires_refresh() {
        let clock = Arc::new(ManualClock::with_suspend_inclusive(50_000, false));
        let (mut t, expired, _, _) = tracker(&clock);
        let fs = t.begin_fetch();
        t.install_lease(fs, 120, 7).unwrap();
        assert!(t.is_valid());
        // The clock excludes suspend time, so even a one-second advance must
        // still close on resume because wall time may have advanced externally.
        clock.advance(1_000);
        assert_eq!(t.on_resume(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        assert_eq!(t.phase(), LeasePhase::Expired);
        assert!(!t.is_valid());
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        // No stale authorization survives: a new verified fetch/lease is
        // required and starts a fresh deadline.
        let fs2 = t.begin_fetch();
        let status = t.install_lease(fs2, 120, 7).unwrap();
        assert_eq!(status.deadline_ms, Some(clock.get() + 120_000));
        assert_eq!(status.remaining_ms, 120_000);
        assert!(t.is_valid());
        // Another resume closes the new lease again under the fallback rule.
        assert_eq!(t.on_resume(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn failed_refresh_does_not_extend_or_shrink_lease() {
        let clock = Arc::new(ManualClock::new(0));
        let (mut t, expired, _, _) = tracker(&clock);
        let fs = t.begin_fetch();
        t.install_lease(fs, 120, 5).unwrap();
        clock.advance(90_000);
        assert_eq!(t.on_refresh_failed().unwrap(), 30_000);
        clock.advance(29_999);
        assert_eq!(t.on_refresh_failed().unwrap(), 1);
        clock.advance(1);
        assert_eq!(t.on_refresh_failed(), Err(TrustError::LeaseExpired));
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        assert_eq!(t.deadline_ms(), Some(120_000));
        // Failed refresh while idle/expired does not resurrect the lease.
        assert_eq!(t.on_refresh_failed(), Err(TrustError::LeaseExpired));
    }

    #[test]
    fn backward_and_forward_wall_clock_steps_are_ignored() {
        // The tracker has no wall-clock input at all: deadlines depend only on the monotonic
        // clock. Simulate a wall clock stepping backwards by moving the manual monotonic
        // clock backwards is illegal; instead assert wall-clock-like offsets are absent from
        // the API by checking that only fetch_start/duration/revision determine the deadline.
        let clock = Arc::new(ManualClock::new(1_000_000));
        let (mut t, _, _, _) = tracker(&clock);
        let a = t.begin_fetch();
        let st = t.install_lease(a, 120, 1).unwrap();
        assert_eq!(st.deadline_ms, Some(1_120_000));
        clock.advance(60_000);
        // A monotonic clock that jumps forward (e.g. resume) still expires at the original
        // deadline; there is no absolute wall-clock timestamp involved.
        clock.set(5_000_000);
        assert_eq!(t.ensure_valid(), Err(TrustError::LeaseExpired));
    }

    #[test]
    fn fresh_fetch_starts_new_deadline_and_policy_revision_change_fires_callback() {
        let clock = Arc::new(ManualClock::new(0));
        let (mut t, _, changed, changes) = tracker(&clock);
        let fs = t.begin_fetch();
        t.install_lease(fs, 120, 5).unwrap();
        clock.advance(15_000);
        // Refresh with same revision: new deadline, no policy-change callback.
        let fs2 = t.begin_fetch();
        let st = t.install_lease(fs2, 120, 5).unwrap();
        assert_eq!(st.deadline_ms, Some(135_000));
        assert_eq!(changed.load(Ordering::SeqCst), 0);
        // Same revision renewal never fires policy-change.
        assert_eq!(t.last_applied_revision(), Some(5));
        // Revision change fires callback once and is applied.
        clock.advance(15_000);
        let fs3 = t.begin_fetch();
        t.install_lease(fs3, 300, 6).unwrap();
        assert_eq!(changed.load(Ordering::SeqCst), 1);
        assert_eq!(*changes.lock().unwrap(), vec![(5, 6)]);
        assert_eq!(t.policy_revision(), Some(6));
        // Revision rollback is rejected without touching the active lease/callback.
        clock.advance(1_000);
        assert_eq!(
            t.install_lease(clock.get(), 120, 5),
            Err(TrustError::PolicyRevisionRollback { got: 5, highest: 6 })
        );
        assert_eq!(changed.load(Ordering::SeqCst), 1);
        assert!(t.is_valid());
    }

    #[test]
    fn idle_and_force_close() {
        let clock = Arc::new(ManualClock::new(0));
        let (mut t, expired, _, _) = tracker(&clock);
        assert_eq!(t.ensure_valid(), Err(TrustError::LeaseNotStarted));
        t.close();
        assert_eq!(expired.load(Ordering::SeqCst), 1);
        assert_eq!(t.phase(), LeasePhase::Expired);
    }

    #[test]
    fn system_clock_is_monotonic_and_platform_correct() {
        let c = SystemMonotonicClock;
        let a = c.now_ms();
        let b = c.now_ms();
        assert!(b >= a);
        #[cfg(any(windows, target_os = "linux"))]
        {
            assert!(c.suspend_inclusive());
            #[cfg(windows)]
            assert_eq!(c.name(), "GetTickCount64");
            #[cfg(target_os = "linux")]
            assert_eq!(c.name(), "CLOCK_BOOTTIME");
        }
    }

    #[test]
    fn lease_deadline_helper() {
        assert_eq!(lease_deadline_ms(500, 120).unwrap(), 120_500);
        assert!(lease_deadline_ms(500, 0).is_err());
        assert!(lease_deadline_ms(500, 301).is_err());
    }
}
