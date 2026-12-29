//! Bounded FIFO transfer queue, concurrency caps, token-bucket rate limiter,
//! and throttled progress snapshot helper.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::framing::{TransferError, CHUNK_SIZE};

pub const MAX_QUEUE_DEPTH: usize = 32;
pub const MAX_ACTIVE_UPLOADS: usize = 1;
pub const MAX_ACTIVE_DOWNLOADS: usize = 1;
pub const MAX_RETAINED_ITEMS: usize = 64;

/// Minimum interval between progress notifications (`<= 8` snapshots/second).
pub const MIN_PROGRESS_INTERVAL: Duration = Duration::from_millis(125);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Active,
    Verifying,
    Paused,
    NeedsReselect,
    Completed,
    Failed,
    Cancelled,
}

impl TransferState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TransferState::Completed | TransferState::Failed | TransferState::Cancelled
        )
    }

    pub fn is_running(self) -> bool {
        matches!(self, TransferState::Active | TransferState::Verifying)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlAction {
    Pause,
    Resume,
    Cancel,
    Retry,
}

impl ControlAction {
    pub fn parse(raw: &str) -> Result<Self, TransferError> {
        match raw {
            "pause" => Ok(ControlAction::Pause),
            "resume" => Ok(ControlAction::Resume),
            "cancel" => Ok(ControlAction::Cancel),
            "retry" => Ok(ControlAction::Retry),
            _ => Err(TransferError::InvalidInput("invalid_control_action")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RateLimitPreset {
    #[default]
    #[serde(rename = "unlimited")]
    Unlimited,
    #[serde(rename = "256k")]
    Kbps256,
    #[serde(rename = "1m")]
    Mbps1,
    #[serde(rename = "4m")]
    Mbps4,
    #[serde(rename = "10m")]
    Mbps10,
}

impl RateLimitPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            RateLimitPreset::Unlimited => "unlimited",
            RateLimitPreset::Kbps256 => "256k",
            RateLimitPreset::Mbps1 => "1m",
            RateLimitPreset::Mbps4 => "4m",
            RateLimitPreset::Mbps10 => "10m",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TransferError> {
        match raw {
            "unlimited" => Ok(RateLimitPreset::Unlimited),
            "256k" => Ok(RateLimitPreset::Kbps256),
            "1m" => Ok(RateLimitPreset::Mbps1),
            "4m" => Ok(RateLimitPreset::Mbps4),
            "10m" => Ok(RateLimitPreset::Mbps10),
            _ => Err(TransferError::InvalidInput("invalid_rate_limit_preset")),
        }
    }

    /// Bytes per second (`None` when unlimited).
    pub fn bytes_per_second(self) -> Option<u64> {
        match self {
            RateLimitPreset::Unlimited => None,
            RateLimitPreset::Kbps256 => Some(256 * 1024),
            RateLimitPreset::Mbps1 => Some(1024 * 1024),
            RateLimitPreset::Mbps4 => Some(4 * 1024 * 1024),
            RateLimitPreset::Mbps10 => Some(10 * 1024 * 1024),
        }
    }
}

#[derive(Debug)]
struct BucketState {
    preset: RateLimitPreset,
    tokens: f64,
    capacity: f64,
    last_refill: Instant,
}

/// Dynamic token-bucket rate limiter. Safe to update preset mid-transfer.
#[derive(Debug, Clone)]
pub struct TokenBucketLimiter {
    inner: Arc<Mutex<BucketState>>,
}

impl TokenBucketLimiter {
    pub fn new(preset: RateLimitPreset) -> Self {
        Self::new_at(preset, Instant::now())
    }

    pub fn new_at(preset: RateLimitPreset, now: Instant) -> Self {
        let capacity = preset
            .bytes_per_second()
            .map(|r| r.max(CHUNK_SIZE as u64) as f64)
            .unwrap_or(0.0);
        TokenBucketLimiter {
            inner: Arc::new(Mutex::new(BucketState {
                preset,
                tokens: capacity,
                capacity,
                last_refill: now,
            })),
        }
    }

    pub fn preset(&self) -> RateLimitPreset {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).preset
    }

    pub fn set_preset(&self, preset: RateLimitPreset) {
        self.set_preset_at(preset, Instant::now());
    }

    pub fn set_preset_at(&self, preset: RateLimitPreset, now: Instant) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let old_rate = st.preset.bytes_per_second();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        if let Some(rate) = old_rate {
            st.tokens = (st.tokens + elapsed * rate as f64).min(st.capacity);
        }
        st.last_refill = now;
        st.preset = preset;
        st.capacity = preset
            .bytes_per_second()
            .map(|r| r.max(CHUNK_SIZE as u64) as f64)
            .unwrap_or(0.0);
        st.tokens = st.tokens.min(st.capacity);
    }

    /// Refill and either consume `bytes` (returning `Duration::ZERO`) or return the
    /// duration to wait before enough tokens accumulate without consuming yet.
    pub fn acquire_delay_at(&self, bytes: usize, now: Instant) -> Duration {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(rate) = st.preset.bytes_per_second() else {
            st.last_refill = now;
            return Duration::ZERO;
        };
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            st.tokens = (st.tokens + elapsed * rate as f64).min(st.capacity);
            st.last_refill = now;
        }
        let need = bytes.min(CHUNK_SIZE) as f64;
        if st.tokens >= need {
            st.tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - st.tokens;
            Duration::from_secs_f64((deficit / rate as f64).max(0.0))
        }
    }

    /// Wait until `bytes` tokens are available, polling `check_signal` at least every 50 ms
    /// so pause/cancel and dynamic preset changes take effect promptly.
    pub async fn acquire<F>(&self, bytes: usize, mut check_signal: F) -> Result<(), TransferError>
    where
        F: FnMut() -> Result<(), TransferError>,
    {
        if bytes == 0 {
            return check_signal();
        }
        loop {
            check_signal()?;
            let wait = self.acquire_delay_at(bytes, Instant::now());
            if wait.is_zero() {
                return Ok(());
            }
            tokio::time::sleep(wait.min(Duration::from_millis(50))).await;
        }
    }
}

/// Enforces `<= 8` progress snapshots per second, always emitting forced state transitions.
#[derive(Debug, Clone)]
pub struct ProgressThrottle {
    interval: Duration,
    last_emit: Option<Instant>,
}

impl Default for ProgressThrottle {
    fn default() -> Self {
        Self::new(MIN_PROGRESS_INTERVAL)
    }
}

impl ProgressThrottle {
    pub fn new(interval: Duration) -> Self {
        ProgressThrottle {
            interval,
            last_emit: None,
        }
    }

    pub fn should_emit(&mut self, now: Instant, force: bool) -> bool {
        if force {
            self.last_emit = Some(now);
            return true;
        }
        match self.last_emit {
            None => {
                self.last_emit = Some(now);
                true
            }
            Some(prev) if now.saturating_duration_since(prev) >= self.interval => {
                self.last_emit = Some(now);
                true
            }
            Some(_) => false,
        }
    }
}

/// Non-sensitive transfer item view serialized across IPC and progress events.
/// Never contains full OS paths, tokens, or credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferItemView {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub state: TransferState,
    pub display_name: String,
    pub peer_id: String,
    pub local_root_id: String,
    pub bytes_transferred: i64,
    pub total_bytes: i64,
    pub rate_limit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
struct QueueEntry {
    view: TransferItemView,
    limiter: TokenBucketLimiter,
    throttle: ProgressThrottle,
}

/// Bounded FIFO transfer queue enforcing at most `MAX_QUEUE_DEPTH` (32) pending/active
/// transfers, `<= 1` active upload, and `<= 1` active download.
#[derive(Debug, Default)]
pub struct TransferQueue {
    entries: Vec<QueueEntry>,
}

impl TransferQueue {
    pub fn new() -> Self {
        TransferQueue {
            entries: Vec::new(),
        }
    }

    pub fn non_terminal_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.view.state.is_terminal())
            .count()
    }

    pub fn active_count(&self, direction: TransferDirection) -> usize {
        self.entries
            .iter()
            .filter(|e| e.view.direction == direction && e.view.state.is_running())
            .count()
    }

    fn cap_for(direction: TransferDirection) -> usize {
        match direction {
            TransferDirection::Upload => MAX_ACTIVE_UPLOADS,
            TransferDirection::Download => MAX_ACTIVE_DOWNLOADS,
        }
    }

    pub fn enqueue(
        &mut self,
        transfer_id: String,
        direction: TransferDirection,
        display_name: String,
        peer_id: String,
        local_root_id: String,
        total_bytes: i64,
        preset: RateLimitPreset,
        journal_id: Option<String>,
        now_s: i64,
    ) -> Result<(TransferItemView, TokenBucketLimiter), TransferError> {
        if self.non_terminal_count() >= MAX_QUEUE_DEPTH {
            return Err(TransferError::QueueFull);
        }
        if self.entries.iter().any(|e| e.view.transfer_id == transfer_id) {
            return Err(TransferError::InvalidInput("duplicate_transfer_id"));
        }
        self.evict_old_terminal();
        let limiter = TokenBucketLimiter::new(preset);
        let view = TransferItemView {
            transfer_id,
            direction,
            state: TransferState::Queued,
            display_name,
            peer_id,
            local_root_id,
            bytes_transferred: 0,
            total_bytes: total_bytes.max(0),
            rate_limit: preset.as_str().to_string(),
            rate_bps: preset.bytes_per_second(),
            journal_id,
            error_code: None,
            reason: None,
            updated_at: now_s,
        };
        self.entries.push(QueueEntry {
            view: view.clone(),
            limiter: limiter.clone(),
            throttle: ProgressThrottle::default(),
        });
        Ok((view, limiter))
    }

    fn evict_old_terminal(&mut self) {
        while self.entries.len() >= MAX_RETAINED_ITEMS {
            if let Some(pos) = self.entries.iter().position(|e| e.view.state.is_terminal()) {
                self.entries.remove(pos);
            } else {
                break;
            }
        }
    }

    /// Promote the oldest FIFO queued item whose direction has capacity.
    pub fn next_dispatchable(&mut self, now_s: i64) -> Option<TransferItemView> {
        let upload_active = self.active_count(TransferDirection::Upload);
        let download_active = self.active_count(TransferDirection::Download);
        for entry in &mut self.entries {
            if entry.view.state != TransferState::Queued {
                continue;
            }
            let can_run = match entry.view.direction {
                TransferDirection::Upload => upload_active < Self::cap_for(TransferDirection::Upload),
                TransferDirection::Download => {
                    download_active < Self::cap_for(TransferDirection::Download)
                }
            };
            if can_run {
                entry.view.state = TransferState::Active;
                entry.view.error_code = None;
                entry.view.reason = None;
                entry.view.updated_at = now_s;
                return Some(entry.view.clone());
            }
        }
        None
    }

    pub fn control(
        &mut self,
        transfer_id: &str,
        action: ControlAction,
        now_s: i64,
    ) -> Result<TransferItemView, TransferError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.view.transfer_id == transfer_id)
            .ok_or(TransferError::NotFound)?;
        let current = entry.view.state;
        // Verifying is entered under the queue lock just before the final
        // upload signal check. After that, the host alone knows the outcome.
        if (current == TransferState::Verifying && entry.view.direction == TransferDirection::Upload)
            || entry.view.error_code.as_deref() == Some(TransferError::UploadUnconfirmed.code())
        {
            return Err(TransferError::InvalidState);
        }
        let next = match (current, action) {
            (TransferState::Queued | TransferState::Active, ControlAction::Pause) => {
                TransferState::Paused
            }
            (
                TransferState::Paused | TransferState::NeedsReselect,
                ControlAction::Resume,
            ) => TransferState::Queued,
            (
                TransferState::Queued
                | TransferState::Active
                | TransferState::Verifying
                | TransferState::Paused
                | TransferState::NeedsReselect
                | TransferState::Failed,
                ControlAction::Cancel,
            ) => TransferState::Cancelled,
            (TransferState::Failed, ControlAction::Retry) => TransferState::Queued,
            _ => return Err(TransferError::InvalidState),
        };
        entry.view.state = next;
        entry.view.updated_at = now_s;
        if next == TransferState::Queued {
            entry.view.error_code = None;
            entry.view.reason = None;
        }
        Ok(entry.view.clone())
    }

    pub fn set_rate_limit(
        &mut self,
        transfer_id: &str,
        preset: RateLimitPreset,
        now_s: i64,
    ) -> Result<TransferItemView, TransferError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.view.transfer_id == transfer_id)
            .ok_or(TransferError::NotFound)?;
        entry.limiter.set_preset(preset);
        entry.view.rate_limit = preset.as_str().to_string();
        entry.view.rate_bps = preset.bytes_per_second();
        entry.view.updated_at = now_s;
        Ok(entry.view.clone())
    }

    /// Update byte progress. Returns `Some(view)` when the throttled snapshot should be emitted.
    pub fn update_progress(
        &mut self,
        transfer_id: &str,
        bytes_transferred: i64,
        total_bytes: i64,
        state: Option<TransferState>,
        journal_id: Option<&str>,
        now: Instant,
        now_s: i64,
    ) -> Option<TransferItemView> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.view.transfer_id == transfer_id)?;
        // A pause/cancel during the last write must win over late progress.
        if !entry.view.state.is_running() {
            return None;
        }
        let state_changed = state.is_some_and(|s| s != entry.view.state);
        if let Some(s) = state {
            entry.view.state = s;
        }
        if let Some(jid) = journal_id {
            entry.view.journal_id = Some(jid.to_string());
        }
        entry.view.bytes_transferred = bytes_transferred.max(0);
        if total_bytes >= 0 {
            entry.view.total_bytes = total_bytes;
        }
        entry.view.updated_at = now_s;
        let force = state_changed || state.is_some_and(TransferState::is_terminal);
        if entry.throttle.should_emit(now, force) {
            Some(entry.view.clone())
        } else {
            None
        }
    }

    pub fn set_error(
        &mut self,
        transfer_id: &str,
        state: TransferState,
        err: &TransferError,
        now_s: i64,
    ) -> Option<TransferItemView> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.view.transfer_id == transfer_id)?;
        entry.view.state = state;
        entry.view.error_code = Some(err.code().to_string());
        entry.view.reason = Some(err.reason().to_string());
        entry.view.updated_at = now_s;
        Some(entry.view.clone())
    }

    pub fn mark_completed(
        &mut self,
        transfer_id: &str,
        bytes_transferred: i64,
        now_s: i64,
    ) -> Option<TransferItemView> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.view.transfer_id == transfer_id)?;
        entry.view.state = TransferState::Completed;
        entry.view.bytes_transferred = bytes_transferred.max(0);
        entry.view.total_bytes = entry.view.total_bytes.max(bytes_transferred);
        entry.view.error_code = None;
        entry.view.reason = None;
        entry.view.updated_at = now_s;
        Some(entry.view.clone())
    }

    pub fn get(&self, transfer_id: &str) -> Option<TransferItemView> {
        self.entries
            .iter()
            .find(|e| e.view.transfer_id == transfer_id)
            .map(|e| e.view.clone())
    }

    pub fn limiter(&self, transfer_id: &str) -> Option<TokenBucketLimiter> {
        self.entries
            .iter()
            .find(|e| e.view.transfer_id == transfer_id)
            .map(|e| e.limiter.clone())
    }

    pub fn list(&self) -> Vec<TransferItemView> {
        self.entries.iter().map(|e| e.view.clone()).collect()
    }
}
