//! Pure deterministic alert state machine with consecutive-failure debounce,
//! OOM-kill immediate escalation, cooldown suppression, flapping guard, recovery notices,
//! and deadman heartbeat expiry.
//!
//! All per-part history uses fixed-size `RingBuf` storage (`O(1)` memory over 10,000+ ticks).

use crate::RingBuf;
use crate::packet::Level;

pub const PUSH_PART_ID: &str = "uptime:push";
pub const MAX_FLIPS_WINDOW: usize = 32;

/// High-level lifecycle state exposed in watchdog status JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Healthy,
    Degraded,
    Critical,
    Recovered,
}

impl HealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Critical => "critical",
            Self::Recovered => "recovered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertEvent {
    Down,
    Up,
    Reminder,
    Flapping,
    Steady,
    Escalate,
}

impl AlertEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Up => "up",
            Self::Reminder => "reminder",
            Self::Flapping => "flapping",
            Self::Steady => "steady",
            Self::Escalate => "escalate",
        }
    }

    pub fn is_red(self) -> bool {
        !matches!(self, Self::Up | Self::Steady)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StatePolicy {
    pub fails_to_down: u32,
    pub oks_to_up: u32,
    pub cooldown_ms: u64,
    pub flap_flips: usize,
    pub flap_window_ms: u64,
}

impl Default for StatePolicy {
    fn default() -> Self {
        Self { fails_to_down: 1, oks_to_up: 2, cooldown_ms: 1_800_000, flap_flips: 4, flap_window_ms: 1_800_000 }
    }
}

#[derive(Debug, Clone)]
pub struct PartState {
    pub health: HealthState,
    pub up: bool,
    pub level: Level,
    pub since_ms: u64,
    pub fails: u32,
    pub oks: u32,
    pub detail: String,
    pub paged_key: String,
    pub paged_at_ms: u64,
    pub flips: RingBuf<u64, MAX_FLIPS_WINDOW>,
    pub flapping: bool,
}

impl PartState {
    pub fn new(now_ms: u64) -> Self {
        Self {
            health: HealthState::Healthy,
            up: true,
            level: Level::Ok,
            since_ms: now_ms,
            fails: 0,
            oks: 0,
            detail: String::with_capacity(128),
            paged_key: String::with_capacity(96),
            paged_at_ms: 0,
            flips: RingBuf::empty(),
            flapping: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertTransition {
    pub key: String,
    pub event: AlertEvent,
    pub level: Level,
    pub since_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Observation<'a> {
    pub ok: bool,
    pub level: Level,
    pub detail: &'a str,
    pub immediate: bool,
}

/// Applies one probe observation to `state` in place (avoiding steady-state heap churn).
///
/// When `obs.immediate` is true (e.g. cgroup `oom_kill` or `oom` delta > 0), a failing sample
/// bypasses `policy.fails_to_down` debounce and escalates immediately to `Critical`.
pub fn step_part(policy: StatePolicy, state: &mut PartState, id: &str, obs: Observation<'_>, quiet: bool, now_ms: u64) -> Option<AlertTransition> {
    let ok = obs.ok;
    let level = obs.level;
    let detail = obs.detail;
    let immediate = obs.immediate;
    let was_level = state.level;
    state.detail.clear();
    let cap = detail.len().min(300);
    if let Some(slice) = detail.get(..cap) {
        state.detail.push_str(slice);
    } else {
        for ch in detail.chars().take(300) {
            state.detail.push(ch);
        }
    }

    let next_level = if ok {
        Level::Ok
    } else if level == Level::Ok {
        Level::Crit
    } else {
        level
    };
    state.level = next_level;

    if ok {
        state.oks = state.oks.saturating_add(1);
        state.fails = 0;
    } else {
        state.fails = state.fails.saturating_add(1);
        state.oks = 0;
    }

    let mut event: Option<AlertEvent> = None;

    if state.up && !ok && (immediate || state.fails >= policy.fails_to_down) {
        state.up = false;
        state.since_ms = now_ms;
        state.flips.push(now_ms);
        state.health = if next_level == Level::Warn { HealthState::Degraded } else { HealthState::Critical };
        event = Some(AlertEvent::Down);
    } else if !state.up && ok && state.oks >= policy.oks_to_up {
        state.up = true;
        state.since_ms = now_ms;
        state.flips.push(now_ms);
        state.health = HealthState::Recovered;
        if !state.paged_key.is_empty() {
            event = Some(AlertEvent::Up);
        }
    } else if !state.up && !ok && ((was_level == Level::Warn && next_level == Level::Crit) || (immediate && state.health != HealthState::Critical)) {
        state.health = HealthState::Critical;
        event = Some(AlertEvent::Escalate);
    } else if !state.up && !ok && !state.paged_key.is_empty() && now_ms.saturating_sub(state.paged_at_ms) >= policy.cooldown_ms {
        event = Some(AlertEvent::Reminder);
    } else if state.up && ok && state.health == HealthState::Recovered {
        state.health = HealthState::Healthy;
    } else if !state.up && !ok {
        state.health = if next_level == Level::Warn { HealthState::Degraded } else { HealthState::Critical };
    }

    let flap_window = policy.flap_window_ms;
    state.flips.retain(|t| now_ms.saturating_sub(t) < flap_window);
    if !state.flapping && policy.flap_flips > 0 && state.flips.len() >= policy.flap_flips {
        state.flapping = true;
        event = Some(AlertEvent::Flapping);
    } else if state.flapping {
        if state.flips.is_empty() {
            state.flapping = false;
            event = Some(AlertEvent::Steady);
        } else {
            event = None;
        }
    }

    if quiet && id != PUSH_PART_ID {
        event = None;
    }

    let ev = event?;
    let key = match ev {
        AlertEvent::Reminder => format!("{id}:{}:reminder:{now_ms}", state.since_ms),
        _ => format!("{id}:{}:{}", state.since_ms, ev.as_str()),
    };
    match ev {
        AlertEvent::Down | AlertEvent::Reminder | AlertEvent::Flapping | AlertEvent::Escalate => {
            state.paged_key.clear();
            state.paged_key.push_str(&key);
            state.paged_at_ms = now_ms;
        }
        AlertEvent::Up | AlertEvent::Steady => {
            state.paged_key.clear();
        }
    }
    Some(AlertTransition { key, event: ev, level: next_level, since_ms: state.since_ms })
}

/// Deadman heartbeat tracker: alarms when no heartbeat arrives within `max_age_ms`.
#[derive(Debug, Clone, Copy)]
pub struct DeadmanTracker {
    pub last_beat_ms: u64,
    pub max_age_ms: u64,
}

impl DeadmanTracker {
    pub fn new(initial_ms: u64, max_age_ms: u64) -> Self {
        Self { last_beat_ms: initial_ms, max_age_ms }
    }

    pub fn record_beat(&mut self, now_ms: u64) {
        if now_ms >= self.last_beat_ms {
            self.last_beat_ms = now_ms;
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_beat_ms) > self.max_age_ms
    }

    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.last_beat_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounces_failures_suppresses_within_cooldown_and_recovers() {
        let policy = StatePolicy { fails_to_down: 3, oks_to_up: 2, cooldown_ms: 60_000, flap_flips: 10, flap_window_ms: 600_000 };
        let mut st = PartState::new(0);
        let warn = Observation { ok: false, level: Level::Warn, detail: "slow", immediate: false };
        let crit = Observation { ok: false, level: Level::Crit, detail: "down", immediate: false };
        let ok = Observation { ok: true, level: Level::Ok, detail: "ok", immediate: false };
        assert!(step_part(policy, &mut st, "p", warn, false, 1000).is_none());
        assert_eq!(st.health, HealthState::Healthy);
        assert!(step_part(policy, &mut st, "p", warn, false, 2000).is_none());
        let down = step_part(policy, &mut st, "p", warn, false, 3000);
        assert_eq!(down.as_ref().map(|t| t.event), Some(AlertEvent::Down));
        assert_eq!(st.health, HealthState::Degraded);

        // Cooldown suppresses duplicate alert.
        assert!(step_part(policy, &mut st, "p", warn, false, 10_000).is_none());
        // Escalation warn -> crit fires immediately even inside cooldown.
        let esc = step_part(policy, &mut st, "p", crit, false, 11_000);
        assert_eq!(esc.as_ref().map(|t| t.event), Some(AlertEvent::Escalate));
        assert_eq!(st.health, HealthState::Critical);
        // Reminder after cooldown.
        let rem = step_part(policy, &mut st, "p", crit, false, 72_000);
        assert_eq!(rem.as_ref().map(|t| t.event), Some(AlertEvent::Reminder));
        // Recovery requires oks_to_up consecutive successes.
        assert!(step_part(policy, &mut st, "p", ok, false, 73_000).is_none());
        let up = step_part(policy, &mut st, "p", ok, false, 74_000);
        assert_eq!(up.as_ref().map(|t| t.event), Some(AlertEvent::Up));
        assert_eq!(st.health, HealthState::Recovered);
        assert!(step_part(policy, &mut st, "p", ok, false, 75_000).is_none());
        assert_eq!(st.health, HealthState::Healthy);
    }

    #[test]
    fn oom_kill_bypasses_debounce_immediately() {
        let policy = StatePolicy { fails_to_down: 5, oks_to_up: 2, cooldown_ms: 60_000, flap_flips: 10, flap_window_ms: 600_000 };
        let mut st = PartState::new(0);
        let obs = Observation { ok: false, level: Level::Crit, detail: "1 OOM kill(s)", immediate: true };
        let tr = step_part(policy, &mut st, "oom:production", obs, false, 1000);
        assert_eq!(tr.as_ref().map(|t| t.event), Some(AlertEvent::Down));
        assert_eq!(st.health, HealthState::Critical);
    }

    #[test]
    fn deadman_alarms_when_heartbeat_expires() {
        let mut dm = DeadmanTracker::new(1000, 5000);
        assert!(!dm.is_expired(6000));
        assert!(dm.is_expired(6001));
        dm.record_beat(6500);
        assert!(!dm.is_expired(11_000));
    }

    #[test]
    fn flapping_guard_and_quiet_push_fence() {
        let policy = StatePolicy { fails_to_down: 1, oks_to_up: 1, cooldown_ms: 600_000, flap_flips: 4, flap_window_ms: 30_000 };
        let mut st = PartState::new(0);
        let mut events = Vec::new();
        for (i, ok) in [false, true, false, true, false].into_iter().enumerate() {
            let obs = Observation { ok, level: if ok { Level::Ok } else { Level::Crit }, detail: "x", immediate: false };
            if let Some(tr) = step_part(policy, &mut st, "api", obs, false, (i as u64) * 1000) {
                events.push(tr.event);
            }
        }
        assert_eq!(events, vec![AlertEvent::Down, AlertEvent::Up, AlertEvent::Down, AlertEvent::Flapping]);
        let obs = Observation { ok: false, level: Level::Crit, detail: "x", immediate: false };
        let steady = step_part(policy, &mut st, "api", obs, false, 40_000);
        assert_eq!(steady.as_ref().map(|t| t.event), Some(AlertEvent::Steady));

        let mut push_st = PartState::new(0);
        let push_obs = Observation { ok: false, level: Level::Crit, detail: "no channel", immediate: false };
        let tr = step_part(policy, &mut push_st, PUSH_PART_ID, push_obs, true, 1000);
        assert_eq!(tr.as_ref().map(|t| t.event), Some(AlertEvent::Down));
    }
}
