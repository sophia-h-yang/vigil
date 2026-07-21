//! Shared configuration and defaults.
//!
//! For the MVP the device allow-list is hardcoded here (device id + shared
//! secret) — this is the "hardcoded allowed list" from the brief's MVP scope.
//! In production this moves to the control plane's credential store; the
//! interface ([`is_authorized`]) would stay the same.

use crate::types::DeviceId;

/// Default TCP port the control plane listens on for agents.
pub const DEFAULT_AGENT_PORT: u16 = 7420;

/// Default TCP port the control plane listens on for operator CLI requests.
pub const DEFAULT_OPERATOR_PORT: u16 = 7421;

/// The escalation threshold: an anomaly only escalates when confidence exceeds
/// this. Deliberately strict — a false escalation into a private home is
/// costly. A single configurable constant, per the brief.
pub const ANOMALY_THRESHOLD: f32 = 0.92;

/// The response window (seconds) the agent waits after calling out "Are you
/// okay?" before treating silence as an escalation.
pub const RESPONSE_WINDOW_SECS: u64 = 30;

/// The hardcoded device allow-list: `(device_id, shared_secret)`.
pub const ALLOWED_DEVICES: &[(&str, &str)] = &[
    ("robot-001", "s3cret-robot-001"),
    ("robot-042", "s3cret-robot-042"),
];

/// Whether a `(device_id, secret)` pair is on the allow-list.
pub fn is_authorized(device_id: &DeviceId, secret: &str) -> bool {
    ALLOWED_DEVICES
        .iter()
        .any(|(id, s)| *id == device_id.as_str() && *s == secret)
}

/// The secret configured for a device on the allow-list, if any. Used by the
/// agent to look up its own credential by id for the demo.
pub fn secret_for(device_id: &str) -> Option<&'static str> {
    ALLOWED_DEVICES
        .iter()
        .find(|(id, _)| *id == device_id)
        .map(|(_, s)| *s)
}
