//! Shared domain types for VIGIL.
//!
//! These types are the vocabulary every component speaks: the device
//! identifier, the two orthogonal device-state axes described in the product
//! brief, and the [`AnomalyAlert`] that the agent raises when perception
//! reports something over threshold.

use serde::{Deserialize, Serialize};

/// A stable identifier for a deployed robot, e.g. `robot-001`.
///
/// Wrapped in a newtype so a device id can never be confused with an arbitrary
/// string elsewhere in the codebase.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub String);

impl DeviceId {
    pub fn new(id: impl Into<String>) -> Self {
        DeviceId(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for DeviceId {
    fn from(s: &str) -> Self {
        DeviceId(s.to_string())
    }
}

/// Which department owns the response to an anomaly.
///
/// Every [`AnomalyAlert`] carries a category so the control plane knows who to
/// route it to. See the "Anomaly Threshold and Operator Routing" section of the
/// brief.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnomalyCategory {
    /// Anomalies in the robot's own operation (motor fault, navigation
    /// failure, sensor dropout, low battery). Routed to the deployment ops
    /// team.
    DeploymentManagement,
    /// Anomalies in the person the robot is caring for (a fall, no movement,
    /// a missed medication routine). Routed to the care / teleops team.
    UserManagement,
}

impl std::fmt::Display for AnomalyCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            AnomalyCategory::DeploymentManagement => "deployment-management",
            AnomalyCategory::UserManagement => "user-management",
        };
        f.write_str(s)
    }
}

/// An anomaly detected by the agent that has cleared the escalation threshold.
///
/// The `escalate` flag is the single line that separates a near-miss from a
/// real escalation:
///
/// * `escalate = false` — a near-miss. The user responded within the window;
///   record it in the audit log but page no one.
/// * `escalate = true` — a real escalation. Route to the department and page an
///   operator.
///
/// One event type; the control plane decides routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyAlert {
    /// The device that raised the anomaly.
    pub device_id: DeviceId,
    /// Human-readable description, e.g. "person on floor".
    pub description: String,
    /// Confidence score from perception, in `0.0..=1.0`.
    pub confidence: f32,
    /// Which department this routes to.
    pub category: AnomalyCategory,
    /// Whether this pages an operator (`true`) or is audit-only (`false`).
    pub escalate: bool,
    /// Why this alert fired, e.g. `no_response` or `near_miss`.
    pub reason: AlertReason,
}

/// The reason an anomaly resolved the way it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertReason {
    /// The agent called out and the user did not respond within the window.
    /// This escalates.
    NoResponse,
    /// The agent called out and the user responded "I'm okay". Audit-only.
    NearMiss,
}

impl std::fmt::Display for AlertReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            AlertReason::NoResponse => "no_response",
            AlertReason::NearMiss => "near_miss",
        };
        f.write_str(s)
    }
}

/// Connection-state axis — *is the robot reachable, and is an operator
/// attached?*
///
/// This is orthogonal to [`IncidentState`]; a device tracks both at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// Not connected to the control plane.
    Offline,
    /// TCP connection in progress.
    Connecting,
    /// Authentication in progress.
    Registering,
    /// Authenticated, sending heartbeats, monitoring.
    Connected,
    /// An operator has an open brokered session to the device.
    SessionActive,
    /// Was connected, connection dropped.
    Disconnected,
}

impl std::fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ConnectionState::Offline => "Offline",
            ConnectionState::Connecting => "Connecting",
            ConnectionState::Registering => "Registering",
            ConnectionState::Connected => "Connected",
            ConnectionState::SessionActive => "Session Active",
            ConnectionState::Disconnected => "Disconnected",
        };
        f.write_str(s)
    }
}

/// Incident-state axis — *is there an anomaly being handled?*
///
/// Orthogonal to [`ConnectionState`]. A device can be `Connected` +
/// `AnomalyActive` (alert sent, no operator attached yet), or `SessionActive` +
/// `AnomalyActive` (operator teleoperating an open incident).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    /// Normal monitoring, no active anomaly.
    None,
    /// An `AnomalyAlert` has been sent and the incident is open.
    AnomalyActive,
    /// Operator has closed out the incident.
    Resolved,
}

impl std::fmt::Display for IncidentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            IncidentState::None => "None",
            IncidentState::AnomalyActive => "Anomaly Active",
            IncidentState::Resolved => "Resolved",
        };
        f.write_str(s)
    }
}

/// A point-in-time view of one device, returned by `vigil status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub device_id: DeviceId,
    pub connection: ConnectionState,
    pub incident: IncidentState,
    /// Unix seconds of the last heartbeat received, if any.
    pub last_seen_unix: Option<u64>,
}
