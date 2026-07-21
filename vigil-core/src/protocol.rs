//! Wire protocol for VIGIL.
//!
//! Two conversations run over plain TCP, both using **newline-delimited JSON**
//! (NDJSON) as the MVP framing: one message per line, each a serialized enum.
//! TLS is deliberately out of scope for the MVP (see the brief's "Honest
//! Limitations").
//!
//! * [`AgentToServer`] / [`ServerToAgent`] — the persistent, outbound
//!   connection the robot's agent holds open to the control plane.
//! * [`OperatorToServer`] / [`ServerToOperator`] — the short-lived,
//!   request/response connection the `vigil` CLI makes.
//!
//! See [`framing`] for reading and writing these as lines.

use serde::{Deserialize, Serialize};

use crate::audit::AuditEntry;
use crate::types::{AnomalyAlert, DeviceId, DeviceStatus};

// ---------------------------------------------------------------------------
// Agent <-> Server
// ---------------------------------------------------------------------------

/// Messages sent by the agent (robot) to the control plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToServer {
    /// First message on the connection: authenticate with a shared secret.
    Register {
        device_id: DeviceId,
        secret: String,
    },
    /// Periodic liveness ping so the server can track `last_seen`.
    Heartbeat { device_id: DeviceId },
    /// An anomaly the agent decided to report. `escalate` on the alert
    /// distinguishes a paging escalation from an audit-only near-miss.
    Anomaly { alert: AnomalyAlert },
    /// The result of a command the server relayed via [`ServerToAgent::Exec`].
    CommandResult {
        device_id: DeviceId,
        /// Correlates with the originating [`ServerToAgent::Exec::request_id`].
        request_id: u64,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
}

/// Messages sent by the control plane to a connected agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerToAgent {
    /// Registration succeeded; the agent may begin monitoring.
    Registered,
    /// Registration rejected (unknown device or bad secret).
    Rejected { reason: String },
    /// Acknowledge a heartbeat (keeps the loop simple and observable).
    HeartbeatAck,
    /// Run a command on behalf of an operator and reply with a
    /// [`AgentToServer::CommandResult`] carrying the same `request_id`.
    Exec { request_id: u64, command: String },
}

// ---------------------------------------------------------------------------
// Operator (CLI) <-> Server
// ---------------------------------------------------------------------------

/// Requests the `vigil` CLI makes to the control plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OperatorToServer {
    /// `vigil status [device_id]` — one device, or all if `None`.
    Status { device_id: Option<DeviceId> },
    /// `vigil exec <device_id> <command>` — relay a command to the agent.
    Exec {
        device_id: DeviceId,
        command: String,
    },
    /// `vigil logs <device_id>` — recent audit entries.
    Logs {
        device_id: DeviceId,
        /// How many trailing entries to return.
        limit: usize,
    },
    /// `vigil verify <device_id>` — check the hash chain.
    Verify { device_id: DeviceId },
}

/// Responses from the control plane to the `vigil` CLI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerToOperator {
    /// Result of a status query.
    Status { devices: Vec<DeviceStatus> },
    /// Result of an exec: the command's output, once the agent replies.
    ExecResult {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    /// Result of a logs query.
    Logs { entries: Vec<AuditEntry> },
    /// Result of a verify query.
    Verify {
        intact: bool,
        entries: usize,
        /// Present only when the chain is broken.
        broken_at: Option<u64>,
        detail: String,
    },
    /// The request could not be served (unknown device, agent offline, etc.).
    Error { message: String },
}

/// Newline-delimited-JSON read/write helpers over any byte stream.
pub mod framing {
    use serde::de::DeserializeOwned;
    use serde::Serialize;
    use std::io::{BufRead, Write};

    /// Errors from reading/writing framed messages.
    #[derive(Debug, thiserror::Error)]
    pub enum FrameError {
        #[error("io error: {0}")]
        Io(#[from] std::io::Error),
        #[error("json error: {0}")]
        Json(#[from] serde_json::Error),
        #[error("connection closed by peer")]
        Closed,
    }

    /// Serialize `msg` and write it as a single `\n`-terminated line, then
    /// flush.
    pub fn write_msg<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<(), FrameError> {
        let line = serde_json::to_string(msg)?;
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
        w.flush()?;
        Ok(())
    }

    /// Read one line and deserialize it into `T`.
    ///
    /// Returns [`FrameError::Closed`] on a clean EOF so callers can
    /// distinguish "peer hung up" from a parse error.
    pub fn read_msg<R: BufRead, T: DeserializeOwned>(r: &mut R) -> Result<T, FrameError> {
        let mut line = String::new();
        let n = r.read_line(&mut line)?;
        if n == 0 {
            return Err(FrameError::Closed);
        }
        let msg = serde_json::from_str(line.trim_end())?;
        Ok(msg)
    }
}
