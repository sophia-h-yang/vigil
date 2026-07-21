//! Handling of a single agent (robot) connection.
//!
//! Each connected agent gets two threads:
//! * a **writer** thread that owns the write half of the socket and drains an
//!   [`mpsc`] channel of [`ServerToAgent`] messages (heartbeat acks, relayed
//!   commands),
//! * this **reader** thread, which parses [`AgentToServer`] messages and drives
//!   the control-plane state (heartbeats, anomalies → audit + routing, command
//!   results → waking the operator).
//!
//! Splitting reads and writes onto separate threads lets an operator relay a
//! command (a write) while the reader is blocked waiting for the next line.

use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::sync::mpsc::{self};
use std::thread;

use vigil_core::config;
use vigil_core::protocol::framing::{read_msg, write_msg, FrameError};
use vigil_core::protocol::{AgentToServer, ServerToAgent};
use vigil_core::types::{AnomalyAlert, DeviceId, IncidentState};

use crate::state::{CommandOutcome, SharedState};

/// Serve one agent connection to completion. Blocks the calling thread until
/// the agent disconnects.
pub fn handle(stream: TcpStream, state: SharedState) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "<unknown>".into());

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[agent] {peer}: failed to clone socket: {e}");
            return;
        }
    });
    let mut writer = stream;

    // First message must be Register.
    let device_id = match read_msg::<_, AgentToServer>(&mut reader) {
        Ok(AgentToServer::Register { device_id, secret }) => {
            if config::is_authorized(&device_id, &secret) {
                let _ = write_msg(&mut writer, &ServerToAgent::Registered);
                println!("[agent] {device_id} registered from {peer}");
                device_id
            } else {
                eprintln!("[agent] {peer}: rejected registration for {device_id} (bad secret or unknown device)");
                let _ = write_msg(
                    &mut writer,
                    &ServerToAgent::Rejected {
                        reason: "unknown device or bad secret".into(),
                    },
                );
                return;
            }
        }
        Ok(_) => {
            eprintln!("[agent] {peer}: first message was not Register; closing");
            return;
        }
        Err(e) => {
            eprintln!("[agent] {peer}: failed to read registration: {e}");
            return;
        }
    };

    // Writer thread: owns the write half, drains ServerToAgent messages.
    let (tx, rx) = mpsc::channel::<ServerToAgent>();
    let writer_handle = thread::spawn(move || {
        for msg in rx {
            if write_msg(&mut writer, &msg).is_err() {
                break;
            }
        }
        // Best-effort shutdown so the reader unblocks if the channel closes.
        let _ = writer.flush();
    });

    if let Err(e) = state.register_agent(&device_id, tx.clone()) {
        eprintln!("[agent] {device_id}: {e}");
        return;
    }
    // Record the registration in the audit log.
    let _ = state.audit_append(
        &device_id,
        serde_json::json!({ "event": "device_registered", "peer": peer }),
    );

    // Reader loop.
    loop {
        match read_msg::<_, AgentToServer>(&mut reader) {
            Ok(msg) => handle_agent_msg(&device_id, msg, &state, &tx),
            Err(FrameError::Closed) => {
                println!("[agent] {device_id} disconnected");
                break;
            }
            Err(e) => {
                eprintln!("[agent] {device_id}: read error: {e}");
                break;
            }
        }
    }

    state.mark_disconnected(&device_id);
    let _ = state.audit_append(
        &device_id,
        serde_json::json!({ "event": "device_disconnected" }),
    );
    drop(tx); // closes the writer channel
    let _ = writer_handle.join();
}

fn handle_agent_msg(
    device_id: &DeviceId,
    msg: AgentToServer,
    state: &SharedState,
    tx: &mpsc::Sender<ServerToAgent>,
) {
    match msg {
        AgentToServer::Register { .. } => {
            // Already registered; ignore duplicates.
        }
        AgentToServer::Heartbeat { .. } => {
            state.heartbeat(device_id);
            let _ = tx.send(ServerToAgent::HeartbeatAck);
        }
        AgentToServer::Anomaly { alert } => route_anomaly(device_id, alert, state),
        AgentToServer::CommandResult {
            request_id,
            exit_code,
            stdout,
            stderr,
            ..
        } => {
            // Record the result, then wake the waiting operator thread.
            let _ = state.audit_append(
                device_id,
                serde_json::json!({
                    "event": "command_result",
                    "request_id": request_id,
                    "exit_code": exit_code,
                    "stdout": stdout,
                    "stderr": stderr,
                }),
            );
            state.complete_exec(
                request_id,
                CommandOutcome {
                    exit_code,
                    stdout,
                    stderr,
                },
            );
        }
    }
}

/// The alert/audit split: an audit-only near-miss is recorded; an escalation is
/// recorded *and* routed + paged.
fn route_anomaly(device_id: &DeviceId, alert: AnomalyAlert, state: &SharedState) {
    // Every anomaly — near-miss or escalation — becomes an audit entry.
    let _ = state.audit_append(
        device_id,
        serde_json::json!({
            "event": "anomaly",
            "description": alert.description,
            "confidence": alert.confidence,
            "category": alert.category.to_string(),
            "escalate": alert.escalate,
            "reason": alert.reason.to_string(),
        }),
    );

    if alert.escalate {
        // Escalation: open the incident, route to the department, and page.
        state.set_incident(device_id, IncidentState::AnomalyActive);
        let _ = state.audit_append(
            device_id,
            serde_json::json!({
                "event": "incident_opened",
                "category": alert.category.to_string(),
                "routed_to": alert.category.to_string(),
            }),
        );
        // "Paging" for the MVP is a prominent ALERT line on the control plane.
        println!(
            "ALERT: {device_id} — {} (confidence: {:.2}) [route: {}] ({})",
            alert.description, alert.confidence, alert.category, alert.reason
        );
        println!(
            "       incident opened; run `vigil status {device_id}` and `vigil exec {device_id} <cmd>` to respond"
        );
    } else {
        // Near-miss: recorded only, no one paged.
        println!(
            "[near-miss] {device_id} — {} (confidence: {:.2}) recorded to audit log, no page ({})",
            alert.description, alert.confidence, alert.reason
        );
    }
}
