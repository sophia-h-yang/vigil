//! Handling of a single operator (CLI) connection.
//!
//! The `vigil` CLI opens a short-lived connection, sends one
//! [`OperatorToServer`] request, reads one [`ServerToOperator`] response, and
//! closes. `status`, `logs`, and `verify` are served straight from state.
//! `exec` is the interesting one: the control plane relays the command to the
//! connected agent and blocks (with a timeout) on the agent's reply before
//! responding to the operator — the operator never gets raw access to the
//! device.

use std::io::BufReader;
use std::net::TcpStream;
use std::time::Duration;

use vigil_core::audit::VerifyResult;
use vigil_core::protocol::framing::{read_msg, write_msg};
use vigil_core::protocol::{OperatorToServer, ServerToAgent, ServerToOperator};
use vigil_core::types::DeviceId;

use crate::state::SharedState;

/// How long an operator `exec` waits for the agent to reply before giving up.
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve one operator request/response, then return (connection closes).
pub fn handle(stream: TcpStream, state: SharedState) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut writer = stream;

    let req: OperatorToServer = match read_msg(&mut reader) {
        Ok(r) => r,
        Err(_) => return,
    };

    let resp = serve(req, &state);
    let _ = write_msg(&mut writer, &resp);
}

fn serve(req: OperatorToServer, state: &SharedState) -> ServerToOperator {
    match req {
        OperatorToServer::Status { device_id } => ServerToOperator::Status {
            devices: state.status(device_id.as_ref()),
        },
        OperatorToServer::Logs { device_id, limit } => match state.logs(&device_id, limit) {
            Ok(entries) => ServerToOperator::Logs { entries },
            Err(message) => ServerToOperator::Error { message },
        },
        OperatorToServer::Verify { device_id } => match state.verify(&device_id) {
            Ok(VerifyResult::Intact { entries }) => ServerToOperator::Verify {
                intact: true,
                entries,
                broken_at: None,
                detail: "hash chain intact; every entry accounted for".into(),
            },
            Ok(VerifyResult::Broken { index, reason }) => ServerToOperator::Verify {
                intact: false,
                entries: 0,
                broken_at: Some(index),
                detail: reason,
            },
            Err(message) => ServerToOperator::Error { message },
        },
        OperatorToServer::Exec { device_id, command } => exec(device_id, command, state),
    }
}

/// Relay a command to the agent and wait for its result.
fn exec(device_id: DeviceId, command: String, state: &SharedState) -> ServerToOperator {
    // Record the operator's request in the audit log before it runs.
    let _ = state.audit_append(
        &device_id,
        serde_json::json!({ "event": "operator_exec", "command": command }),
    );

    let (request_id, pending, agent_tx) = match state.begin_exec(&device_id) {
        Ok(t) => t,
        Err(message) => return ServerToOperator::Error { message },
    };

    if agent_tx
        .send(ServerToAgent::Exec {
            request_id,
            command: command.clone(),
        })
        .is_err()
    {
        state.drop_pending(request_id);
        return ServerToOperator::Error {
            message: format!("failed to relay command to {device_id}: agent connection lost"),
        };
    }

    // Block until the agent's reader thread completes this request or we time
    // out.
    let outcome = {
        let mut slot = pending.outcome.lock().unwrap();
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(100);
        while slot.is_none() && waited < EXEC_TIMEOUT {
            let (s, _) = pending.cvar.wait_timeout(slot, step).unwrap();
            slot = s;
            waited += step;
        }
        slot.take()
    };
    state.drop_pending(request_id);

    match outcome {
        Some(o) => ServerToOperator::ExecResult {
            exit_code: o.exit_code,
            stdout: o.stdout,
            stderr: o.stderr,
        },
        None => ServerToOperator::Error {
            message: format!("timed out waiting for {device_id} to run the command"),
        },
    }
}
