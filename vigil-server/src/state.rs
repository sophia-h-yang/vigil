//! Shared control-plane state.
//!
//! All mutable state lives behind a single [`Mutex`] inside [`SharedState`].
//! For an MVP with a handful of devices this coarse lock is simpler and easier
//! to reason about than fine-grained locking, and it keeps the whole codebase
//! std-threads only (no async runtime).
//!
//! The state tracks, per device:
//! * the two orthogonal state axes (connection + incident),
//! * the last-seen heartbeat timestamp,
//! * a channel to send commands to the connected agent (if any),
//! * the on-disk [`AuditLog`].
//!
//! Plus a global table of pending exec requests, so an operator's blocking
//! `exec` can wait for the agent's asynchronous [`CommandResult`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};

use vigil_core::audit::{now_unix, AuditLog};
use vigil_core::protocol::ServerToAgent;
use vigil_core::types::{ConnectionState, DeviceId, DeviceStatus, IncidentState};

/// The outcome of one relayed command, filled in when the agent replies.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// A slot an operator thread blocks on while an exec is in flight. The agent
/// reader thread fills `outcome` and notifies the condvar.
pub struct PendingExec {
    pub outcome: Mutex<Option<CommandOutcome>>,
    pub cvar: Condvar,
}

impl PendingExec {
    fn new() -> Arc<Self> {
        Arc::new(PendingExec {
            outcome: Mutex::new(None),
            cvar: Condvar::new(),
        })
    }
}

/// Per-device record in the registry.
pub struct DeviceRecord {
    pub connection: ConnectionState,
    pub incident: IncidentState,
    pub last_seen_unix: Option<u64>,
    /// Channel to the connected agent's writer thread; `None` when offline.
    pub agent_tx: Option<Sender<ServerToAgent>>,
    /// The device's tamper-evident audit log.
    pub audit: AuditLog,
}

impl DeviceRecord {
    fn status(&self, device_id: &DeviceId) -> DeviceStatus {
        DeviceStatus {
            device_id: device_id.clone(),
            connection: self.connection,
            incident: self.incident,
            last_seen_unix: self.last_seen_unix,
        }
    }
}

/// The mutable heart of the control plane, guarded by one lock.
pub struct Inner {
    pub devices: HashMap<DeviceId, DeviceRecord>,
    /// Pending exec requests keyed by request id.
    pub pending: HashMap<u64, Arc<PendingExec>>,
    pub next_request_id: u64,
    /// Directory where per-device audit logs are stored.
    pub data_dir: PathBuf,
}

/// Cloneable handle to the shared state.
#[derive(Clone)]
pub struct SharedState {
    inner: Arc<Mutex<Inner>>,
}

impl SharedState {
    pub fn new(data_dir: PathBuf) -> Self {
        SharedState {
            inner: Arc::new(Mutex::new(Inner {
                devices: HashMap::new(),
                pending: HashMap::new(),
                next_request_id: 1,
                data_dir,
            })),
        }
    }

    fn audit_path(data_dir: &std::path::Path, device_id: &DeviceId) -> PathBuf {
        data_dir.join(format!("{}.audit.jsonl", device_id.as_str()))
    }

    /// Load any per-device audit logs already on disk in the data directory, so
    /// `logs` and `verify` work for known devices even before an agent
    /// reconnects (e.g. right after a server restart). Devices loaded this way
    /// start `Offline` with `None` incident until an agent registers.
    pub fn load_existing_logs(&self) {
        let entries = {
            let inner = self.inner.lock().unwrap();
            std::fs::read_dir(&inner.data_dir)
                .map(|rd| rd.filter_map(|e| e.ok()).collect::<Vec<_>>())
                .unwrap_or_default()
        };

        for entry in entries {
            let path = entry.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => continue,
            };
            let Some(id) = name.strip_suffix(".audit.jsonl") else {
                continue;
            };
            let device_id = DeviceId::new(id);
            match AuditLog::open(device_id.clone(), &path) {
                Ok(audit) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.devices.entry(device_id).or_insert(DeviceRecord {
                        connection: ConnectionState::Offline,
                        incident: IncidentState::None,
                        last_seen_unix: None,
                        agent_tx: None,
                        audit,
                    });
                }
                Err(e) => eprintln!("[state] failed to load {}: {e}", path.display()),
            }
        }
    }

    /// Register (or re-attach) an authenticated agent, wiring up its command
    /// channel and opening its audit log. Returns an error string if the audit
    /// log cannot be opened.
    pub fn register_agent(
        &self,
        device_id: &DeviceId,
        agent_tx: Sender<ServerToAgent>,
    ) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        let data_dir = inner.data_dir.clone();
        let path = Self::audit_path(&data_dir, device_id);

        if let Some(rec) = inner.devices.get_mut(device_id) {
            // Reconnecting device: keep its incident state and audit log.
            rec.connection = ConnectionState::Connected;
            rec.last_seen_unix = Some(now_unix());
            rec.agent_tx = Some(agent_tx);
        } else {
            let audit = AuditLog::open(device_id.clone(), &path)
                .map_err(|e| format!("failed to open audit log: {e}"))?;
            inner.devices.insert(
                device_id.clone(),
                DeviceRecord {
                    connection: ConnectionState::Connected,
                    incident: IncidentState::None,
                    last_seen_unix: Some(now_unix()),
                    agent_tx: Some(agent_tx),
                    audit,
                },
            );
        }
        Ok(())
    }

    /// Mark an agent as disconnected (connection dropped). Its record and audit
    /// log are retained.
    pub fn mark_disconnected(&self, device_id: &DeviceId) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(rec) = inner.devices.get_mut(device_id) {
            rec.connection = ConnectionState::Disconnected;
            rec.agent_tx = None;
        }
    }

    /// Record a heartbeat.
    pub fn heartbeat(&self, device_id: &DeviceId) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(rec) = inner.devices.get_mut(device_id) {
            rec.last_seen_unix = Some(now_unix());
            if rec.connection == ConnectionState::Disconnected {
                rec.connection = ConnectionState::Connected;
            }
        }
    }

    /// Append an event to a device's audit log. Returns the entry index, or an
    /// error string.
    pub fn audit_append(
        &self,
        device_id: &DeviceId,
        payload: serde_json::Value,
    ) -> Result<u64, String> {
        let mut inner = self.inner.lock().unwrap();
        let rec = inner
            .devices
            .get_mut(device_id)
            .ok_or_else(|| format!("unknown device {device_id}"))?;
        rec.audit
            .append(payload)
            .map(|e| e.index)
            .map_err(|e| format!("audit append failed: {e}"))
    }

    /// Set a device's incident state.
    pub fn set_incident(&self, device_id: &DeviceId, incident: IncidentState) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(rec) = inner.devices.get_mut(device_id) {
            rec.incident = incident;
        }
    }

    /// Snapshot the status of one device, or all devices if `None`.
    pub fn status(&self, device_id: Option<&DeviceId>) -> Vec<DeviceStatus> {
        let inner = self.inner.lock().unwrap();
        match device_id {
            Some(id) => inner
                .devices
                .get(id)
                .map(|rec| vec![rec.status(id)])
                .unwrap_or_default(),
            None => {
                let mut out: Vec<DeviceStatus> = inner
                    .devices
                    .iter()
                    .map(|(id, rec)| rec.status(id))
                    .collect();
                out.sort_by(|a, b| a.device_id.as_str().cmp(b.device_id.as_str()));
                out
            }
        }
    }

    /// Read the last `limit` audit entries for a device.
    pub fn logs(
        &self,
        device_id: &DeviceId,
        limit: usize,
    ) -> Result<Vec<vigil_core::AuditEntry>, String> {
        let inner = self.inner.lock().unwrap();
        let rec = inner
            .devices
            .get(device_id)
            .ok_or_else(|| format!("unknown device {device_id}"))?;
        Ok(rec.audit.tail(limit).to_vec())
    }

    /// Verify a device's audit chain.
    pub fn verify(&self, device_id: &DeviceId) -> Result<vigil_core::VerifyResult, String> {
        let inner = self.inner.lock().unwrap();
        let rec = inner
            .devices
            .get(device_id)
            .ok_or_else(|| format!("unknown device {device_id}"))?;
        Ok(rec.audit.verify())
    }

    /// Begin an exec: allocate a request id, register a pending slot, and hand
    /// the agent command channel back to the caller so it can send the
    /// [`ServerToAgent::Exec`]. Returns `(request_id, pending, agent_tx)`, or an
    /// error if the device is not connected.
    pub fn begin_exec(
        &self,
        device_id: &DeviceId,
    ) -> Result<(u64, Arc<PendingExec>, Sender<ServerToAgent>), String> {
        let mut inner = self.inner.lock().unwrap();
        let request_id = inner.next_request_id;
        inner.next_request_id += 1;

        let agent_tx = inner
            .devices
            .get(device_id)
            .and_then(|r| r.agent_tx.clone())
            .ok_or_else(|| format!("device {device_id} is not connected"))?;

        let pending = PendingExec::new();
        inner.pending.insert(request_id, pending.clone());
        Ok((request_id, pending, agent_tx))
    }

    /// Deliver a command result from the agent to the waiting operator thread.
    pub fn complete_exec(&self, request_id: u64, outcome: CommandOutcome) {
        let pending = {
            let inner = self.inner.lock().unwrap();
            inner.pending.get(&request_id).cloned()
        };
        if let Some(pending) = pending {
            let mut slot = pending.outcome.lock().unwrap();
            *slot = Some(outcome);
            pending.cvar.notify_all();
        }
    }

    /// Drop a pending exec slot (after it resolves or times out).
    pub fn drop_pending(&self, request_id: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.pending.remove(&request_id);
    }
}
