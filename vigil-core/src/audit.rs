//! Tamper-evident, hash-chained audit log.
//!
//! Every meaningful event in VIGIL — an anomaly detected, an alert sent, an
//! operator command, a command result, a near-miss — is written here. The log
//! lives on the **control plane**, not on the agent, precisely so a compromised
//! device cannot silently erase its own history.
//!
//! # How the hash chain makes tampering evident
//!
//! Each entry stores two hashes:
//!
//! * `prev_hash` — the `hash` of the entry immediately before it.
//! * `hash` — a SHA-256 digest over this entry's own contents **and**
//!   `prev_hash`:
//!
//! ```text
//! hash = SHA-256( index || timestamp || device_id || payload || prev_hash )
//! ```
//!
//! Because each entry's hash folds in the previous entry's hash, the entries
//! form a chain (this is the same construction a blockchain uses). Changing any
//! field of any past entry changes that entry's `hash`, which no longer matches
//! the `prev_hash` recorded by the next entry — and every entry after it. So a
//! single altered or deleted record breaks the chain at a detectable point.
//! [`AuditLog::verify`] walks the chain and reports the first break.
//!
//! The genesis entry uses an all-zero `prev_hash`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::types::DeviceId;

/// The all-zero hash used as the `prev_hash` of the genesis entry.
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// One record in the audit chain.
///
/// The `payload` is an opaque JSON value so the audit log can record any event
/// shape (alerts, commands, results, escalations) without the log itself
/// needing to know their schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Zero-based position in the chain.
    pub index: u64,
    /// Unix seconds when the entry was appended.
    pub timestamp: u64,
    /// The device this event concerns.
    pub device_id: DeviceId,
    /// The event itself, as arbitrary JSON.
    pub payload: serde_json::Value,
    /// The `hash` of the previous entry (`GENESIS_HASH` for index 0).
    pub prev_hash: String,
    /// SHA-256 over `index || timestamp || device_id || payload || prev_hash`.
    pub hash: String,
}

impl AuditEntry {
    /// Recompute the hash this entry *should* have, given its own fields.
    ///
    /// Verification compares this against the stored `hash`.
    fn compute_hash(
        index: u64,
        timestamp: u64,
        device_id: &DeviceId,
        payload: &serde_json::Value,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        // The `||` separators from the doc comment are realized as domain
        // separation bytes so that, e.g., ("1","2") cannot collide with
        // ("12",""). We hash a length-prefixed, canonical encoding of each
        // field.
        hash_field(&mut hasher, &index.to_le_bytes());
        hash_field(&mut hasher, &timestamp.to_le_bytes());
        hash_field(&mut hasher, device_id.as_str().as_bytes());
        // serde_json serialization of a Value is deterministic for a given
        // Value (object key order is preserved as inserted), which is
        // sufficient here since the control plane is the only writer.
        let payload_bytes = serde_json::to_vec(payload).unwrap_or_default();
        hash_field(&mut hasher, &payload_bytes);
        hash_field(&mut hasher, prev_hash.as_bytes());
        hex(&hasher.finalize())
    }
}

/// Feed one length-prefixed field into the hasher (domain separation).
fn hash_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Current unix time in seconds (best-effort; clamps to 0 before the epoch).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Result of verifying a chain.
#[derive(Debug, Clone, PartialEq)]
pub enum VerifyResult {
    /// Every entry's hash and linkage checked out. Carries the entry count.
    Intact { entries: usize },
    /// The chain is broken. `index` is where the break was detected.
    Broken { index: u64, reason: String },
}

impl VerifyResult {
    pub fn is_intact(&self) -> bool {
        matches!(self, VerifyResult::Intact { .. })
    }
}

/// Errors from audit-log persistence.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// A per-device, append-only, hash-chained audit log persisted as JSON lines.
///
/// The in-memory `entries` vector is the source of truth during a run; every
/// [`append`](AuditLog::append) also flushes the new entry to the backing file
/// so the chain survives a restart.
#[derive(Debug)]
pub struct AuditLog {
    device_id: DeviceId,
    path: PathBuf,
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Open (or create) the audit log for a device at `path`, loading any
    /// entries already on disk.
    pub fn open(device_id: DeviceId, path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        let mut entries = Vec::new();
        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(&line)?;
                entries.push(entry);
            }
        } else if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(AuditLog {
            device_id,
            path,
            entries,
        })
    }

    /// The device this log belongs to.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Number of entries currently in the chain.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read-only view of the chain.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// The last `n` entries, newest last.
    pub fn tail(&self, n: usize) -> &[AuditEntry] {
        let start = self.entries.len().saturating_sub(n);
        &self.entries[start..]
    }

    /// Append `payload` as a new entry, linking it to the current chain head,
    /// and flush it to disk. Returns the new entry.
    pub fn append(&mut self, payload: serde_json::Value) -> Result<AuditEntry, AuditError> {
        let index = self.entries.len() as u64;
        let timestamp = now_unix();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let hash =
            AuditEntry::compute_hash(index, timestamp, &self.device_id, &payload, &prev_hash);
        let entry = AuditEntry {
            index,
            timestamp,
            device_id: self.device_id.clone(),
            payload,
            prev_hash,
            hash,
        };

        // Append one JSON line, flush immediately for durability.
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(file, "{}", line)?;
        file.flush()?;

        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Walk the chain and confirm no entry has been altered, reordered, or
    /// dropped. Verifies three invariants per entry:
    ///
    /// 1. `index` is sequential starting at 0,
    /// 2. `prev_hash` matches the previous entry's `hash` (linkage),
    /// 3. `hash` matches the recomputed digest of the entry's contents.
    pub fn verify(&self) -> VerifyResult {
        verify_entries(&self.entries)
    }
}

/// Verify a slice of entries as a standalone chain. Exposed so the server /
/// CLI can verify entries loaded from disk without holding an [`AuditLog`].
pub fn verify_entries(entries: &[AuditEntry]) -> VerifyResult {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (i, entry) in entries.iter().enumerate() {
        let i = i as u64;

        if entry.index != i {
            return VerifyResult::Broken {
                index: entry.index,
                reason: format!(
                    "index out of order: entry claims {} but is at position {}",
                    entry.index, i
                ),
            };
        }

        if entry.prev_hash != expected_prev {
            return VerifyResult::Broken {
                index: entry.index,
                reason: format!(
                    "broken linkage: prev_hash does not match previous entry's hash \
                     (expected {}, found {})",
                    expected_prev, entry.prev_hash
                ),
            };
        }

        let recomputed = AuditEntry::compute_hash(
            entry.index,
            entry.timestamp,
            &entry.device_id,
            &entry.payload,
            &entry.prev_hash,
        );
        if recomputed != entry.hash {
            return VerifyResult::Broken {
                index: entry.index,
                reason: format!(
                    "altered contents: recomputed hash does not match stored hash \
                     (expected {}, found {})",
                    recomputed, entry.hash
                ),
            };
        }

        expected_prev = entry.hash.clone();
    }

    VerifyResult::Intact {
        entries: entries.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "vigil-audit-test-{}-{}.jsonl",
            name,
            now_unix() as u128 * 1000 + std::process::id() as u128
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn appends_and_verifies_intact_chain() {
        let path = temp_path("intact");
        let mut log = AuditLog::open(DeviceId::new("robot-001"), &path).unwrap();
        log.append(json!({"event": "connected"})).unwrap();
        log.append(json!({"event": "anomaly", "confidence": 0.94}))
            .unwrap();
        log.append(json!({"event": "exec", "cmd": "uptime"})).unwrap();

        assert_eq!(log.len(), 3);
        assert!(log.verify().is_intact());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn persists_and_reloads() {
        let path = temp_path("reload");
        {
            let mut log = AuditLog::open(DeviceId::new("robot-001"), &path).unwrap();
            log.append(json!({"event": "a"})).unwrap();
            log.append(json!({"event": "b"})).unwrap();
        }
        let log = AuditLog::open(DeviceId::new("robot-001"), &path).unwrap();
        assert_eq!(log.len(), 2);
        assert!(log.verify().is_intact());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn detects_altered_payload() {
        let path = temp_path("altered");
        let mut log = AuditLog::open(DeviceId::new("robot-001"), &path).unwrap();
        log.append(json!({"event": "connected"})).unwrap();
        log.append(json!({"event": "exec", "cmd": "uptime"})).unwrap();
        log.append(json!({"event": "result", "out": "ok"})).unwrap();

        // Tamper with entry 1's payload in memory, keeping its stored hash.
        log.entries[1].payload = json!({"event": "exec", "cmd": "rm -rf /"});
        match log.verify() {
            VerifyResult::Broken { index, .. } => assert_eq!(index, 1),
            other => panic!("expected broken chain, got {:?}", other),
        }
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn detects_deleted_entry() {
        let path = temp_path("deleted");
        let mut log = AuditLog::open(DeviceId::new("robot-001"), &path).unwrap();
        log.append(json!({"event": "a"})).unwrap();
        log.append(json!({"event": "b"})).unwrap();
        log.append(json!({"event": "c"})).unwrap();

        // Remove the middle entry: index sequence and linkage both break.
        log.entries.remove(1);
        assert!(!log.verify().is_intact());
        std::fs::remove_file(&path).ok();
    }
}
