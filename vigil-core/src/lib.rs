//! # vigil-core
//!
//! Shared foundations for VIGIL — the secure remote operations layer for
//! deployed robots. Every component (`vigil-server`, `vigil-agent`, and the
//! `vigil` CLI) depends on this crate for a common vocabulary and wire format.
//!
//! It contains three pieces:
//!
//! * [`types`] — the domain types: [`DeviceId`], [`AnomalyAlert`], and the two
//!   orthogonal device-state axes ([`ConnectionState`] and [`IncidentState`]).
//! * [`protocol`] — the newline-delimited-JSON wire protocol between the agent,
//!   the server, and the operator CLI, plus [`protocol::framing`] helpers.
//! * [`audit`] — the tamper-evident, hash-chained [`audit::AuditLog`], the heart
//!   of VIGIL's "verified accountability" claim.
//!
//! The MVP has no TLS and uses shared-secret device auth; those are explicit,
//! documented limitations, not oversights.

pub mod audit;
pub mod config;
pub mod protocol;
pub mod types;

pub use audit::{AuditEntry, AuditLog, VerifyResult};
pub use types::{
    AlertReason, AnomalyAlert, AnomalyCategory, ConnectionState, DeviceId, DeviceStatus,
    IncidentState,
};
