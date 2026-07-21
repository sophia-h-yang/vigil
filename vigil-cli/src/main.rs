//! # vigil — the operator CLI
//!
//! The operator's interface to the control plane. It never talks to a robot
//! directly; every request goes through the broker, which authenticates,
//! relays, and audits it.
//!
//! ```text
//! vigil status [device_id]          show connected devices and their state
//! vigil exec <device_id> <command>  run a command on a device via the broker
//! vigil logs <device_id>            show recent audit log entries
//! vigil verify <device_id>          verify the audit log hash chain
//! ```
//!
//! Each invocation opens a short-lived TCP connection to the control plane's
//! operator port, sends one request, prints the response, and exits.

use std::io::BufReader;
use std::net::TcpStream;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use vigil_core::audit::AuditEntry;
use vigil_core::config;
use vigil_core::protocol::framing::{read_msg, write_msg};
use vigil_core::protocol::{OperatorToServer, ServerToOperator};
use vigil_core::types::{DeviceId, DeviceStatus};

/// VIGIL operator CLI.
#[derive(Parser, Debug)]
#[command(name = "vigil", version, about = "Operator interface to the VIGIL control plane")]
struct Cli {
    /// Control-plane operator address.
    #[arg(long, global = true, default_value_t = default_addr())]
    server: String,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Show connected devices and their state (connection + incident).
    Status {
        /// Limit to one device; omit for all.
        device_id: Option<String>,
    },
    /// Run a command on a device through the broker and print its output.
    Exec {
        device_id: String,
        /// The command to run (quote it): e.g. "systemctl status navigation".
        command: Vec<String>,
    },
    /// Show recent audit log entries for a device.
    Logs {
        device_id: String,
        /// How many trailing entries to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Verify the audit log hash chain for a device.
    Verify { device_id: String },
}

fn default_addr() -> String {
    format!("127.0.0.1:{}", config::DEFAULT_OPERATOR_PORT)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let request = match &cli.command {
        Cmd::Status { device_id } => OperatorToServer::Status {
            device_id: device_id.clone().map(DeviceId::new),
        },
        Cmd::Exec { device_id, command } => {
            if command.is_empty() {
                anyhow::bail!("exec requires a command, e.g. vigil exec robot-001 uptime");
            }
            OperatorToServer::Exec {
                device_id: DeviceId::new(device_id.clone()),
                command: command.join(" "),
            }
        }
        Cmd::Logs { device_id, limit } => OperatorToServer::Logs {
            device_id: DeviceId::new(device_id.clone()),
            limit: *limit,
        },
        Cmd::Verify { device_id } => OperatorToServer::Verify {
            device_id: DeviceId::new(device_id.clone()),
        },
    };

    let response = round_trip(&cli.server, &request)
        .with_context(|| format!("talking to control plane at {}", cli.server))?;

    render(&response);

    // Exit non-zero when the operation surfaced a problem, so scripts can tell.
    match response {
        ServerToOperator::Error { .. } => std::process::exit(1),
        ServerToOperator::Verify { intact: false, .. } => std::process::exit(2),
        ServerToOperator::ExecResult { exit_code, .. } if exit_code != 0 => {
            std::process::exit(exit_code.clamp(1, 125))
        }
        _ => Ok(()),
    }
}

/// Open a connection, send one request, read one response.
fn round_trip(addr: &str, req: &OperatorToServer) -> Result<ServerToOperator> {
    let stream = TcpStream::connect(addr).context("connecting to control plane")?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    write_msg(&mut writer, req)?;
    let resp = read_msg::<_, ServerToOperator>(&mut reader)?;
    Ok(resp)
}

fn render(resp: &ServerToOperator) {
    match resp {
        ServerToOperator::Status { devices } => render_status(devices),
        ServerToOperator::ExecResult {
            exit_code,
            stdout,
            stderr,
        } => {
            if !stdout.is_empty() {
                print!("{stdout}");
                if !stdout.ends_with('\n') {
                    println!();
                }
            }
            if !stderr.is_empty() {
                eprint!("{stderr}");
                if !stderr.ends_with('\n') {
                    eprintln!();
                }
            }
            println!("[exit {exit_code}]");
        }
        ServerToOperator::Logs { entries } => render_logs(entries),
        ServerToOperator::Verify {
            intact,
            entries,
            broken_at,
            detail,
        } => {
            if *intact {
                println!("OK  chain intact — {entries} entries verified");
                println!("    {detail}");
            } else {
                println!("FAIL  chain BROKEN");
                if let Some(idx) = broken_at {
                    println!("    first break at entry index {idx}");
                }
                println!("    {detail}");
            }
        }
        ServerToOperator::Error { message } => {
            eprintln!("error: {message}");
        }
    }
}

fn render_status(devices: &[DeviceStatus]) {
    if devices.is_empty() {
        println!("no devices");
        return;
    }
    println!(
        "{:<12}  {:<14}  {:<15}  {}",
        "DEVICE", "CONNECTION", "INCIDENT", "LAST SEEN"
    );
    for d in devices {
        let last_seen = match d.last_seen_unix {
            Some(ts) => {
                let ago = vigil_core::audit::now_unix().saturating_sub(ts);
                format!("{ago}s ago")
            }
            None => "never".to_string(),
        };
        println!(
            "{:<12}  {:<14}  {:<15}  {}",
            d.device_id.as_str(),
            d.connection.to_string(),
            d.incident.to_string(),
            last_seen
        );
    }
}

fn render_logs(entries: &[AuditEntry]) {
    if entries.is_empty() {
        println!("no audit entries");
        return;
    }
    for e in entries {
        let event = e
            .payload
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("event");
        // Compact one-line summary; full payload after.
        println!(
            "#{:<4} t={} {:<20} {}",
            e.index,
            e.timestamp,
            event,
            summarize_payload(&e.payload)
        );
        println!("       hash={}…", &e.hash[..e.hash.len().min(16)]);
    }
}

/// A short human summary of a payload, minus the redundant `event` key.
fn summarize_payload(payload: &serde_json::Value) -> String {
    match payload {
        serde_json::Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .filter(|(k, _)| k.as_str() != "event")
                .map(|(k, v)| format!("{k}={}", compact_value(v)))
                .collect();
            parts.join(" ")
        }
        other => other.to_string(),
    }
}

fn compact_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => {
            let s = s.replace('\n', "\\n");
            if s.len() > 60 {
                format!("\"{}…\"", &s[..60])
            } else {
                format!("\"{s}\"")
            }
        }
        other => other.to_string(),
    }
}
