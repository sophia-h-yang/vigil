//! # vigil-server — the VIGIL control plane
//!
//! The broker that sits between deployed robots and human operators. It:
//!
//! * accepts persistent, **outbound** connections from agents (robots) and
//!   authenticates them against a hardcoded allow-list,
//! * tracks a device registry with both state axes and last-seen heartbeats,
//!   persisting each device's tamper-evident audit log to disk,
//! * accepts operator requests from the `vigil` CLI (status / exec / logs /
//!   verify) and brokers them — relaying exec to the agent, never giving the
//!   operator raw access,
//! * routes escalating anomalies by category and "pages" by printing an ALERT
//!   line; records near-misses without paging.
//!
//! Two TCP listeners, one per audience, each connection served on its own
//! thread. No async runtime — std threads keep the control flow explicit.

mod agent_conn;
mod operator_conn;
mod state;

use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use anyhow::Context;
use clap::Parser;
use vigil_core::config;

use state::SharedState;

/// VIGIL control plane.
#[derive(Parser, Debug)]
#[command(name = "vigil-server", version, about)]
struct Args {
    /// Address to bind for agent (robot) connections.
    #[arg(long, default_value_t = default_agent_addr())]
    agent_addr: String,

    /// Address to bind for operator (CLI) connections.
    #[arg(long, default_value_t = default_operator_addr())]
    operator_addr: String,

    /// Directory for per-device audit logs and state.
    #[arg(long, default_value = "vigil-data")]
    data_dir: PathBuf,
}

fn default_agent_addr() -> String {
    format!("127.0.0.1:{}", config::DEFAULT_AGENT_PORT)
}

fn default_operator_addr() -> String {
    format!("127.0.0.1:{}", config::DEFAULT_OPERATOR_PORT)
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    std::fs::create_dir_all(&args.data_dir)
        .with_context(|| format!("creating data dir {}", args.data_dir.display()))?;
    let state = SharedState::new(args.data_dir.clone());
    // Reload any audit logs already on disk so logs/verify work for known
    // devices even before an agent reconnects (e.g. after a restart).
    state.load_existing_logs();

    let agent_listener = TcpListener::bind(&args.agent_addr)
        .with_context(|| format!("binding agent listener on {}", args.agent_addr))?;
    let operator_listener = TcpListener::bind(&args.operator_addr)
        .with_context(|| format!("binding operator listener on {}", args.operator_addr))?;

    println!("vigil-server: control plane up");
    println!("  agents    -> {}", args.agent_addr);
    println!("  operators -> {}", args.operator_addr);
    println!("  data dir  -> {}", args.data_dir.display());
    println!(
        "  allow-list: {}",
        config::ALLOWED_DEVICES
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Operator listener on its own thread.
    let op_state = state.clone();
    let op_handle = thread::spawn(move || {
        for stream in operator_listener.incoming() {
            match stream {
                Ok(stream) => {
                    let st = op_state.clone();
                    thread::spawn(move || operator_conn::handle(stream, st));
                }
                Err(e) => eprintln!("[operator] accept error: {e}"),
            }
        }
    });

    // Agent listener on the main thread.
    for stream in agent_listener.incoming() {
        match stream {
            Ok(stream) => {
                let st = state.clone();
                thread::spawn(move || agent_conn::handle(stream, st));
            }
            Err(e) => eprintln!("[agent] accept error: {e}"),
        }
    }

    let _ = op_handle.join();
    Ok(())
}
