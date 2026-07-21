//! # vigil-agent — runs on the robot
//!
//! The agent is the core design point of VIGIL: it connects **outbound** to the
//! control plane and holds that connection open, so the robot never needs an
//! inbound port. It works through firewalls and NAT. On that one channel it:
//!
//! * authenticates with a device id + shared secret,
//! * sends periodic heartbeats,
//! * runs the anomaly scenario (analyze → threshold → call-out → response
//!   window → escalate or stand-down),
//! * executes commands relayed by the control plane on behalf of operators and
//!   returns their output.
//!
//! The escalation *decision* lives here, on the agent — the agent owns the
//! threshold and the response-window timer even though the OEM owns the sensor.
//!
//! ## Driving the scenario
//!
//! Two modes:
//! * **Interactive** (default): type commands on stdin —
//!   * `fall` — trigger the person-on-floor anomaly (starts the response window)
//!   * `ok`   — simulate the user responding within the window (stand-down →
//!              near-miss, audit-only)
//!   * `quit` — disconnect
//! * **Scripted**: `--scenario fall --auto-respond {yes|no}` runs one anomaly
//!   non-interactively (used by `scripts/demo.sh`).

mod analyzer;

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::process::Command;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, Context};
use clap::Parser;

use vigil_core::config::{self, ANOMALY_THRESHOLD, RESPONSE_WINDOW_SECS};
use vigil_core::protocol::framing::{read_msg, write_msg, FrameError};
use vigil_core::protocol::{AgentToServer, ServerToAgent};
use vigil_core::types::{AlertReason, AnomalyAlert, AnomalyCategory, DeviceId};

/// VIGIL agent (robot side).
#[derive(Parser, Debug)]
#[command(name = "vigil-agent", version, about)]
struct Args {
    /// This robot's device id (must be on the server allow-list).
    #[arg(long, default_value = "robot-001")]
    device_id: String,

    /// Shared secret. Defaults to the allow-list secret for `device_id`.
    #[arg(long)]
    secret: Option<String>,

    /// Control-plane address to call home to.
    #[arg(long, default_value_t = default_server_addr())]
    server: String,

    /// Heartbeat interval in seconds.
    #[arg(long, default_value_t = 5)]
    heartbeat_secs: u64,

    /// Run one scenario non-interactively, then keep serving. e.g. `fall`.
    #[arg(long)]
    scenario: Option<String>,

    /// In scripted mode, whether the user "responds" within the window.
    /// `yes` -> near-miss (stand-down); `no` -> escalation.
    #[arg(long, default_value = "no")]
    auto_respond: String,

    /// Response window in seconds (shorten for a fast demo).
    #[arg(long, default_value_t = RESPONSE_WINDOW_SECS)]
    window_secs: u64,
}

fn default_server_addr() -> String {
    format!("127.0.0.1:{}", config::DEFAULT_AGENT_PORT)
}

/// Shared handle used to signal a user response during the response window.
#[derive(Clone)]
struct ResponseSignal {
    responded: Arc<(Mutex<bool>, Condvar)>,
}

impl ResponseSignal {
    fn new() -> Self {
        ResponseSignal {
            responded: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }
    /// Signal that the user responded ("I'm okay").
    fn signal(&self) {
        let (lock, cvar) = &*self.responded;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    /// Wait up to `window` for a response. Returns true if the user responded.
    fn wait(&self, window: Duration) -> bool {
        let (lock, cvar) = &*self.responded;
        let guard = lock.lock().unwrap();
        if *guard {
            return true;
        }
        let (guard, _timeout) = cvar.wait_timeout(guard, window).unwrap();
        *guard
    }
    /// Reset for the next scenario.
    fn reset(&self) {
        *self.responded.0.lock().unwrap() = false;
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let device_id = DeviceId::new(args.device_id.clone());
    let secret = args
        .secret
        .clone()
        .or_else(|| config::secret_for(&args.device_id).map(|s| s.to_string()))
        .ok_or_else(|| {
            anyhow!(
                "no secret for {} and it is not on the allow-list; pass --secret",
                args.device_id
            )
        })?;

    println!("[agent {device_id}] calling home to {} ...", args.server);
    let stream = TcpStream::connect(&args.server)
        .with_context(|| format!("connecting to control plane at {}", args.server))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;

    // Register.
    write_msg(
        &mut writer,
        &AgentToServer::Register {
            device_id: device_id.clone(),
            secret,
        },
    )?;
    match read_msg::<_, ServerToAgent>(&mut reader)? {
        ServerToAgent::Registered => println!("[agent {device_id}] registered with control plane"),
        ServerToAgent::Rejected { reason } => {
            return Err(anyhow!("registration rejected: {reason}"));
        }
        other => return Err(anyhow!("unexpected response to registration: {other:?}")),
    }

    // One writer channel shared by heartbeat, scenario, and exec-reply.
    let (tx, rx) = mpsc::channel::<AgentToServer>();
    let writer_handle = thread::spawn(move || {
        for msg in rx {
            if write_msg(&mut writer, &msg).is_err() {
                break;
            }
        }
    });

    // Heartbeat loop.
    {
        let tx = tx.clone();
        let device_id = device_id.clone();
        let interval = Duration::from_secs(args.heartbeat_secs.max(1));
        thread::spawn(move || loop {
            if tx
                .send(AgentToServer::Heartbeat {
                    device_id: device_id.clone(),
                })
                .is_err()
            {
                break;
            }
            thread::sleep(interval);
        });
    }

    // Reader thread: handle relayed commands (and heartbeat acks).
    let response = ResponseSignal::new();
    {
        let tx = tx.clone();
        let device_id = device_id.clone();
        thread::spawn(move || {
            loop {
                match read_msg::<_, ServerToAgent>(&mut reader) {
                    Ok(ServerToAgent::Exec {
                        request_id,
                        command,
                    }) => {
                        let result = run_command(&device_id, request_id, &command);
                        if tx.send(result).is_err() {
                            break;
                        }
                    }
                    Ok(ServerToAgent::HeartbeatAck) => {}
                    Ok(_) => {}
                    Err(FrameError::Closed) => {
                        eprintln!("[agent {device_id}] control plane closed the connection");
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("[agent {device_id}] read error: {e}");
                        std::process::exit(1);
                    }
                }
            }
        });
    }

    let window = Duration::from_secs(args.window_secs);

    // Scripted scenario, if requested.
    if let Some(scenario) = args.scenario.clone() {
        let auto_yes = matches!(args.auto_respond.as_str(), "yes" | "y" | "true");
        if auto_yes {
            // Pre-arm the response so the window resolves as a stand-down.
            response.signal();
        }
        run_scenario(&device_id, &scenario, &tx, &response, window);
        response.reset();
    }

    // Interactive driver on stdin.
    print_help(&device_id);
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l.trim().to_string(),
            Err(_) => break,
        };
        match line.as_str() {
            "" => {}
            "fall" => {
                response.reset();
                // Spawn the scenario so `ok` can be typed during the window.
                let d = device_id.clone();
                let t = tx.clone();
                let r = response.clone();
                thread::spawn(move || run_scenario(&d, "person_on_floor", &t, &r, window));
            }
            "ok" | "i'm okay" => {
                response.signal();
                println!("[agent {device_id}] user response recorded");
            }
            "quit" | "exit" => break,
            "help" => print_help(&device_id),
            other => println!("[agent {device_id}] unknown command '{other}' (try: fall, ok, quit)"),
        }
    }

    drop(tx);
    let _ = writer_handle.join();
    Ok(())
}

fn print_help(device_id: &DeviceId) {
    println!("[agent {device_id}] ready. commands:");
    println!("    fall  -> trigger person-on-floor anomaly (starts response window)");
    println!("    ok    -> simulate user responding within the window (stand-down)");
    println!("    quit  -> disconnect");
}

/// Run one anomaly scenario end to end: analyze, apply the threshold, call out,
/// wait the response window, then either stand down (near-miss, audit-only) or
/// escalate (AnomalyAlert tagged `no_response`).
fn run_scenario(
    device_id: &DeviceId,
    scene: &str,
    tx: &Sender<AgentToServer>,
    response: &ResponseSignal,
    window: Duration,
) {
    let scene = if scene == "fall" { "person_on_floor" } else { scene };
    let (description, confidence) = analyzer::analyze_scene(scene);
    println!("[agent {device_id}] analyzed scene: \"{description}\" (confidence {confidence:.2})");

    if confidence <= ANOMALY_THRESHOLD {
        println!(
            "[agent {device_id}] below threshold {ANOMALY_THRESHOLD:.2}; no action"
        );
        return;
    }

    // Over threshold: call out and start the timer. The escalation decision is
    // pure VIGIL and lives here on the agent.
    println!("[agent {device_id}] >>> CALL-OUT: \"Are you okay?\" (waiting {}s for a response)", window.as_secs());
    let responded = response.wait(window);

    let alert = if responded {
        // Stand-down: near-miss, audit-only, no page.
        println!("[agent {device_id}] user responded -> standing down (near-miss, audit only)");
        AnomalyAlert {
            device_id: device_id.clone(),
            description,
            confidence,
            category: AnomalyCategory::UserManagement,
            escalate: false,
            reason: AlertReason::NearMiss,
        }
    } else {
        // No response: escalate.
        println!("[agent {device_id}] no response in window -> ESCALATING");
        AnomalyAlert {
            device_id: device_id.clone(),
            description,
            confidence,
            category: AnomalyCategory::UserManagement,
            escalate: true,
            reason: AlertReason::NoResponse,
        }
    };

    let _ = tx.send(AgentToServer::Anomaly { alert });
}

/// Execute a relayed operator command via the system shell and package the
/// result. This is the brokered command path — the operator's command reaches
/// the robot only through the control plane.
fn run_command(device_id: &DeviceId, request_id: u64, command: &str) -> AgentToServer {
    println!("[agent {device_id}] exec (req {request_id}): {command}");
    let output = Command::new("sh").arg("-c").arg(command).output();

    match output {
        Ok(out) => AgentToServer::CommandResult {
            device_id: device_id.clone(),
            request_id,
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        },
        Err(e) => AgentToServer::CommandResult {
            device_id: device_id.clone(),
            request_id,
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("failed to run command: {e}"),
        },
    }
}
