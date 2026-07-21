# VIGIL

**A brokered, authenticated, tamper-evident channel from a deployed robot to an
authorized human operator — built in Rust.**

Robotics companies need a way to reach deployed robots — to investigate
anomalies, restart services, and audit what happened — without giving anyone raw
shell access or depending on the customer's network. VIGIL is the broker that
makes that possible. The robot's agent **calls home outbound**, so the robot
never needs an open inbound port; it works through firewalls and NAT. The
operator gets a brokered, audited session, not a raw terminal, and every action
is written to a hash-chained audit log that cannot be altered after the fact
without detection.

> This repository is an MVP / proof-of-concept for that primitive. It runs
> end-to-end on a single machine over `127.0.0.1` — no camera, no ML, no cloud
> required — and is designed to drop onto a Raspberry Pi with a USB camera.

---

## Why not just SSH?

SSH assumes you can reach the device. A robot on a customer's factory floor or in
a consumer's home sits behind a firewall and NAT (cellular robots have no
routable IP at all), so SSH needs the customer to open an inbound port — which
enterprise IT refuses on principle. SSH is also binary (full shell or nothing),
has no per-command access control, and no built-in tamper-proof record of what
ran. VPNs put every device on one flat network and still need an inbound tunnel.

VIGIL uses the agent-calls-home pattern instead — the same pattern behind AWS
Systems Manager, Cloudflare Tunnel, and modern IoT platforms — applied to
deployed robots, with a tamper-evident audit trail. See
[`why_not_SSH.md`](https://github.com/sophia-h-yang/vigil) in the product docs
for the full rationale.

---

## Architecture

Three components plus a shared core, talking newline-delimited JSON over TCP:

```
                          customer network │ your infrastructure
                                           │
   ┌─────────────────────┐   outbound TCP  │   ┌────────────────────────┐
   │     vigil-agent      │  (call home)    │   │      vigil-server       │
   │  (runs on the robot) │ ───────────────────▶│    (control plane)      │
   │                      │ ◀─────────────────── │                         │
   │  • outbound only     │  relayed commands│   │ • device auth (allow-   │
   │  • heartbeats        │                  │   │   list: id + secret)    │
   │  • anomaly scenario: │                  │   │ • device registry       │
   │    analyze→threshold │                  │   │   (2 state axes)        │
   │    →call-out→window  │                  │   │ • routes alerts by      │
   │    →escalate/stand-  │                  │   │   category, "pages"     │
   │    down              │                  │   │ • brokers operator      │
   │  • runs relayed cmds │                  │   │   exec / status / logs  │
   └─────────────────────┘                  │   │ • hash-chained AUDIT LOG │
                                            │   │   on disk (per device)  │
   mock analyzer is the default;            │   └───────────▲────────────┘
   camera + ONNX are behind an              │               │ request/response
   off-by-default `camera` feature          │   ┌───────────┴────────────┐
                                            │   │        vigil (CLI)       │
                                            │   │   operator's laptop      │
                                            │   │  status·exec·logs·verify │
                                            │   └─────────────────────────┘
```

| Crate          | Kind | Responsibility |
|----------------|------|----------------|
| **vigil-core**   | lib  | Shared types (`DeviceId`, `AnomalyAlert`, the two state-axis enums), the NDJSON wire protocol, and the tamper-evident hash-chained **audit log**. |
| **vigil-server** | bin  | The control plane. Authenticates devices from a hardcoded allow-list, tracks the registry, receives anomalies + audit events, brokers operator requests, routes/pages escalations. |
| **vigil-agent**  | bin  | Runs on the robot. Connects **outbound**, authenticates, heartbeats, runs the anomaly scenario, and executes relayed operator commands. |
| **vigil-cli** (`vigil`) | bin | The operator interface: `status`, `exec`, `logs`, `verify`. |

### The two device-state axes

A device's status is tracked along **two orthogonal axes**, because they change
independently:

- **Connection state** — *is the robot reachable, and is an operator attached?*
  `Offline · Connecting · Registering · Connected · Session Active · Disconnected`
- **Incident state** — *is there an anomaly being handled?*
  `None · Anomaly Active · Resolved`

A device can be `Connected` + `Anomaly Active` (alert sent, no operator attached)
or `Session Active` + `Anomaly Active` (operator teleoperating an open incident).
`vigil status` shows both.

### Alerting vs. auditing (near-miss vs. escalation)

The agent owns the escalation *decision* — the **0.92 confidence threshold** and
the **~30s response window** live on the agent, even though the OEM owns the
sensor. When perception reports an anomaly over threshold, the agent calls out
("Are you okay?") and waits:

- **User responds** → **near-miss**: stand down, page no one, but still record a
  non-alerting audit event (`escalate: false`, reason `near_miss`). Near-miss
  *patterns* are clinically meaningful in senior care, and the record must live
  on the control plane, not the device.
- **No response** → **escalation**: send an `AnomalyAlert` (`escalate: true`,
  reason `no_response`), which the control plane routes by `category`
  (`deployment-management` vs `user-management`) and "pages" by printing an
  `ALERT:` line.

One event type; the control plane decides routing.

### The tamper-evident audit log (the core claim)

Every meaningful event — anomaly, alert, operator command, command result,
near-miss — is appended to a per-device, hash-chained log **on the control
plane** (not the agent, so a compromised device can't erase its history). Each
entry stores:

```
hash = SHA-256( index ‖ timestamp ‖ device_id ‖ payload ‖ prev_hash )
```

Because each entry folds in the previous entry's `hash` as its `prev_hash`, the
entries form a chain. Altering or deleting any past entry changes its hash, which
no longer matches the `prev_hash` of the next entry — so `vigil verify` walks the
chain and reports the first break. (See `vigil-core/src/audit.rs`, which is
covered by unit tests for the intact, altered, and deleted cases.)

---

## Quickstart — run the whole demo locally

Requires a Rust toolchain (`cargo`). Everything runs on `127.0.0.1`.

```bash
git clone https://github.com/sophia-h-yang/vigil
cd vigil
cargo build --workspace
./scripts/demo.sh
```

The script starts the control plane and an agent (`robot-001`), triggers a fall
with **no response** (escalation), then walks through
`status → exec → logs → verify`, and finally **forges an audit entry on disk and
shows `vigil verify` catching it**.

### Or drive it by hand (three terminals)

```bash
# Terminal 1 — control plane
cargo run -p vigil-server

# Terminal 2 — the robot's agent (calls home, then take commands on stdin)
cargo run -p vigil-agent -- --device-id robot-001
#   type `fall` to trigger the anomaly (starts the response window)
#   type `ok`   during the window to stand down (near-miss)
#   type `quit` to disconnect

# Terminal 3 — the operator CLI
cargo run -p vigil-cli -- status
cargo run -p vigil-cli -- status robot-001
cargo run -p vigil-cli -- exec robot-001 "systemctl status navigation"
cargo run -p vigil-cli -- logs robot-001
cargo run -p vigil-cli -- verify robot-001
```

> The installed binary is named **`vigil`** (`cargo install --path vigil-cli`),
> so in a real shell the operator commands read exactly as the brief specifies:
> `vigil status robot-001`, `vigil exec robot-001 "…"`, etc.

Allow-listed devices for the MVP: `robot-001`, `robot-042` (id + shared secret in
`vigil-core/src/config.rs`).

---

## CLI reference

```
vigil status [device_id]          show connected devices and their state (both axes)
vigil exec <device_id> <command>  run a command on a device through the broker
vigil logs <device_id> [--limit N]  show recent audit log entries (default 20)
vigil verify <device_id>          verify the audit log hash chain integrity

Global:
  --server <addr>                 control-plane operator address (default 127.0.0.1:7421)
```

Exit codes: `0` success · `1` error / offline device · `2` audit chain broken.

---

## Camera & on-device ML (feature-gated, off by default)

VIGIL is **not a perception system** — in a real deployment the OEM owns the
camera pipeline and the fall-detection model. VIGIL consumes a
`(description, confidence)` signal from it. In this MVP:

- The **mock analyzer** (`analyze_scene_mock("person_on_floor") → 0.94`) is the
  guaranteed default, so the demo builds and runs anywhere.
- Real **camera capture (`fswebcam`) and ONNX inference (`tract`)** sit behind an
  off-by-default `camera` cargo feature, drop-in behind the same interface:
  ```bash
  cargo build -p vigil-agent --features camera   # Pi-only integration point
  ```

Net: exactly one input is faked (the confidence score). Everything that makes
VIGIL VIGIL — the threshold, the timer, the escalation decision, the brokered
session, the command relay, the audit chain — runs for real.

---

## Limitations (MVP — honest)

These are deliberate scope cuts, not oversights:

- **The channel is not encrypted** (no TLS yet).
- **Device auth uses a shared secret**, not a hardware-backed certificate.
- **No per-operator permission levels** — any authenticated operator can `exec`.
- **The agent binary is not attested** — a compromised device could lie about
  what it reports.
- Single control plane, hardcoded device allow-list, no web dashboard or mobile
  alerts; "paging" is a printed `ALERT:` line.

## Path to production

1. TLS on the agent↔server channel.
2. Mutual authentication with per-device certificates.
3. Hardware-backed private key (TPM or TEE).
4. Per-operator permission levels (read-only vs. exec).
5. Remote attestation of device software state.

---

## Project layout

```
vigil/
├─ Cargo.toml            workspace
├─ vigil-core/           shared types, wire protocol, hash-chained audit log
│  └─ src/{types,protocol,audit,config}.rs
├─ vigil-server/         control plane (registry, routing, broker, audit)
│  └─ src/{main,state,agent_conn,operator_conn}.rs
├─ vigil-agent/          robot agent (call-home, anomaly scenario, exec)
│  └─ src/{main,analyzer}.rs
├─ vigil-cli/            the `vigil` operator CLI
│  └─ src/main.rs
└─ scripts/demo.sh       one-machine end-to-end demo
```

Dependencies are intentionally small: `serde`/`serde_json` (wire + persistence),
`sha2` (audit hashing), `clap` (CLIs), `anyhow`/`thiserror` (errors). Networking
is std threads and blocking TCP — no async runtime — to keep the control flow
explicit and defensible.

---

*VIGIL began as PARTEE's remote-operations layer and is developed as part of a
Tsai CITY fellowship. This MVP demonstrates a primitive that does not yet exist
in the robotics stack: verified accountability for who accessed a deployed robot,
when, and what they did.*
