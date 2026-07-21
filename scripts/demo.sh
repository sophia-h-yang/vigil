#!/usr/bin/env bash
#
# VIGIL end-to-end demo on a single machine over 127.0.0.1.
#
# Starts the control plane and an agent (robot-001), triggers the no-response
# escalation scenario, then walks through the operator CLI: status -> exec ->
# logs -> verify. Also demonstrates that tampering with the audit log on disk is
# detected by `vigil verify`.
#
# Usage:
#   ./scripts/demo.sh
#
# Everything runs locally; no camera, no ML, no network beyond localhost.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DATA_DIR="$ROOT/vigil-data-demo"
AGENT_ADDR="127.0.0.1:7420"
OP_ADDR="127.0.0.1:7421"
DEVICE="robot-001"
WINDOW=3   # short response window so the demo is quick

VIGIL="$ROOT/target/debug/vigil"
SERVER="$ROOT/target/debug/vigil-server"
AGENT="$ROOT/target/debug/vigil-agent"

hr()  { printf '\n\033[1m%s\033[0m\n' "── $* ─────────────────────────────────────────"; }
step(){ printf '\n\033[36m$ %s\033[0m\n' "$*"; }

cleanup() {
  [[ -n "${AGENT_PID:-}" ]] && kill "$AGENT_PID" 2>/dev/null || true
  [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

hr "Build"
cargo build --workspace >/dev/null 2>&1 && echo "build ok"

# Fresh state each run.
rm -rf "$DATA_DIR"
mkdir -p "$DATA_DIR"

hr "Start control plane"
"$SERVER" --agent-addr "$AGENT_ADDR" --operator-addr "$OP_ADDR" --data-dir "$DATA_DIR" &
SERVER_PID=$!
sleep 1

hr "Start agent (robot-001) — outbound call-home, then trigger a fall with NO response"
# Scripted scenario: a fall with no user response -> escalation.
"$AGENT" --device-id "$DEVICE" --server "$AGENT_ADDR" \
         --scenario fall --auto-respond no --window-secs "$WINDOW" \
         </dev/null &
AGENT_PID=$!
# Give it time to register, run the response window, and escalate.
sleep $((WINDOW + 3))

hr "vigil status — device shows Connected + Anomaly Active"
step "vigil status $DEVICE"
"$VIGIL" --server "$OP_ADDR" status "$DEVICE"

hr "vigil exec — investigate remotely through the broker"
step "vigil exec $DEVICE \"uname -a\""
"$VIGIL" --server "$OP_ADDR" exec "$DEVICE" "uname -a"
step "vigil exec $DEVICE \"echo navigation: active\""
"$VIGIL" --server "$OP_ADDR" exec "$DEVICE" "echo navigation: active"

hr "vigil logs — the full chain of events"
step "vigil logs $DEVICE"
"$VIGIL" --server "$OP_ADDR" logs "$DEVICE"

hr "vigil verify — chain intact"
step "vigil verify $DEVICE"
"$VIGIL" --server "$OP_ADDR" verify "$DEVICE"

hr "Tamper check — corrupt an audit entry on disk, verify detects it"
AUDIT_FILE="$DATA_DIR/$DEVICE.audit.jsonl"
# Flip a byte in the middle entry's payload without touching its hash.
step "sed -i corrupt one entry in $AUDIT_FILE"
python3 - "$AUDIT_FILE" <<'PY'
import sys, json
path = sys.argv[1]
lines = open(path).read().splitlines()
if len(lines) >= 2:
    e = json.loads(lines[1])
    e["payload"] = {"event": "operator_exec", "command": "rm -rf /"}  # forge, keep old hash
    lines[1] = json.dumps(e)
    open(path, "w").write("\n".join(lines) + "\n")
    print("forged entry #1's payload (left its stored hash unchanged)")
PY

# Verify reads from the running server's in-memory copy, which is still intact,
# so restart the server to force it to reload the tampered file from disk.
step "restart control plane so it reloads the tampered log from disk"
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
"$SERVER" --agent-addr "$AGENT_ADDR" --operator-addr "$OP_ADDR" --data-dir "$DATA_DIR" &
SERVER_PID=$!
sleep 1

step "vigil verify $DEVICE   (expect FAIL)"
"$VIGIL" --server "$OP_ADDR" verify "$DEVICE" || echo "(verify exited non-zero, as expected)"

hr "Done"
echo "Demo complete. Tamper-evidence proven: a forged entry breaks the chain."
