#!/bin/sh
# ==============================================================================
# One-Click OpenClaw Shard Launcher (Sandbox 1 / Sandbox 2)
# ------------------------------------------------------------------------------
# Usage:
#   sh run_shard.sh 1              # Run shard 1 (513 tasks) with concurrency=2
#   sh run_shard.sh 2              # Run shard 2 (512 tasks) with concurrency=2
#   CONCURRENCY=1 sh run_shard.sh 1
#
# Persistent outputs & SQLite resume DB live OUTSIDE the cloned repo:
#   /home/sandbox/openclaw_batch_shard<N>/
#     ├── state/batch.db           (exact checkpoint / resume queue)
#     ├── results/results.jsonl    (completed & failed outputs)
#     └── logs/
#         ├── runner.log           (task lifecycle & errors)
#         ├── monitor.jsonl        (real-time cgroup RAM / disk telemetry)
#         └── cleanup_audit.log    (every auto-cleanup action recorded)
#
# HARD-PROTECTED (never deleted):
#   /home/sandbox/.openclaw/agents/main/sessions
#   /home/sandbox/.openclaw/workspace/memory
# ==============================================================================

set -eu

SHARD="${1:-}"
if [ "$SHARD" != "1" ] && [ "$SHARD" != "2" ]; then
    echo "Usage: sh $0 <1|2>" >&2
    exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
QUERY_FILE="$SCRIPT_DIR/data/shard_${SHARD}.jsonl"
WORK_DIR="${WORK_DIR:-/home/sandbox/openclaw_batch_shard${SHARD}}"
CONCURRENCY="${CONCURRENCY:-2}"
TASK_TIMEOUT="${TASK_TIMEOUT:-600}"
AGENT="${AGENT:-main}"
START_FROM="${START_FROM:-1}"
END_AT="${END_AT:-0}"

if [ ! -r "$QUERY_FILE" ]; then
    echo "[ERROR] Query file not found: $QUERY_FILE" >&2
    exit 1
fi

echo "=============================================================================="
echo " OpenClaw Overnight Batch Launcher - SHARD ${SHARD}"
echo " Queries     : $QUERY_FILE ($(wc -l < "$QUERY_FILE" | tr -d ' ') total, slice=${START_FROM}..${END_AT})"
echo " Work Dir    : $WORK_DIR (persisted outside repo; safe to re-run/resume)"
echo " Concurrency : $CONCURRENCY | Agent: $AGENT | Timeout: ${TASK_TIMEOUT}s"
echo " Protected   : /home/sandbox/.openclaw/agents/main/sessions"
echo "=============================================================================="

# 1. Clean stale openclaw-tui processes to reclaim ~1GB+ RAM before starting
WORK_DIR="$WORK_DIR" sh "$SCRIPT_DIR/batch_ctl.sh" clean-tui

# 2. Quick check that OpenClaw Gateway on 127.0.0.1:18789 is reachable
python3 - <<'PY'
import socket, sys, time
for i in range(15):
    try:
        with socket.create_connection(("127.0.0.1", 18789), timeout=2):
            print("[check] OpenClaw Gateway 127.0.0.1:18789 is UP.")
            sys.exit(0)
    except OSError:
        if i == 0:
            print("[check] Waiting for OpenClaw Gateway on 127.0.0.1:18789...")
        time.sleep(2)
print("[WARN] Gateway 127.0.0.1:18789 not reachable yet; runner will wait & auto-resume once it comes up.")
PY

# 3. Start detached overnight batch runner (safe when webterm disconnects)
WORK_DIR="$WORK_DIR" \
CONCURRENCY="$CONCURRENCY" \
TASK_TIMEOUT="$TASK_TIMEOUT" \
AGENT="$AGENT" \
SESSION_MODE="per-task" \
sh "$SCRIPT_DIR/batch_ctl.sh" start "$QUERY_FILE" \
    --run-id "s${SHARD}" \
    --query-field task \
    --id-field id \
    --start-index "$START_FROM" \
    --end-index "$END_AT"

echo ""
echo "------------------- Useful Management Commands (Shard ${SHARD}) -------------------"
echo "  Check progress & RAM/Disk :"
echo "    WORK_DIR=$WORK_DIR sh $SCRIPT_DIR/batch_ctl.sh status"
echo "  Follow live logs :"
echo "    WORK_DIR=$WORK_DIR sh $SCRIPT_DIR/batch_ctl.sh tail"
echo "  Graceful stop (finishes in-flight tasks) :"
echo "    WORK_DIR=$WORK_DIR sh $SCRIPT_DIR/batch_ctl.sh stop"
echo "  Retry failed tasks later :"
echo "    WORK_DIR=$WORK_DIR sh $SCRIPT_DIR/batch_ctl.sh start $QUERY_FILE --run-id s${SHARD} --query-field task --retry-failed"
echo "-------------------------------------------------------------------------------"
