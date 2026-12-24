#!/bin/sh
# ==============================================================================
# OpenClaw Batch Controller (tmux-less / systemd-less persistent sandbox)
# ------------------------------------------------------------------------------
# Usage:
#   sh batch_ctl.sh clean-tui
#   sh batch_ctl.sh start <queries_file> [extra python runner flags...]
#   sh batch_ctl.sh status
#   sh batch_ctl.sh tail
#   sh batch_ctl.sh stop
#
# Environment overrides:
#   WORK_DIR=/home/sandbox/openclaw_batch_run
#   CONCURRENCY=1
#   TASK_TIMEOUT=600
#   AGENT=main
#   SESSION_MODE=per-task   (or shared)
# ==============================================================================

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
RUNNER_PY="$SCRIPT_DIR/openclaw_batch_runner.py"
WORK_DIR="${WORK_DIR:-/home/sandbox/openclaw_batch_run}"
PID_FILE="$WORK_DIR/state/runner.pid"
LOCK_FILE="$WORK_DIR/state/runner.lock"
STDOUT_LOG="$WORK_DIR/logs/nohup.out"

mkdir -p "$WORK_DIR/state" "$WORK_DIR/logs" "$WORK_DIR/results"

is_running() {
    if [ -r "$PID_FILE" ]; then
        pid="$(cat "$PID_FILE" 2>/dev/null)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

print_cgroup_ram() {
    if [ -r /sys/fs/cgroup/memory/memory.usage_in_bytes ] && [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        raw_b="$(cat /sys/fs/cgroup/memory/memory.usage_in_bytes)"
        lim_b="$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes)"
        inact_b="$(awk '/^total_inactive_file /{print $2; exit}' /sys/fs/cgroup/memory/memory.stat 2>/dev/null || echo 0)"
        [ -z "$inact_b" ] && inact_b=0
        raw_mb="$(( raw_b / 1048576 ))"
        ws_mb="$(( (raw_b - inact_b) / 1048576 ))"
        lim_mb="$(( lim_b / 1048576 ))"
        echo "Cgroup RAM    : working_set=${ws_mb} MB (raw=${raw_mb} MB) / ${lim_mb} MB (est. free ~$(( lim_mb - ws_mb )) MB)"
    fi
}

cmd_clean_tui() {
    echo "[clean-tui] Checking running openclaw-tui processes..."
    ps -ef | grep '[o]penclaw-tui' || true
    if pgrep -f 'openclaw-tui' >/dev/null 2>&1; then
        pkill -TERM -f 'openclaw-tui' 2>/dev/null || true
        sleep 2
        pkill -KILL -f 'openclaw-tui' 2>/dev/null || true
        echo "[clean-tui] Cleaned stale openclaw-tui processes."
    else
        echo "[clean-tui] No openclaw-tui processes running."
    fi
    print_cgroup_ram
}

cmd_start() {
    input_file="$1"
    if [ -z "$input_file" ] || [ ! -r "$input_file" ]; then
        echo "Usage: sh $0 start <queries_file> [extra runner args...]" >&2
        exit 1
    fi
    shift

    if is_running; then
        echo "[ERROR] Batch runner is already running (PID=$(cat "$PID_FILE")). Stop it first or check status." >&2
        exit 1
    fi

    rm -f "$PID_FILE"
    echo "[start] Launching detached batch runner in $WORK_DIR ..."
    # Python acquires fcntl.flock & writes its exact PID to runner.pid;
    # setsid + nohup ensures closing sandbox-webterm will NEVER kill the runner.
    nohup setsid python3 "$RUNNER_PY" \
        --input "$input_file" \
        --work-dir "$WORK_DIR" \
        --agent "${AGENT:-main}" \
        --session-mode "${SESSION_MODE:-per-task}" \
        --concurrency "${CONCURRENCY:-1}" \
        --task-timeout "${TASK_TIMEOUT:-600}" \
        --preflight-clean \
        "$@" >> "$STDOUT_LOG" 2>&1 < /dev/null &

    i=0
    while [ "$i" -lt 15 ]; do
        if is_running; then
            pid="$(cat "$PID_FILE")"
            echo "[start] Started OK! PID=$pid"
            echo "[start] Logs    : $WORK_DIR/logs/runner.log"
            echo "[start] Monitor : $WORK_DIR/logs/monitor.jsonl"
            echo "[start] Audit   : $WORK_DIR/logs/cleanup_audit.log"
            echo "[start] Results : $WORK_DIR/results/results.jsonl"
            return 0
        fi
        sleep 0.2 2>/dev/null || sleep 1
        i=$(( i + 1 ))
    done

    echo "[ERROR] Process did not stay alive or finished immediately. Last 25 lines of $STDOUT_LOG:" >&2
    tail -n 25 "$STDOUT_LOG" 2>/dev/null >&2
    exit 1
}

cmd_stop() {
    if ! is_running; then
        echo "[stop] Batch runner is not running."
        rm -f "$PID_FILE"
        return 0
    fi
    pid="$(cat "$PID_FILE")"
    echo "[stop] Sending SIGTERM to PID=$pid (will finish current task cleanly)..."
    kill -TERM "$pid" 2>/dev/null || true
    i=0
    while [ "$i" -lt 30 ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "[stop] Stopped cleanly."
            rm -f "$PID_FILE"
            return 0
        fi
        sleep 1
        i=$(( i + 1 ))
    done
    echo "[stop] Still draining in-flight task (PID=$pid). Wait or kill -9 $pid manually if needed."
}

cmd_status() {
    echo "================ OPENCLAW BATCH STATUS ================"
    if is_running; then
        echo "Runner        : RUNNING (PID=$(cat "$PID_FILE"))"
    else
        echo "Runner        : STOPPED"
    fi
    print_cgroup_ram
    echo "Disk (/home)  : $(df -Ph /home/sandbox 2>/dev/null | awk 'NR==2 {print $4 " free / " $2 " (" $5 " used)"}')"
    echo "Disk (/tmp)   : $(df -Ph /tmp 2>/dev/null | awk 'NR==2 {print $4 " free / " $2 " (" $5 " used)"}')"
    echo "Sessions dir  : $(du -sh /home/sandbox/.openclaw/agents/main/sessions 2>/dev/null | awk '{print $1}' || echo 'N/A') (PROTECTED)"
    echo "openclaw-tui  : $(pgrep -fc 'openclaw-tui' 2>/dev/null || echo 0) procs"

    db="$WORK_DIR/state/batch.db"
    if [ -r "$db" ] && command -v sqlite3 >/dev/null 2>&1; then
        echo "--- Queue Progress ($db) ---"
        sqlite3 -column -header "$db" "SELECT status, COUNT(*) AS count, ROUND(AVG(duration_sec),1) AS avg_sec FROM tasks GROUP BY status;" 2>/dev/null || true
    fi
    if [ -r "$WORK_DIR/logs/monitor.jsonl" ]; then
        echo "--- Latest Monitor Sample ---"
        tail -n 1 "$WORK_DIR/logs/monitor.jsonl"
    fi
    if [ -r "$WORK_DIR/logs/runner.log" ]; then
        echo "--- Recent Runner Log ---"
        tail -n 10 "$WORK_DIR/logs/runner.log"
    fi
}

cmd_tail() {
    tail -f "$WORK_DIR/logs/runner.log" "$WORK_DIR/logs/cleanup_audit.log" 2>/dev/null
}

case "${1:-}" in
    clean-tui) cmd_clean_tui ;;
    start)     shift; cmd_start "$@" ;;
    stop)      cmd_stop ;;
    status)    cmd_status ;;
    tail)      cmd_tail ;;
    *)
        echo "Usage: sh $0 {clean-tui|start <queries_file> [args]|status|tail|stop}" >&2
        exit 1
        ;;
esac
