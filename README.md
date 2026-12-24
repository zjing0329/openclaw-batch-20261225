# OpenClaw Overnight Batch Runner (2-Sandbox Sharded)

Resilient, zero-dependency (Python 3.12 stdlib) overnight batch runner tuned for 1 vCPU / 4 GB RAM (0 Swap) Linux sandboxes running OpenClaw Gateway under `supervisord`.

## Highlights
- **Stratified 2-Sandbox Split**: 1,025 queries evenly split across all 18 categories into `data/shard_1.jsonl` (513 tasks) and `data/shard_2.jsonl` (512 tasks), interleaved round-robin for balanced runtime.
- **Session & Memory Hard Guardrails**:
  - `/home/sandbox/.openclaw/agents/main/sessions` is **code-level hard-protected** and never modified or deleted.
  - `/home/sandbox/.openclaw/workspace/memory` and core OpenClaw configs/extensions are hard-protected.
- **Overnight Self-Healing (Never Stalls)**:
  - Pre-flight cleans stale `openclaw-tui` processes to maximize available RAM.
  - Real-time cgroup `working_set` monitor (`usage - total_inactive_file`) performs silent cleanup at `>=78%`, brief drain + idle Chrome recycle at `>=88%`, and `supervisord` Gateway recycle at `>=92%` with a 90s anti-deadlock guarantee.
  - Disk Tier 1 cleans caches/logs at `<3 GB`; Tier 2 only cleans oldest non-memory workspace files at `<1 GB`.
  - Crash-safe SQLite queue (`state/batch.db`) + streaming JSONL results (`results/results.jsonl`), persisted outside the repo directory so re-running is always resume-safe.

## Quick Start

### Sandbox 1 (Shard 1 — 513 tasks)
```bash
rm -rf /home/sandbox/oc_batch_repo && git clone --depth 1 https://github.com/zjing0329/openclaw-batch-20261225.git /home/sandbox/oc_batch_repo && sh /home/sandbox/oc_batch_repo/run_shard.sh 1
```

### Sandbox 2 (Shard 2 — 512 tasks)
```bash
rm -rf /home/sandbox/oc_batch_repo && git clone --depth 1 https://github.com/zjing0329/openclaw-batch-20261225.git /home/sandbox/oc_batch_repo && sh /home/sandbox/oc_batch_repo/run_shard.sh 2
```

### Check Status / Tail Logs / Stop
```bash
# Replace shard1 with shard2 on Sandbox 2
WORK_DIR=/home/sandbox/openclaw_batch_shard1 sh /home/sandbox/oc_batch_repo/batch_ctl.sh status
WORK_DIR=/home/sandbox/openclaw_batch_shard1 sh /home/sandbox/oc_batch_repo/batch_ctl.sh tail
WORK_DIR=/home/sandbox/openclaw_batch_shard1 sh /home/sandbox/oc_batch_repo/batch_ctl.sh stop
```
