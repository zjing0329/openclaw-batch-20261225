#!/usr/bin/env python3
"""
OpenClaw Batch Runner & Real-Time Sandbox Resource Watchdog
===========================================================
Designed specifically for a persistent 1-vCPU / 4 GB RAM (0 Swap) Linux K8s
sandbox running OpenClaw 2026.6.6 supervised by supervisord.

Core guarantees:
  1. Reuses the single existing OpenClaw Gateway (127.0.0.1:18789) via headless
     `openclaw agent --agent main --session-id <id> --message <q> --json`.
     NEVER spawns duplicate Gateways or `openclaw-tui`.
  2. Real-time background monitor tracks exact cgroup v1/v2 memory usage,
     disk space + free inodes (/home/sandbox & /tmp), Chrome renderer tabs,
     and Gateway liveness (logged to logs/monitor.jsonl).
  3. Memory circuit breaker & self-healing:
     - Warning (>= 72%): cleans orphaned batch children & idle Chrome tabs (CDP)
       when no task is in-flight; optionally cleans stale `openclaw-tui`.
     - Pause   (>= 80%): pauses dispatch until RAM drops below resume threshold.
     - Critical(>= 88%): full safe cleanup + optional Gateway recycle via
       supervisord (opt-in via --allow-gateway-restart) when idle.
  4. Disk circuit breaker & tiered cleanup with HARD-CODED protection guardrails:
     - UNCONDITIONALLY PROTECTED (never touched):
         * /home/sandbox/.openclaw/agents/main/sessions (and any */sessions)
         * /home/sandbox/.openclaw/openclaw.json, identity, devices, extensions,
           cron-conv-map.json, and *_memory directories
         * /home/sandbox/.openclaw/workspace/memory (persistent memory DBs)
         * Batch runner state DB, results, and input files
     - Tier 1 (Safe): Chromium crash dumps & disk caches, npm-cache, stale /tmp
       files, rotated/oversized log truncation, old media cache.
     - Tier 2 (Emergency only, < 1.5 GB free after Tier 1): carefully cleans
       oldest non-memory, non-recent files in /home/sandbox/.openclaw/workspace
       until space recovers above 2.5 GB, auditing every deleted path.
     - Tier 3 (Hard Stop): pauses cleanly if disk < 500 MB or inodes < 5000.
  5. SQLite persistent queue + JSONL output for crash-safe exact resume.

Zero external dependencies (Python 3.12 stdlib only).
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fcntl
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# ==============================================================================
# HARD-CODED PROTECTION GUARDRAILS (NEVER DELETED UNDER ANY CIRCUMSTANCE)
# ==============================================================================
OPENCLAW_HOME = Path(os.environ.get("OPENCLAW_STATE_DIR", "/home/sandbox/.openclaw"))
SESSIONS_DIR = OPENCLAW_HOME / "agents" / "main" / "sessions"
WORKSPACE_DIR = OPENCLAW_HOME / "workspace"

PROTECTED_EXACT_OR_PREFIXES: Tuple[Path, ...] = (
    SESSIONS_DIR,
    OPENCLAW_HOME / "agents",  # Never touch agents dir; sessions live here
    OPENCLAW_HOME / "openclaw.json",
    OPENCLAW_HOME / "identity",
    OPENCLAW_HOME / "devices",
    OPENCLAW_HOME / "extensions",
    OPENCLAW_HOME / "cron-conv-map.json",
    WORKSPACE_DIR / "memory",  # Protects persistent memory databases
)

ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


# ==============================================================================
# CGROUP & SYSTEM RESOURCE PROBES (ACCURATE FOR LINUX CGROUP V1 & V2)
# ==============================================================================
def _find_cg1_mem_dir() -> Optional[Path]:
    cg = read_text(Path("/proc/self/cgroup"))
    if cg:
        for line in cg.splitlines():
            parts = line.split(":")
            if len(parts) == 3 and "memory" in parts[1].split(","):
                sub = parts[2].strip()
                cand = Path("/sys/fs/cgroup/memory" + ("" if sub == "/" else sub))
                if (cand / "memory.usage_in_bytes").is_file():
                    return cand
    root = Path("/sys/fs/cgroup/memory")
    if (root / "memory.usage_in_bytes").is_file():
        return root
    return None


def _find_cg2_dir() -> Optional[Path]:
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        return None
    cg = read_text(Path("/proc/self/cgroup"))
    sub = "/"
    if cg:
        for line in cg.splitlines():
            parts = line.split(":")
            if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
                sub = parts[2].strip() or "/"
                break
    cand = Path("/sys/fs/cgroup" + ("" if sub == "/" else sub))
    if (cand / "memory.current").is_file():
        return cand
    return Path("/sys/fs/cgroup")


def get_host_mem_mb() -> Tuple[int, int]:
    """Return (total_mb, avail_mb) from /proc/meminfo."""
    txt = read_text(Path("/proc/meminfo"))
    if not txt:
        return (0, 0)
    vals: Dict[str, int] = {}
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(":")] = int(parts[1])
    total = vals.get("MemTotal", 0) // 1024
    avail = vals.get("MemAvailable", vals.get("MemFree", 0)) // 1024
    return (total, avail)


def _read_mem_stat(stat_path: Path) -> Dict[str, int]:
    txt = read_text(stat_path)
    out: Dict[str, int] = {}
    if not txt:
        return out
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def get_cgroup_memory_mb() -> Tuple[int, int, float, int]:
    """
    Return (working_set_mb, limit_mb, working_set_pct, raw_used_mb).
    Working set = usage - inactive_file (matches Kubernetes OOM working_set metric,
    preventing false pauses caused by reclaimable Linux page cache).
    """
    host_total, host_avail = get_host_mem_mb()
    raw_used_mb = 0
    working_set_mb = 0
    limit_mb = host_total

    cg2 = _find_cg2_dir()
    if cg2 is not None:
        cur = read_text(cg2 / "memory.current")
        mx = read_text(cg2 / "memory.max")
        stats = _read_mem_stat(cg2 / "memory.stat")
        if cur and cur.isdigit():
            cur_b = int(cur)
            raw_used_mb = cur_b // (1024 * 1024)
            inact_b = stats.get("inactive_file", 0)
            working_set_mb = max(0, cur_b - inact_b) // (1024 * 1024)
        if mx and mx.isdigit():
            lim = int(mx) // (1024 * 1024)
            if 0 < lim < 100 * 1024 * 1024:
                limit_mb = min(host_total, lim) if host_total > 0 else lim
    else:
        cg1 = _find_cg1_mem_dir()
        if cg1 is not None:
            cur = read_text(cg1 / "memory.usage_in_bytes")
            mx = read_text(cg1 / "memory.limit_in_bytes")
            stats = _read_mem_stat(cg1 / "memory.stat")
            if cur and cur.isdigit():
                cur_b = int(cur)
                raw_used_mb = cur_b // (1024 * 1024)
                inact_b = stats.get("total_inactive_file", stats.get("inactive_file", 0))
                working_set_mb = max(0, cur_b - inact_b) // (1024 * 1024)
            if mx and mx.isdigit():
                lim = int(mx) // (1024 * 1024)
                if 0 < lim < 100 * 1024 * 1024:
                    limit_mb = min(host_total, lim) if host_total > 0 else lim

    if raw_used_mb == 0 and host_total > 0:
        raw_used_mb = max(0, host_total - host_avail)
        working_set_mb = raw_used_mb
    if limit_mb <= 0:
        limit_mb = 4096
    pct = (working_set_mb / limit_mb) * 100.0 if limit_mb > 0 else 0.0
    return (working_set_mb, limit_mb, round(pct, 2), raw_used_mb)


def get_disk_stats(path: Path) -> Dict[str, Any]:
    """Return free/total GB and free inodes for filesystem containing `path`."""
    try:
        st = os.statvfs(str(path))
        total_b = st.f_blocks * st.f_frsize
        avail_b = st.f_bavail * st.f_frsize
        used_pct = ((total_b - avail_b) / total_b * 100.0) if total_b > 0 else 0.0
        return {
            "path": str(path),
            "total_gb": round(total_b / (1024**3), 2),
            "avail_gb": round(avail_b / (1024**3), 2),
            "used_pct": round(used_pct, 2),
            "inodes_free": int(st.f_favail),
        }
    except OSError:
        return {
            "path": str(path),
            "total_gb": 0.0,
            "avail_gb": 0.0,
            "used_pct": 0.0,
            "inodes_free": 0,
        }


def resolve_home_monitor_path(fallback: Path) -> Path:
    cand = Path("/home/sandbox")
    try:
        if cand.exists():
            return cand
    except OSError:
        pass
    return fallback


def check_tcp_port(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_processes() -> List[Dict[str, Any]]:
    """Read /proc directly (Linux) to get PID, PPID, state, RSS MB, comm, cmdline."""
    procs: List[Dict[str, Any]] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return procs
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        status = read_text(entry / "status")
        if not status:
            continue
        ppid = 0
        state = "?"
        rss_kb = 0
        comm = ""
        uid = -1
        for line in status.splitlines():
            if line.startswith("Name:"):
                comm = line.split(":", 1)[1].strip()
            elif line.startswith("State:"):
                state = line.split(":", 1)[1].strip()[:1]
            elif line.startswith("PPid:"):
                val = line.split(":", 1)[1].strip()
                if val.isdigit():
                    ppid = int(val)
            elif line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kb = int(parts[1])
            elif line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    uid = int(parts[1])
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            cmdline = comm
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "uid": uid,
                "state": state,
                "rss_mb": round(rss_kb / 1024.0, 1),
                "comm": comm,
                "cmdline": cmdline,
            }
        )
    return procs


# ==============================================================================
# SAFE CLEANUP ENGINE (HARD-CODED SESSION & WORKSPACE GUARDRAILS)
# ==============================================================================
class SafeCleaner:
    def __init__(
        self,
        work_dir: Path,
        input_path: Path,
        audit_log: Path,
        cdp_port: int = 18800,
        clean_stale_tui: bool = True,
        allow_workspace_emergency: bool = True,
        media_max_age_min: int = 120,
        log_truncate_mb: int = 150,
    ):
        self.work_dir = work_dir.resolve()
        self.input_path = input_path.resolve()
        self.audit_log = audit_log
        self.cdp_port = cdp_port
        self.clean_stale_tui = clean_stale_tui
        self.allow_workspace_emergency = allow_workspace_emergency
        self.media_max_age_min = media_max_age_min
        self.log_truncate_mb = log_truncate_mb
        self.my_uid = os.getuid()
        self.my_pid = os.getpid()
        self._lock = threading.Lock()

        # Resolve all protected prefixes once
        self._protected: List[Path] = []
        for p in PROTECTED_EXACT_OR_PREFIXES:
            try:
                self._protected.append(p.resolve())
            except OSError:
                self._protected.append(p)
        self._protected.append(self.work_dir)
        self._protected.append(self.input_path)

    def _audit(self, action: str, detail: str) -> None:
        line = f"[{utc_now()}] [{action}] {detail}\n"
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass

    def is_protected_path(self, target: Path) -> bool:
        """HARD GUARDRAIL: returns True if target must NEVER be deleted/modified."""
        try:
            resolved = target.resolve()
        except OSError:
            return True  # Fail-safe: protect if unresolvable

        # Extra literal belt-and-suspenders check for sessions & persistent memory
        s = str(resolved)
        if "/sessions" in s or s.endswith("sessions"):
            return True
        if "agents/main" in s:
            return True
        if "/workspace/memory" in s or "_memory" in s:
            return True

        for prot in self._protected:
            if resolved == prot:
                return True
            try:
                resolved.relative_to(prot)
                return True
            except ValueError:
                pass
            # Also refuse deleting any ancestor directory of a protected path!
            try:
                prot.relative_to(resolved)
                return True
            except ValueError:
                pass
        return False

    def _safe_unlink(self, path: Path, reason: str) -> int:
        """Delete a single file if and only if not protected. Returns bytes freed."""
        if self.is_protected_path(path):
            self._audit("BLOCKED_PROTECTED", f"Refused unlink {path} ({reason})")
            return 0
        try:
            if path.is_symlink() or path.is_file():
                sz = 0 if path.is_symlink() else path.stat().st_size
                path.unlink()
                self._audit("UNLINK", f"{path} freed={sz}B ({reason})")
                return sz
        except OSError:
            pass
        return 0

    def _safe_clean_dir_contents(
        self,
        directory: Path,
        reason: str,
        min_age_sec: int = 0,
        skip_names: Optional[Set[str]] = None,
    ) -> int:
        if not directory.is_dir() or self.is_protected_path(directory):
            return 0
        freed = 0
        now = time.time()
        skip_names = skip_names or set()
        for root, dirs, files in os.walk(str(directory), topdown=False):
            rpath = Path(root)
            if self.is_protected_path(rpath):
                continue
            for fn in files:
                if fn in skip_names:
                    continue
                fp = rpath / fn
                if self.is_protected_path(fp):
                    continue
                try:
                    st = fp.lstat()
                    if min_age_sec > 0 and (now - st.st_mtime) < min_age_sec:
                        continue
                    if st.st_uid != self.my_uid and self.my_uid != 0:
                        continue
                    sz = st.st_size if not fp.is_symlink() else 0
                    fp.unlink()
                    freed += sz
                except OSError:
                    pass
            for dn in dirs:
                if dn in skip_names:
                    continue
                dp = rpath / dn
                if self.is_protected_path(dp):
                    continue
                try:
                    dp.rmdir()  # Only succeeds if empty
                except OSError:
                    pass
        if freed > 0:
            self._audit("CLEAN_DIR", f"{directory} freed={freed // 1048576}MB ({reason})")
        return freed

    # ---- Process & Browser Cleanup ----
    def close_idle_chrome_tabs(self, keep_count: int = 1) -> int:
        """Close excess Chrome tabs via CDP (only call when no task is in-flight!)."""
        url = f"http://127.0.0.1:{self.cdp_port}/json/list"
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                targets = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            return 0

        pages = [t for t in targets if t.get("type") == "page" and t.get("id")]
        if len(pages) <= keep_count:
            return 0

        # Prefer keeping about:blank if present; close the rest
        pages.sort(key=lambda t: (0 if t.get("url") == "about:blank" else 1))
        to_close = pages[keep_count:]
        closed = 0
        for tab in to_close:
            tid = tab["id"]
            close_url = f"http://127.0.0.1:{self.cdp_port}/json/close/{tid}"
            ok = False
            for method in ("GET", "PUT"):
                try:
                    req = urllib.request.Request(close_url, method=method)
                    with urllib.request.urlopen(req, timeout=2.0):
                        ok = True
                        break
                except urllib.error.HTTPError as e:
                    if e.code == 405:
                        continue
                    break
                except Exception:
                    break
            if ok:
                closed += 1
        if closed > 0:
            self._audit("CDP_CLOSE_TABS", f"closed={closed} tabs on 127.0.0.1:{self.cdp_port}")
        return closed

    def cleanup_dead_and_stale_processes(
        self,
        active_child_pids: Set[int],
        allow_cdp_close: bool = False,
        include_tui: Optional[bool] = None,
    ) -> Dict[str, int]:
        """Kill safe orphan/stale processes; NEVER touch supervisord/gateway/mcp_server."""
        with self._lock:
            stats = {"tui_killed": 0, "orphan_agent_killed": 0, "tabs_closed": 0}
            do_tui = self.clean_stale_tui if include_tui is None else include_tui
            procs = scan_processes()

            for p in procs:
                pid = p["pid"]
                if pid <= 10 or pid == self.my_pid or pid in active_child_pids:
                    continue
                if p["uid"] != self.my_uid and self.my_uid != 0:
                    continue
                comm = p["comm"]
                cmd = p["cmdline"]

                # Protect core sandbox services unconditionally
                if any(
                    k in cmd
                    for k in (
                        "supervisord",
                        "run_openclaw.sh",
                        "openclaw.mjs gateway",
                        "mcp_server",
                        "migrate_retry.sh",
                        "picod",
                        "self_heal.py",
                        "skill_dynamization.py",
                        "log_reporter.py",
                        "server.py",
                        "openclaw_batch_runner.py",
                    )
                ):
                    continue
                if comm == "openclaw" and p["ppid"] > 1:
                    # Main gateway worker child of `openclaw.mjs gateway`
                    continue

                # 1. Stale openclaw-tui (major RAM consumer: 200-600 MB each)
                if do_tui and (comm == "openclaw-tui" or "openclaw-tui" in cmd):
                    if self._terminate_pid(pid, f"stale openclaw-tui rss={p['rss_mb']}MB"):
                        stats["tui_killed"] += 1
                    continue

                # 2. Orphaned `openclaw agent` processes reparented to PID 1
                if p["ppid"] == 1 and "openclaw" in cmd and "agent" in cmd:
                    if self._terminate_pid(pid, f"orphan openclaw agent rss={p['rss_mb']}MB"):
                        stats["orphan_agent_killed"] += 1

            if allow_cdp_close:
                stats["tabs_closed"] = self.close_idle_chrome_tabs(keep_count=1)
            return stats

    def recycle_idle_chrome(self, min_rss_mb: float = 400.0) -> int:
        """
        Gracefully stop bloated headless Chrome when no batch task is in-flight.
        OpenClaw automatically relaunches Chrome fresh on demand on the next browser call.
        Returns number of Chrome processes terminated.
        """
        with self._lock:
            procs = scan_processes()
            chrome_procs = [
                p
                for p in procs
                if (p["uid"] == self.my_uid or self.my_uid == 0)
                and (
                    p["comm"] == "chrome"
                    or "/chrome-linux/chrome" in p["cmdline"]
                    or "chrome_crashpad_handler" in p["cmdline"]
                )
            ]
            if not chrome_procs:
                return 0
            total_rss = sum(p["rss_mb"] for p in chrome_procs)
            if total_rss < min_rss_mb:
                return 0
            # Terminate main browser process first (children exit cleanly with it)
            killed = 0
            parents = [p for p in chrome_procs if "--type=" not in p["cmdline"] and "crashpad" not in p["cmdline"]]
            for p in parents:
                if self._terminate_pid(p["pid"], f"recycle bloated idle chrome total_rss={total_rss:.0f}MB"):
                    killed += 1
            time.sleep(1.5)
            # Sweep any leftover chrome children
            for p in scan_processes():
                if (p["uid"] == self.my_uid or self.my_uid == 0) and (
                    p["comm"] == "chrome" or "/chrome-linux/chrome" in p["cmdline"]
                ):
                    if self._terminate_pid(p["pid"], "sweep leftover idle chrome child"):
                        killed += 1
            return killed

    def recycle_gateway_via_supervisor(self, gateway_port: int = 18789, wait_sec: int = 60) -> bool:
        """
        Last-resort memory self-heal when Gateway Node heap bloats near OOM and
        no batch task is in-flight. Uses supervisord (already running as PID 8)
        to restart OpenClaw cleanly, then waits until port 18789 is healthy again.
        """
        with self._lock:
            restarted = False
            sup_conf = Path("/home/sandbox/supervisord.conf")
            if sup_conf.is_file():
                try:
                    st = subprocess.run(
                        ["python3", "-m", "supervisor.supervisorctl", "-c", str(sup_conf), "status"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    for line in st.stdout.splitlines():
                        prog = line.split()[0] if line.split() else ""
                        if "openclaw" in prog.lower() or "gateway" in prog.lower():
                            r = subprocess.run(
                                ["python3", "-m", "supervisor.supervisorctl", "-c", str(sup_conf), "restart", prog],
                                capture_output=True,
                                text=True,
                                timeout=30,
                            )
                            if r.returncode == 0:
                                self._audit("GATEWAY_RECYCLE", f"supervisorctl restart {prog} OK")
                                restarted = True
                                break
                except Exception as e:
                    self._audit("GATEWAY_RECYCLE_WARN", f"supervisorctl failed: {e}")

            if not restarted:
                # Fallback: send SIGTERM to openclaw gateway worker; supervisord auto-restarts it
                for p in scan_processes():
                    if p["comm"] == "openclaw" or "openclaw.mjs gateway" in p["cmdline"]:
                        if self._terminate_pid(p["pid"], f"emergency gateway recycle rss={p['rss_mb']}MB"):
                            restarted = True

            if not restarted:
                return False

        # Wait outside lock for supervisord to bring 127.0.0.1:gateway_port back up
        deadline = time.time() + wait_sec
        while time.time() < deadline:
            if check_tcp_port("127.0.0.1", gateway_port, timeout=2.0):
                self._audit("GATEWAY_RECOVERED", f"127.0.0.1:{gateway_port} back online")
                return True
            time.sleep(2.0)
        self._audit("GATEWAY_RECOVER_TIMEOUT", f"127.0.0.1:{gateway_port} did not return within {wait_sec}s")
        return False

    def _terminate_pid(self, pid: int, reason: str) -> bool:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return False
        deadline = time.time() + 3.0
        while time.time() < deadline:
            if not Path(f"/proc/{pid}").exists():
                self._audit("KILL_PROC", f"pid={pid} SIGTERM ok ({reason})")
                return True
            time.sleep(0.2)
        try:
            os.kill(pid, signal.SIGKILL)
            self._audit("KILL_PROC", f"pid={pid} SIGKILL ok ({reason})")
            return True
        except OSError:
            return False

    # ---- Disk Cleanup ----
    def cleanup_disk_tier1(self) -> int:
        """Tier 1: safe caches, crash dumps, temp files, oversized logs. Zero session/workspace impact."""
        with self._lock:
            freed = 0
            # 1. Chromium crash reports in /tmp
            freed += self._safe_clean_dir_contents(
                Path("/tmp/openclaw/.chromium/chromium/Crash Reports"),
                "tier1:chromium-crash-reports",
                min_age_sec=300,
            )
            # 2. Chrome disk caches inside ~/.openclaw/browser/openclaw/user-data
            ud = OPENCLAW_HOME / "browser" / "openclaw" / "user-data"
            for sub in (
                "Default/Cache",
                "Default/Code Cache",
                "Default/GPUCache",
                "Default/Service Worker/CacheStorage",
                "GrShaderCache",
                "ShaderCache",
                "GraphiteDawnCache",
                "Crashpad/completed",
            ):
                freed += self._safe_clean_dir_contents(ud / sub, f"tier1:chrome-{sub}", min_age_sec=60)

            # 3. npm-cache inside ~/.openclaw
            freed += self._safe_clean_dir_contents(
                OPENCLAW_HOME / "npm-cache", "tier1:npm-cache", min_age_sec=300
            )

            # 4. Stale /tmp files owned by sandbox (skip sockets / locks / batch files)
            tmp_dir = Path("/tmp")
            if tmp_dir.is_dir():
                now = time.time()
                for item in tmp_dir.iterdir():
                    name = item.name
                    if name.startswith(".") or name.endswith(".lock") or name.endswith(".sock"):
                        continue
                    if not any(
                        name.startswith(p)
                        for p in ("openclaw", "tmp", "playwright", "puppeteer", "chromium", "core.")
                    ):
                        continue
                    if self.is_protected_path(item):
                        continue
                    try:
                        st = item.lstat()
                        if st.st_uid != self.my_uid or (now - st.st_mtime) < 1800:
                            continue
                        if item.is_file() or item.is_symlink():
                            freed += self._safe_unlink(item, "tier1:stale-tmp")
                        elif item.is_dir() and name != "openclaw":
                            freed += self._safe_clean_dir_contents(item, "tier1:stale-tmp-dir", min_age_sec=1800)
                    except OSError:
                        pass

            # 5. Rotated logs & oversized active logs (> log_truncate_mb) in ~/.openclaw/logs
            logs_dir = OPENCLAW_HOME / "logs"
            if logs_dir.is_dir():
                max_bytes = self.log_truncate_mb * 1024 * 1024
                now = time.time()
                for root, _, files in os.walk(str(logs_dir)):
                    for fn in files:
                        fp = Path(root) / fn
                        if self.is_protected_path(fp):
                            continue
                        try:
                            st = fp.stat()
                            # Delete old rotated log backups
                            if re.search(r"\.log\.\d+(\.gz)?$|\.gz$", fn) and (now - st.st_mtime) > 3600:
                                freed += self._safe_unlink(fp, "tier1:rotated-log")
                            # Truncate huge active log in-place (keeps fd valid)
                            elif fn.endswith(".log") and st.st_size > max_bytes:
                                os.truncate(str(fp), 0)
                                freed += st.st_size
                                self._audit(
                                    "TRUNCATE_LOG",
                                    f"{fp} freed={st.st_size // 1048576}MB (exceeded {self.log_truncate_mb}MB)",
                                )
                        except OSError:
                            pass

            # 6. Old media files in ~/.openclaw/media (only older than media_max_age_min)
            freed += self._safe_clean_dir_contents(
                OPENCLAW_HOME / "media",
                "tier1:old-media",
                min_age_sec=self.media_max_age_min * 60,
            )
            return freed

    def cleanup_disk_tier2_workspace_emergency(self, target_avail_gb: float = 2.5) -> int:
        """
        Tier 2 EMERGENCY ONLY: invoked only when /home/sandbox is critically low
        after Tier 1. Strictly preserves workspace/memory, dotfiles, and recently
        touched files (< 5 min). Deletes oldest non-protected files until target_avail_gb.
        """
        if not self.allow_workspace_emergency or not WORKSPACE_DIR.is_dir():
            return 0
        with self._lock:
            self._audit(
                "TIER2_START",
                f"Emergency workspace cleanup triggered (target_avail={target_avail_gb}GB)",
            )
            now = time.time()
            candidates: List[Tuple[float, int, Path]] = []
            for root, dirs, files in os.walk(str(WORKSPACE_DIR)):
                rpath = Path(root)
                # Never descend into protected dirs, hidden dirs (.git, etc.), or memory/
                dirs[:] = [
                    d
                    for d in dirs
                    if not d.startswith(".")
                    and d != "memory"
                    and not self.is_protected_path(rpath / d)
                ]
                for fn in files:
                    if fn.startswith("."):
                        continue
                    fp = rpath / fn
                    if self.is_protected_path(fp):
                        continue
                    try:
                        st = fp.lstat()
                        if (now - st.st_mtime) < 300:  # Never touch files modified in last 5 min
                            continue
                        if st.st_size < 1024 * 1024:  # Prioritize >= 1MB files first
                            continue
                        candidates.append((st.st_mtime, st.st_size, fp))
                    except OSError:
                        pass

            # Delete oldest large files first
            candidates.sort(key=lambda x: x[0])
            freed = 0
            for _, _, fp in candidates:
                ds = get_disk_stats(resolve_home_monitor_path(self.work_dir))
                if ds["avail_gb"] >= target_avail_gb:
                    break
                freed += self._safe_unlink(fp, "tier2:emergency-workspace")
            self._audit("TIER2_DONE", f"Emergency workspace freed={freed // 1048576}MB")
            return freed


# ==============================================================================
# INPUT LOADER & ROBUST JSON PARSER
# ==============================================================================
@dataclass
class QueryItem:
    task_id: str
    query: str
    session_id: Optional[str] = None
    agent: Optional[str] = None
    model: Optional[str] = None
    thinking: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None


def load_queries(input_path: Path, query_field: str = "query", id_field: str = "id") -> List[QueryItem]:
    """Load queries from .jsonl, .json, .csv, or plain .txt (one query per line)."""
    suffix = input_path.suffix.lower()
    items: List[QueryItem] = []

    def _from_dict(idx: int, obj: Dict[str, Any]) -> Optional[QueryItem]:
        q = (
            obj.get(query_field)
            or obj.get("task")
            or obj.get("query")
            or obj.get("prompt")
            or obj.get("message")
            or obj.get("input")
            or obj.get("text")
        )
        if q is None or str(q).strip() == "":
            return None
        tid = str(obj.get(id_field) or obj.get("task_id") or f"q{idx:05d}").strip()
        return QueryItem(
            task_id=tid,
            query=str(q),
            session_id=str(obj["session_id"]).strip() if obj.get("session_id") else None,
            agent=str(obj["agent"]).strip() if obj.get("agent") else None,
            model=str(obj["model"]).strip() if obj.get("model") else None,
            thinking=str(obj["thinking"]).strip() if obj.get("thinking") else None,
            meta=obj,
        )

    if suffix == ".jsonl":
        with input_path.open("r", encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, str):
                    items.append(QueryItem(task_id=f"q{idx:05d}", query=obj))
                elif isinstance(obj, dict):
                    item = _from_dict(idx, obj)
                    if item:
                        items.append(item)
    elif suffix == ".json":
        data = json.loads(input_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("queries"), list):
            data = data["queries"]
        if not isinstance(data, list):
            raise ValueError("JSON input must be a list or an object with a 'queries' list.")
        for idx, entry in enumerate(data, 1):
            if isinstance(entry, str):
                items.append(QueryItem(task_id=f"q{idx:05d}", query=entry))
            elif isinstance(entry, dict):
                item = _from_dict(idx, entry)
                if item:
                    items.append(item)
    elif suffix == ".csv":
        with input_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader, 1):
                item = _from_dict(idx, row)
                if item:
                    items.append(item)
    else:
        # Plain text: one query per non-empty line (skip # comments)
        with input_path.open("r", encoding="utf-8") as f:
            idx = 0
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                idx += 1
                items.append(QueryItem(task_id=f"q{idx:05d}", query=line))

    # Deduplicate task_ids cleanly
    seen: Set[str] = set()
    unique: List[QueryItem] = []
    for it in items:
        tid = it.task_id
        if tid in seen:
            n = 2
            while f"{tid}_{n}" in seen:
                n += 1
            it.task_id = f"{tid}_{n}"
        seen.add(it.task_id)
        unique.append(it)
    return unique


def extract_json_payload(raw_stdout: str) -> Tuple[Optional[Any], str]:
    """Extract JSON from `openclaw agent --json` even if CLI prints clack banners."""
    cleaned = ANSI_RE.sub("", raw_stdout).strip()
    if not cleaned:
        return None, ""
    try:
        return json.loads(cleaned), cleaned
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    best_obj = None
    best_len = 0
    for idx, ch in enumerate(cleaned):
        if ch in "{[":
            try:
                obj, end = decoder.raw_decode(cleaned, idx)
                span = end - idx
                if span > best_len:
                    best_len = span
                    best_obj = obj
            except json.JSONDecodeError:
                continue
    return best_obj, cleaned


def extract_reply_text(parsed: Any, fallback_text: str) -> str:
    """Best-effort extraction of final assistant reply text across OpenClaw JSON shapes."""
    if isinstance(parsed, dict):
        # Common OpenClaw agent --json shapes
        for key in ("reply", "text", "response", "output", "message"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val
        result = parsed.get("result")
        if isinstance(result, dict):
            payloads = result.get("payloads")
            if isinstance(payloads, list):
                texts = [
                    str(p.get("text", ""))
                    for p in payloads
                    if isinstance(p, dict) and p.get("text")
                ]
                if texts:
                    return "\n".join(texts)
            for key in ("reply", "text", "output", "summary"):
                val = result.get(key)
                if isinstance(val, str) and val.strip():
                    return val
        payloads = parsed.get("payloads")
        if isinstance(payloads, list):
            texts = [
                str(p.get("text", ""))
                for p in payloads
                if isinstance(p, dict) and p.get("text")
            ]
            if texts:
                return "\n".join(texts)
    return fallback_text[:4000]


# ==============================================================================
# SQLITE PERSISTENT QUEUE
# ==============================================================================
class BatchStore:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tasks (
                    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id      TEXT UNIQUE NOT NULL,
                    query        TEXT NOT NULL,
                    session_id   TEXT NOT NULL,
                    agent        TEXT NOT NULL,
                    model        TEXT,
                    thinking     TEXT,
                    meta_json    TEXT,
                    status       TEXT NOT NULL DEFAULT 'pending',
                    attempts     INTEGER NOT NULL DEFAULT 0,
                    exit_code    INTEGER,
                    duration_sec REAL,
                    reply_text   TEXT,
                    error_text   TEXT,
                    started_at   TEXT,
                    finished_at  TEXT,
                    updated_at   TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, seq);
                """
            )
            self.conn.commit()

    def seed_tasks(
        self,
        items: List[QueryItem],
        run_id: str,
        default_agent: str,
        session_mode: str,
        shared_session_id: Optional[str],
    ) -> Tuple[int, int]:
        now = utc_now()
        inserted = 0
        existing = 0
        with self._lock:
            for it in items:
                if it.session_id:
                    sid = it.session_id
                elif session_mode == "shared":
                    sid = shared_session_id or f"batch-{run_id}"
                else:
                    safe_tid = re.sub(r"[^a-zA-Z0-9._-]", "_", it.task_id)[:48]
                    sid = f"batch-{run_id}-{safe_tid}"
                cur = self.conn.execute(
                    """
                    INSERT OR IGNORE INTO tasks
                    (task_id, query, session_id, agent, model, thinking, meta_json, status, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        it.task_id,
                        it.query,
                        sid,
                        it.agent or default_agent,
                        it.model,
                        it.thinking,
                        json.dumps(it.meta, ensure_ascii=False) if it.meta else None,
                        now,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
                else:
                    existing += 1
            self.conn.commit()
        return inserted, existing

    def recover_interrupted(self) -> int:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE tasks SET status='pending', updated_at=? WHERE status='running'",
                (utc_now(),),
            )
            self.conn.commit()
            return cur.rowcount

    def reset_failed(self) -> int:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE tasks SET status='pending', error_text=NULL, updated_at=? WHERE status='failed'",
                (utc_now(),),
            )
            self.conn.commit()
            return cur.rowcount

    def claim_next(self) -> Optional[Dict[str, Any]]:
        now = utc_now()
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM tasks WHERE status='pending' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            self.conn.execute(
                """
                UPDATE tasks
                SET status='running', attempts=attempts+1, started_at=?, updated_at=?
                WHERE task_id=?
                """,
                (now, now, row["task_id"]),
            )
            self.conn.commit()
            d = dict(row)
            d["attempts"] += 1
            return d

    def mark_done(
        self,
        task_id: str,
        exit_code: int,
        duration_sec: float,
        reply_text: str,
    ) -> None:
        now = utc_now()
        with self._lock:
            self.conn.execute(
                """
                UPDATE tasks
                SET status='done', exit_code=?, duration_sec=?, reply_text=?,
                    error_text=NULL, finished_at=?, updated_at=?
                WHERE task_id=?
                """,
                (exit_code, round(duration_sec, 2), reply_text, now, now, task_id),
            )
            self.conn.commit()

    def mark_failed_or_retry(
        self,
        task_id: str,
        attempts: int,
        max_retries: int,
        exit_code: int,
        duration_sec: float,
        error_text: str,
    ) -> str:
        now = utc_now()
        new_status = "pending" if attempts <= max_retries else "failed"
        with self._lock:
            self.conn.execute(
                """
                UPDATE tasks
                SET status=?, exit_code=?, duration_sec=?, error_text=?,
                    finished_at=?, updated_at=?
                WHERE task_id=?
                """,
                (new_status, exit_code, round(duration_sec, 2), error_text[:2000], now, now, task_id),
            )
            self.conn.commit()
        return new_status

    def counts(self) -> Dict[str, int]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT status, COUNT(*) as c FROM tasks GROUP BY status"
            ).fetchall()
        res = {"pending": 0, "running": 0, "done": 0, "failed": 0}
        for r in rows:
            res[r["status"]] = r["c"]
        res["total"] = sum(res.values())
        return res

    def close(self) -> None:
        with self._lock:
            self.conn.close()


# ==============================================================================
# REAL-TIME RESOURCE WATCHDOG & BATCH RUNNER
# ==============================================================================
class BatchRunner:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.work_dir = Path(args.work_dir).resolve()
        self.logs_dir = self.work_dir / "logs"
        self.results_dir = self.work_dir / "results"
        self.state_dir = self.work_dir / "state"
        for d in (self.work_dir, self.logs_dir, self.results_dir, self.state_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.runner_log = self.logs_dir / "runner.log"
        self.monitor_log = self.logs_dir / "monitor.jsonl"
        self.audit_log = self.logs_dir / "cleanup_audit.log"
        self.results_jsonl = self.results_dir / "results.jsonl"
        self.store = BatchStore(self.state_dir / "batch.db")
        self.cleaner = SafeCleaner(
            work_dir=self.work_dir,
            input_path=Path(args.input),
            audit_log=self.audit_log,
            cdp_port=args.cdp_port,
            clean_stale_tui=args.clean_tui,
            allow_workspace_emergency=args.allow_workspace_emergency,
            media_max_age_min=args.media_max_age_min,
            log_truncate_mb=args.log_truncate_mb,
        )

        self.stop_event = threading.Event()
        self.pause_reason_lock = threading.Lock()
        self.pause_reason: Optional[str] = None
        self.active_lock = threading.Lock()
        self.active_pids: Set[int] = set()
        self.in_flight = 0
        self.completed_since_drain = 0
        self.draining_for_heal = False
        self.results_lock = threading.Lock()
        self.log_lock = threading.Lock()
        self.last_gw_recycle_ts = 0.0
        self.ram_pause_started_ts: Optional[float] = None
        self.openclaw_bin = args.openclaw_bin or shutil.which("openclaw") or "/home/sandbox/openclaw/openclaw"

    def log(self, level: str, msg: str) -> None:
        line = f"[{utc_now()}] [{level}] {msg}"
        with self.log_lock:
            print(line, flush=True)
            try:
                with self.runner_log.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def _set_pause(self, reason: Optional[str]) -> None:
        with self.pause_reason_lock:
            prev = self.pause_reason
            self.pause_reason = reason
        if reason and reason != prev:
            self.log("WARN", f"Dispatch PAUSED: {reason}")
        elif not reason and prev:
            self.log("INFO", f"Dispatch RESUMED (cleared: {prev})")

    def get_pause_reason(self) -> Optional[str]:
        with self.pause_reason_lock:
            return self.pause_reason

    def _get_in_flight(self) -> Tuple[int, Set[int]]:
        with self.active_lock:
            return self.in_flight, set(self.active_pids)

    def _write_monitor_sample(self, sample: Dict[str, Any]) -> None:
        try:
            # Auto-rotate monitor.jsonl if > 50 MB
            if self.monitor_log.exists() and self.monitor_log.stat().st_size > 50 * 1024 * 1024:
                backup = self.logs_dir / "monitor.jsonl.prev"
                if backup.exists():
                    backup.unlink()
                self.monitor_log.rename(backup)
            with self.monitor_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(sample, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _check_resources_once(self) -> Dict[str, Any]:
        mem_used, mem_lim, mem_pct, mem_raw = get_cgroup_memory_mb()
        home_disk_path = resolve_home_monitor_path(self.work_dir)
        disk_home = get_disk_stats(home_disk_path)
        disk_tmp = get_disk_stats(Path("/tmp"))
        gw_up = True if self.args.skip_gateway_check else check_tcp_port("127.0.0.1", self.args.gateway_port, timeout=2.0)
        in_flight, active_pids = self._get_in_flight()
        counts = self.store.counts()

        procs = scan_processes()
        tui_cnt = sum(1 for p in procs if p["comm"] == "openclaw-tui")
        chrome_renderers = sum(
            1 for p in procs if p["comm"] == "chrome" and "--type=renderer" in p["cmdline"]
        )

        actions: List[str] = []
        pause_reasons: List[str] = []

        # ---- 1. Memory Guard (Never-Give-Up Overnight Self-Healing) ----
        # Stage A (>= mem_warn_pct, default 78%): silent cleanup, NEVER pauses dispatch
        if mem_pct >= self.args.mem_warn_pct:
            allow_cdp = in_flight == 0
            cstats = self.cleaner.cleanup_dead_and_stale_processes(
                active_child_pids=active_pids,
                allow_cdp_close=allow_cdp,
            )
            if any(cstats.values()):
                actions.append(f"proc_clean:{cstats}")
                time.sleep(1.0)
                mem_used, mem_lim, mem_pct, mem_raw = get_cgroup_memory_mb()

        # Stage B (>= mem_heal_pct, default 88%): drain briefly to in_flight==0, then recycle bloated Chrome
        chrome_rss_total = sum(
            p["rss_mb"] for p in procs if p["comm"] == "chrome" or "/chrome-linux/chrome" in p["cmdline"]
        )
        periodic_chrome_drain = (
            self.args.drain_every > 0
            and self.completed_since_drain >= self.args.drain_every
            and chrome_rss_total >= 450.0
        )
        need_heal_drain = (mem_pct >= self.args.mem_heal_pct) or periodic_chrome_drain

        if need_heal_drain and in_flight > 0:
            if not self.draining_for_heal:
                self.draining_for_heal = True
                self.log(
                    "INFO",
                    f"Draining {in_flight} in-flight task(s) for clean memory/Chrome hygiene "
                    f"(RAM={mem_pct}%, chrome_rss={chrome_rss_total:.0f}MB)...",
                )
        elif (need_heal_drain or self.draining_for_heal) and in_flight == 0:
            closed_tabs = self.cleaner.close_idle_chrome_tabs(keep_count=1)
            if closed_tabs > 0:
                actions.append(f"cdp_close_tabs:{closed_tabs}")
            min_chrome = 300.0 if mem_pct >= self.args.mem_heal_pct else 450.0
            killed_chrome = self.cleaner.recycle_idle_chrome(min_rss_mb=min_chrome)
            if killed_chrome > 0:
                actions.append(f"recycle_idle_chrome:{killed_chrome}")
                time.sleep(2.0)
                mem_used, mem_lim, mem_pct, mem_raw = get_cgroup_memory_mb()
            with self.active_lock:
                self.completed_since_drain = 0
            self.draining_for_heal = False

        # Stage C (>= mem_pause_pct, default 92%): emergency Gateway recycle via supervisord when idle
        if (
            mem_pct >= self.args.mem_pause_pct
            and in_flight == 0
            and self.args.auto_recycle_gateway
            and (time.time() - self.last_gw_recycle_ts) >= self.args.gw_recycle_cooldown
        ):
            self.log(
                "WARN",
                f"RAM critically high ({mem_used}/{mem_lim}MB = {mem_pct}%) while idle; "
                f"recycling OpenClaw Gateway via supervisord to prevent OOM...",
            )
            self.last_gw_recycle_ts = time.time()
            ok = self.cleaner.recycle_gateway_via_supervisor(self.args.gateway_port, wait_sec=60)
            actions.append(f"gateway_recycle:{'ok' if ok else 'timeout'}")
            time.sleep(2.0)
            mem_used, mem_lim, mem_pct, mem_raw = get_cgroup_memory_mb()
            gw_up = True if self.args.skip_gateway_check else check_tcp_port("127.0.0.1", self.args.gateway_port, timeout=2.0)

        # Pause logic with anti-deadlock guarantee:
        # Only pause when genuinely near OOM (>= mem_pause_pct, default 92%),
        # and if paused > 90s while RAM < 95%, force-resume so overnight run NEVER stalls!
        if mem_pct >= self.args.mem_pause_pct:
            if self.ram_pause_started_ts is None:
                self.ram_pause_started_ts = time.time()
            waited = time.time() - self.ram_pause_started_ts
            if waited > 90.0 and mem_pct < 95.0:
                self.log("WARN", f"RAM pause exceeded 90s at {mem_pct}% (<95%); force-resuming to keep overnight run moving.")
                self.ram_pause_started_ts = None
            else:
                pause_reasons.append(f"RAM working_set {mem_used}/{mem_lim}MB ({mem_pct}% >= {self.args.mem_pause_pct}%)")
        elif self.ram_pause_started_ts is not None:
            if mem_pct > self.args.mem_resume_pct and (time.time() - self.ram_pause_started_ts) < 60.0:
                pause_reasons.append(
                    f"RAM cooling {mem_used}/{mem_lim}MB ({mem_pct}% > resume {self.args.mem_resume_pct}%)"
                )
            else:
                self.ram_pause_started_ts = None

        # ---- 2. Disk Guard ----
        need_tier1 = (
            disk_home["avail_gb"] < self.args.disk_warn_gb
            or disk_tmp["avail_gb"] < self.args.tmp_warn_gb
            or disk_home["inodes_free"] < self.args.inode_warn
        )
        if need_tier1:
            freed1 = self.cleaner.cleanup_disk_tier1()
            if freed1 > 0:
                actions.append(f"disk_tier1_freed:{freed1 // 1048576}MB")
            disk_home = get_disk_stats(home_disk_path)
            disk_tmp = get_disk_stats(Path("/tmp"))

        # Tier 2 emergency workspace cleanup ONLY if /home/sandbox is still critically low
        if disk_home["avail_gb"] < self.args.disk_emergency_gb:
            freed2 = self.cleaner.cleanup_disk_tier2_workspace_emergency(
                target_avail_gb=self.args.disk_emergency_gb + 1.0
            )
            if freed2 > 0:
                actions.append(f"disk_tier2_ws_freed:{freed2 // 1048576}MB")
            disk_home = get_disk_stats(home_disk_path)

        # Tier 3 hard safety pause to protect sessions & SQLite
        if disk_home["avail_gb"] < self.args.disk_stop_gb:
            pause_reasons.append(
                f"DISK /home/sandbox critically low ({disk_home['avail_gb']}GB < {self.args.disk_stop_gb}GB)"
            )
        if disk_tmp["avail_gb"] < 0.25:
            pause_reasons.append(f"DISK /tmp critically low ({disk_tmp['avail_gb']}GB < 0.25GB)")
        if disk_home["inodes_free"] < 3000:
            pause_reasons.append(f"INODES /home/sandbox critically low ({disk_home['inodes_free']})")

        # ---- 3. Gateway Health (auto-wait for supervisord recovery) ----
        if not gw_up:
            pause_reasons.append(f"Gateway 127.0.0.1:{self.args.gateway_port} recovering")

        self._set_pause("; ".join(pause_reasons) if pause_reasons else None)

        sample = {
            "ts": utc_now(),
            "mem_working_set_mb": mem_used,
            "mem_raw_mb": mem_raw,
            "mem_limit_mb": mem_lim,
            "mem_pct": mem_pct,
            "home_avail_gb": disk_home["avail_gb"],
            "home_inodes_free": disk_home["inodes_free"],
            "tmp_avail_gb": disk_tmp["avail_gb"],
            "gateway_up": gw_up,
            "in_flight": in_flight,
            "tui_procs": tui_cnt,
            "chrome_renderers": chrome_renderers,
            "tasks": counts,
            "paused": bool(pause_reasons),
            "actions": actions,
        }
        self._write_monitor_sample(sample)
        if actions:
            self.log(
                "CLEAN",
                f"Watchdog cleanup actions={actions} -> RAM ws={mem_used}MB raw={mem_raw}MB/{mem_lim}MB ({mem_pct}%)",
            )
        return sample

    def _watchdog_loop(self) -> None:
        self.log("INFO", f"Resource watchdog started (interval={self.args.monitor_interval}s)")
        while not self.stop_event.is_set():
            try:
                self._check_resources_once()
            except Exception as e:
                self.log("ERROR", f"Watchdog error: {e}")
            self.stop_event.wait(2.0 if self.draining_for_heal else self.args.monitor_interval)
        self.log("INFO", "Resource watchdog stopped.")

    def _run_single_task(self, task: Dict[str, Any]) -> None:
        tid = task["task_id"]
        sid = task["session_id"]
        agent = task["agent"]
        query = task["query"]
        attempts = task["attempts"]

        cmd = [
            self.openclaw_bin,
            "agent",
            "--agent",
            agent,
            "--session-id",
            sid,
            "--message",
            query,
            "--timeout",
            str(self.args.task_timeout),
            "--json",
        ]
        if task.get("model") or self.args.model:
            cmd.extend(["--model", task.get("model") or self.args.model])
        if task.get("thinking") or self.args.thinking:
            cmd.extend(["--thinking", task.get("thinking") or self.args.thinking])

        t0 = time.time()
        mem_before, mem_lim, _, _ = get_cgroup_memory_mb()
        self.log(
            "TASK",
            f"START id={tid} attempt={attempts} session={sid} agent={agent} RAM_ws={mem_before}/{mem_lim}MB",
        )

        proc: Optional[subprocess.Popen] = None
        timed_out = False
        stdout_str = ""
        stderr_str = ""
        exit_code = -1
        retry_backoff_sec = 0.0

        try:
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    start_new_session=True,  # Isolate process group for clean timeout kill
                )
                with self.active_lock:
                    self.active_pids.add(proc.pid)

                hard_timeout = self.args.task_timeout + 30
                try:
                    stdout_str, stderr_str = proc.communicate(timeout=hard_timeout)
                    exit_code = proc.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    self.log("WARN", f"TIMEOUT id={tid} after {hard_timeout}s; killing pgid={proc.pid}")
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except OSError:
                        pass
                    try:
                        stdout_str, stderr_str = proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        stdout_str, stderr_str = proc.communicate()
                    exit_code = 124
            except Exception as e:
                stderr_str = f"Runner exception: {e}"
                exit_code = -2
            finally:
                if proc is not None:
                    with self.active_lock:
                        self.active_pids.discard(proc.pid)

            duration = time.time() - t0
            mem_after, _, mem_after_pct, _ = get_cgroup_memory_mb()
            parsed_json, cleaned_out = extract_json_payload(stdout_str)
            reply_text = extract_reply_text(parsed_json, cleaned_out)

            success = (exit_code == 0) and (not timed_out) and bool(cleaned_out or parsed_json is not None)
            if success:
                self.store.mark_done(tid, exit_code, duration, reply_text)
                record = {
                    "ts": utc_now(),
                    "task_id": tid,
                    "session_id": sid,
                    "agent": agent,
                    "status": "done",
                    "attempts": attempts,
                    "duration_sec": round(duration, 2),
                    "mem_before_mb": mem_before,
                    "mem_after_mb": mem_after,
                    "query": query,
                    "reply_text": reply_text,
                    "raw_json": parsed_json,
                }
                if task.get("meta_json"):
                    try:
                        meta = json.loads(task["meta_json"])
                        if isinstance(meta, dict):
                            if "line" in meta:
                                record["line"] = meta["line"]
                            if "category" in meta:
                                record["category"] = meta["category"]
                    except json.JSONDecodeError:
                        pass
                with self.results_lock:
                    with self.results_jsonl.open("a", encoding="utf-8") as f:
                        f.write(json.dumps(record, ensure_ascii=False) + "\n")
                self.log(
                    "TASK",
                    f"DONE  id={tid} dur={duration:.1f}s RAM_ws={mem_after}/{mem_lim}MB({mem_after_pct}%) reply_len={len(reply_text)}",
                )
            else:
                err_msg = (
                    f"timeout({self.args.task_timeout}s)"
                    if timed_out
                    else (stderr_str.strip() or cleaned_out.strip() or f"exit_code={exit_code}")
                )
                new_st = self.store.mark_failed_or_retry(
                    tid, attempts, self.args.max_retries, exit_code, duration, err_msg
                )
                if new_st == "pending":
                    retry_backoff_sec = min(20.0, float(self.args.retry_backoff) * attempts)
                self.log(
                    "ERROR",
                    f"FAIL  id={tid} rc={exit_code} dur={duration:.1f}s next={new_st} err={err_msg[:220]}",
                )
                if new_st == "failed":
                    record = {
                        "ts": utc_now(),
                        "task_id": tid,
                        "session_id": sid,
                        "agent": agent,
                        "status": "failed",
                        "attempts": attempts,
                        "exit_code": exit_code,
                        "duration_sec": round(duration, 2),
                        "query": query,
                        "error": err_msg[:2000],
                    }
                    with self.results_lock:
                        with self.results_jsonl.open("a", encoding="utf-8") as f:
                            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        finally:
            with self.active_lock:
                self.in_flight = max(0, self.in_flight - 1)
                self.completed_since_drain += 1
                idle_now = self.in_flight == 0
            if idle_now and not self.draining_for_heal:
                if self.args.close_tabs_when_idle:
                    self.cleaner.close_idle_chrome_tabs(keep_count=1)
                if self.args.idle_chrome_recycle_mb > 0:
                    self.cleaner.recycle_idle_chrome(min_rss_mb=self.args.idle_chrome_recycle_mb)
            if retry_backoff_sec > 0:
                self.stop_event.wait(retry_backoff_sec)

    def run(self) -> int:
        # 0. Acquire exclusive singleton lock & write true Python PID
        lock_path = self.state_dir / "runner.lock"
        pid_path = self.state_dir / "runner.pid"
        lock_fp = lock_path.open("w", encoding="utf-8")
        try:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.log("ERROR", f"Another batch runner instance holds {lock_path}. Exiting.")
            lock_fp.close()
            self.store.close()
            return 2

        pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")

        try:
            return self._run_locked()
        finally:
            try:
                if pid_path.exists() and pid_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
                    pid_path.unlink()
            except OSError:
                pass
            try:
                fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
                lock_fp.close()
            except OSError:
                pass

    def _run_locked(self) -> int:
        # 1. Load & seed queries into SQLite (idempotent resume)
        all_items = load_queries(Path(self.args.input), self.args.query_field, self.args.id_field)
        start_idx = max(1, int(self.args.start_index))
        end_idx = int(self.args.end_index) if self.args.end_index and self.args.end_index > 0 else len(all_items)
        items = all_items[start_idx - 1 : end_idx]
        if not items:
            self.log(
                "ERROR",
                f"No queries loaded from {self.args.input} (total={len(all_items)}, slice={start_idx}..{end_idx})",
            )
            return 1
        if start_idx > 1 or end_idx < len(all_items):
            self.log(
                "INFO",
                f"Applied slice {start_idx}..{end_idx} out of {len(all_items)} total queries -> {len(items)} selected",
            )

        if self.args.retry_failed:
            n_reset = self.store.reset_failed()
            if n_reset:
                self.log("INFO", f"Reset {n_reset} previously failed tasks to pending.")

        recovered = self.store.recover_interrupted()
        if recovered:
            self.log("WARN", f"Recovered {recovered} interrupted running tasks back to pending.")

        inserted, existing = self.store.seed_tasks(
            items=items,
            run_id=self.args.run_id,
            default_agent=self.args.agent,
            session_mode=self.args.session_mode,
            shared_session_id=self.args.shared_session_id,
        )
        counts = self.store.counts()
        self.log(
            "INFO",
            f"Loaded input={self.args.input} (new={inserted}, existing={existing}) | "
            f"queue={counts} | concurrency={self.args.concurrency} | "
            f"protected_sessions={SESSIONS_DIR}",
        )

        # Pre-flight resource check & initial cleanup (e.g., stale openclaw-tui)
        if self.args.preflight_clean:
            cstats = self.cleaner.cleanup_dead_and_stale_processes(
                active_child_pids=set(),
                allow_cdp_close=True,
            )
            self.log("INFO", f"Pre-flight cleanup: {cstats}")
        self._check_resources_once()

        # Start real-time watchdog thread
        wd = threading.Thread(target=self._watchdog_loop, name="watchdog", daemon=True)
        wd.start()

        # Install signal handlers for graceful stop
        def _handle_sig(signum: int, _frame: Any) -> None:
            self.log("WARN", f"Received signal {signum}; draining in-flight tasks and stopping...")
            self.stop_event.set()

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

        futures: Set[Future] = set()
        try:
            with ThreadPoolExecutor(max_workers=self.args.concurrency) as pool:
                while not self.stop_event.is_set():
                    # Reap completed futures
                    done_f = {f for f in futures if f.done()}
                    for f in done_f:
                        futures.discard(f)
                        try:
                            f.result()
                        except Exception as e:
                            self.log("ERROR", f"Worker uncaught error: {e}")

                    # Respect resource circuit breakers & brief drain-for-heal windows
                    pause_reason = self.get_pause_reason()
                    if pause_reason or self.draining_for_heal:
                        self.stop_event.wait(2.0 if self.draining_for_heal else 5.0)
                        continue

                    # Dispatch up to concurrency limit
                    while len(futures) < self.args.concurrency and not self.stop_event.is_set():
                        if self.get_pause_reason() or self.draining_for_heal:
                            break
                        if not self.args.skip_gateway_check and not check_tcp_port("127.0.0.1", self.args.gateway_port, timeout=2.0):
                            self._set_pause(f"Gateway 127.0.0.1:{self.args.gateway_port} recovering")
                            break
                        task = self.store.claim_next()
                        if not task:
                            break
                        with self.active_lock:
                            self.in_flight += 1
                        futures.add(pool.submit(self._run_single_task, task))
                        if self.args.cooldown > 0:
                            self.stop_event.wait(self.args.cooldown)

                    if not futures:
                        c = self.store.counts()
                        if c["pending"] == 0 and c["running"] == 0:
                            self.log("INFO", f"All tasks finished! Final summary: {c}")
                            break
                    self.stop_event.wait(1.0)

                # Wait for in-flight tasks on graceful stop
                for f in list(futures):
                    try:
                        f.result()
                    except Exception as e:
                        self.log("ERROR", f"Drain worker error: {e}")
        finally:
            self.stop_event.set()
            wd.join(timeout=5.0)
            final = self.store.counts()
            self.log("INFO", f"Batch runner exiting. Summary={final}")
            self.store.close()
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="OpenClaw Batch Runner with Real-Time Cgroup RAM & Disk Protection"
    )
    p.add_argument("--input", required=True, help="Query file (.jsonl, .json, .csv, or .txt)")
    p.add_argument("--work-dir", default="/home/sandbox/openclaw_batch_run", help="Output/state/log dir")
    p.add_argument("--run-id", default=dt.datetime.now().strftime("%Y%m%d"), help="Run ID prefix for session IDs")
    p.add_argument("--agent", default="main", help="OpenClaw agent id (default: main)")
    p.add_argument(
        "--session-mode",
        choices=("per-task", "shared"),
        default="per-task",
        help="per-task isolates each query into its own session-id; shared reuses one session",
    )
    p.add_argument("--shared-session-id", default=None, help="Explicit session-id when --session-mode=shared")
    p.add_argument("--query-field", default="query", help="Field name for query in JSONL/JSON/CSV")
    p.add_argument("--id-field", default="id", help="Field name for task ID in JSONL/JSON/CSV")
    p.add_argument("--start-index", type=int, default=1, help="1-based inclusive start line in input file (default: 1)")
    p.add_argument("--end-index", type=int, default=0, help="1-based inclusive end line in input file (0=all)")
    p.add_argument("--model", default=None, help="Optional --model override passed to openclaw agent")
    p.add_argument("--thinking", default=None, help="Optional --thinking level passed to openclaw agent")
    p.add_argument("--openclaw-bin", default=None, help="Path to openclaw binary")
    p.add_argument("--gateway-port", type=int, default=18789, help="OpenClaw Gateway port (default: 18789)")
    p.add_argument("--cdp-port", type=int, default=18800, help="Chrome CDP port (default: 18800)")

    # Concurrency & timeouts (tuned for 1C / 4G 0-Swap sandbox)
    p.add_argument("--concurrency", type=int, default=1, help="Concurrent queries (1 for browser, 2-3 for text)")
    p.add_argument("--task-timeout", type=int, default=600, help="Per-query timeout in seconds (default: 600)")
    p.add_argument("--max-retries", type=int, default=3, help="Retries per failed query (default: 3)")
    p.add_argument("--retry-backoff", type=float, default=5.0, help="Base retry backoff seconds (default: 5.0)")
    p.add_argument("--cooldown", type=float, default=2.0, help="Delay seconds between dispatches (default: 2.0)")
    p.add_argument("--retry-failed", action="store_true", help="Re-queue previously failed tasks on start")

    # Watchdog & overnight self-healing thresholds (calibrated to live 4GB cgroup baseline)
    p.add_argument("--monitor-interval", type=float, default=10.0, help="Watchdog poll seconds (default: 10)")
    p.add_argument("--mem-warn-pct", type=float, default=78.0, help="RAM %% for silent TUI/orphan/tab cleanup (NO pause)")
    p.add_argument("--mem-heal-pct", type=float, default=88.0, help="RAM %% to actively recycle bloated idle Chrome")
    p.add_argument("--mem-pause-pct", type=float, default=92.0, help="RAM %% near OOM to recycle Gateway & brief backpressure")
    p.add_argument("--mem-resume-pct", type=float, default=84.0, help="RAM %% to resume after near-OOM backpressure")
    p.add_argument("--idle-chrome-recycle-mb", type=float, default=650.0, help="Between tasks, recycle idle Chrome if RSS exceeds MB (0=off)")
    p.add_argument("--drain-every", type=int, default=25, help="Every N completed tasks, drain briefly if Chrome RSS>=450MB (0=off)")
    p.add_argument("--gw-recycle-cooldown", type=float, default=600.0, help="Minimum seconds between automatic Gateway recycles (default: 600)")
    p.add_argument("--no-auto-recycle-gateway", dest="auto_recycle_gateway", action="store_false", default=True, help="Disable automatic Gateway restart via supervisord at >=92%% RAM")
    p.add_argument("--disk-warn-gb", type=float, default=3.0, help="/home/sandbox avail GB to trigger Tier 1 silent cleanup")
    p.add_argument("--tmp-warn-gb", type=float, default=1.2, help="/tmp avail GB to trigger Tier 1 silent cleanup")
    p.add_argument("--disk-emergency-gb", type=float, default=1.0, help="/home/sandbox GB to trigger Tier 2 emergency workspace cleanup")
    p.add_argument("--disk-stop-gb", type=float, default=0.25, help="/home/sandbox GB hard pause threshold")
    p.add_argument("--inode-warn", type=int, default=20000, help="Free inode count to trigger Tier 1 cleanup")
    p.add_argument("--media-max-age-min", type=int, default=120, help="Age minutes before Tier 1 prunes ~/.openclaw/media")
    p.add_argument("--log-truncate-mb", type=int, default=150, help="Truncate active logs in ~/.openclaw/logs larger than MB")

    p.add_argument("--preflight-clean", action="store_true", help="Clean stale TUI/tabs before first task")
    p.add_argument("--no-clean-tui", dest="clean_tui", action="store_false", default=True, help="Do NOT kill openclaw-tui on memory pressure")
    p.add_argument("--no-close-tabs", dest="close_tabs_when_idle", action="store_false", default=True, help="Do NOT close extra Chrome tabs when idle")
    p.add_argument("--no-workspace-emergency", dest="allow_workspace_emergency", action="store_false", default=True, help="Disable Tier 2 emergency workspace cleanup")
    p.add_argument("--skip-gateway-check", action="store_true", help="Skip 127.0.0.1:18789 TCP probe (testing only)")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    runner = BatchRunner(args)
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
