"""Read-only Linux /sys/fs/resctrl and /proc collector.

Written strictly from scratch using documented Linux kernel interfaces:
  - /sys/fs/resctrl/info/L3/{cbm_mask,min_cbm_bits,num_closids}
  - /sys/fs/resctrl/{schemata,tasks} and immediate child control groups
  - /proc/<tid>/{comm,cmdline,status}
  - uname / /proc/cpuinfo / lscpu (optional read-only fallback)

Performs zero filesystem writes, zero kernel calls beyond standard read-only
file inspection, and zero network requests.
"""
from __future__ import annotations

import datetime as _dt
import os
import platform
import subprocess
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import FOOTER_LINE, __version__


@dataclass
class HostInfo:
    hostname: str
    kernel: str
    arch: str
    cpu_model: str
    logical_cpus: int
    sockets: int
    resctrl_mounted: bool
    l3_cbm_mask_hex: str
    l3_way_count: int
    l3_min_cbm_bits: int
    num_closids: int


@dataclass
class ControlGroup:
    name: str
    is_root: bool
    schemata_l3: Dict[str, str]
    way_count: int
    share_pct: float
    total_tids: int
    user_tids: int
    kernel_tids: int
    unique_pids: int


@dataclass
class LeakingProcess:
    pid: int
    comm: str
    cmdline: str
    user: str
    thread_count_in_root: int
    total_threads_seen: int
    group_name: str = "/"


@dataclass
class AuditResult:
    tool: str
    version: str
    generated_at_utc: str
    mode: str
    read_only: bool
    verdict: str
    verdict_reason: str
    host: HostInfo
    coverage_pct: float
    total_user_tids: int
    confined_user_tids: int
    leaked_root_user_tids: int
    kernel_tids_ignored: int
    groups: List[ControlGroup] = field(default_factory=list)
    leaking_processes: List[LeakingProcess] = field(default_factory=list)
    overlaps: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    footer: str = FOOTER_LINE

    def to_dict(self) -> dict:
        return asdict(self)


def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _parse_hex_mask(raw: str) -> int:
    s = raw.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return 0


def _popcount(val: int) -> int:
    return bin(val & ((1 << 64) - 1)).count("1")


def _parse_l3_schemata(text: Optional[str]) -> Dict[str, str]:
    """Parse Linux resctrl schemata lines like `L3:0=fff;1=fff`."""
    out: Dict[str, str] = {}
    if not text:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or not line.startswith("L3:"):
            continue
        payload = line.split(":", 1)[1].strip()
        for part in payload.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            dom, mask = part.split("=", 1)
            out[dom.strip()] = mask.strip().lower()
        break
    return out


def _read_tasks_file(path: Path) -> List[int]:
    text = _read_text(path)
    if not text:
        return []
    tids: List[int] = []
    for line in text.splitlines():
        line = line.strip()
        if line.isdigit():
            tids.append(int(line))
    return tids


def _inspect_proc_task(proc_root: Path, tid: int) -> Tuple[int, str, str, str, bool]:
    """Return (tgid, comm, cmdline, uid_str, is_kernel_thread)."""
    tdir = proc_root / str(tid)
    status_txt = _read_text(tdir / "status")
    comm = (_read_text(tdir / "comm") or "").strip()
    cmdline_raw = None
    try:
        raw_bytes = (tdir / "cmdline").read_bytes()
        cmdline_raw = raw_bytes
    except OSError:
        cmdline_raw = None

    tgid = tid
    ppid = -1
    uid_str = "unknown"
    is_kthread = False

    if status_txt:
        for line in status_txt.splitlines():
            if line.startswith("Tgid:"):
                val = line.split(":", 1)[1].strip()
                if val.isdigit():
                    tgid = int(val)
            elif line.startswith("PPid:"):
                val = line.split(":", 1)[1].strip()
                if val.isdigit():
                    ppid = int(val)
            elif line.startswith("Uid:"):
                parts = line.split(":", 1)[1].strip().split()
                if parts:
                    uid_str = f"uid:{parts[0]}"
            elif line.startswith("Kthread:"):
                val = line.split(":", 1)[1].strip()
                if val == "1":
                    is_kthread = True
            elif not comm and line.startswith("Name:"):
                comm = line.split(":", 1)[1].strip()

    if cmdline_raw is not None:
        cleaned = " ".join(
            part.decode("utf-8", errors="replace")
            for part in cmdline_raw.split(b"\x00")
            if part
        ).strip()
    else:
        cleaned = ""

    # Standard Linux heuristic: kernel threads have empty cmdline and either Kthread:1,
    # pid==2 (kthreadd), or PPid==2.
    if not cleaned and (is_kthread or tgid == 2 or ppid == 2):
        is_kthread = True

    if not comm:
        comm = f"tid-{tid}"
    if not cleaned:
        cleaned = f"[{comm}]" if is_kthread else comm

    return tgid, comm, cleaned, uid_str, is_kthread


def _detect_cpu_and_sockets(proc_root: Path) -> Tuple[str, int, int]:
    model = platform.processor() or "Unknown CPU"
    logical_cpus = os.cpu_count() or 1
    sockets = 1

    cpuinfo = _read_text(proc_root / "cpuinfo")
    if cpuinfo:
        phys_ids = set()
        found_model = None
        count = 0
        for line in cpuinfo.splitlines():
            if line.startswith("processor"):
                count += 1
            elif line.startswith("model name") and not found_model and ":" in line:
                found_model = line.split(":", 1)[1].strip()
            elif line.startswith("physical id") and ":" in line:
                phys_ids.add(line.split(":", 1)[1].strip())
        if found_model:
            model = found_model
        if count > 0:
            logical_cpus = count
        if phys_ids:
            sockets = len(phys_ids)
        return model, logical_cpus, sockets

    # Fallback read-only lscpu if /proc/cpuinfo is absent (non-Linux dev machines)
    try:
        out = subprocess.check_output(["lscpu"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            if line.startswith("Model name:") and ":" in line:
                model = line.split(":", 1)[1].strip()
            elif line.startswith("Socket(s):") and ":" in line:
                val = line.split(":", 1)[1].strip()
                if val.isdigit():
                    sockets = int(val)
    except (OSError, subprocess.SubprocessError):
        pass

    return model, logical_cpus, sockets


def _detect_overlaps(groups: List[ControlGroup], full_mask: int) -> List[str]:
    notes: List[str] = []
    if full_mask <= 0:
        return notes
    child_groups = [g for g in groups if not g.is_root and g.schemata_l3]
    root_group = next((g for g in groups if g.is_root), None)

    if root_group and root_group.user_tids > 0 and root_group.schemata_l3 and child_groups:
        root_first_mask = _parse_hex_mask(next(iter(root_group.schemata_l3.values())))
        for cg in child_groups:
            cg_first_mask = _parse_hex_mask(next(iter(cg.schemata_l3.values())))
            overlap_ways = _popcount(root_first_mask & cg_first_mask)
            if overlap_ways > 0:
                notes.append(
                    f"Root group '/' ({root_group.user_tids} user threads, mask 0x{root_first_mask:x}) "
                    f"overlaps {overlap_ways} L3 way(s) with '{cg.name}' (mask 0x{cg_first_mask:x})."
                )
    return notes


def _build_recommendations(
    resctrl_mounted: bool,
    verdict: str,
    leaked_tids: int,
    overlaps: List[str],
    top_leaks: List[LeakingProcess],
) -> List[str]:
    recs: List[str] = []
    if not resctrl_mounted:
        recs.append(
            "Mount the Linux resctrl filesystem (mount -t resctrl resctrl /sys/fs/resctrl) "
            "on a bare-metal host with L3 cache allocation enabled in BIOS/kernel."
        )
        return recs
    if verdict == "UNCONFINED":
        recs.append(
            "No child resctrl control groups are active: 100% of user-space workloads share the root "
            "L3 cache mask. Create dedicated control groups or use an automated isolation controller."
        )
    elif verdict == "PARTIAL_LEAK":
        top_names = ", ".join(p.comm for p in top_leaks[:3])
        recs.append(
            f"{leaked_tids} user-space thread(s) are leaking in root '/' ({top_names or 'unassigned'}). "
            "Move noisy/background workloads out of '/' and narrow the root L3 mask so new spawns cannot evict latency-sensitive services."
        )
    else:
        recs.append(
            "All observed user-space threads are assigned to explicit control groups. "
            "Re-run periodically after service restarts or rolling deploys to catch newly spawned root leaks."
        )
    if overlaps:
        recs.append(
            "Root group L3 bitmask currently overlaps child control groups — any thread falling back to '/' can evict protected cache ways."
        )
    return recs


def collect_live(
    resctrl_root: str = "/sys/fs/resctrl",
    proc_root: str = "/proc",
    top_n: int = 15,
) -> AuditResult:
    """Inspect a live Linux host (or fixture directory) strictly read-only."""
    rpath = Path(resctrl_root)
    ppath = Path(proc_root)
    now_utc = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    model, logical_cpus, sockets = _detect_cpu_and_sockets(ppath)
    cbm_raw = _read_text(rpath / "info" / "L3" / "cbm_mask")
    min_bits_raw = _read_text(rpath / "info" / "L3" / "min_cbm_bits")
    closids_raw = _read_text(rpath / "info" / "L3" / "num_closids")

    resctrl_mounted = cbm_raw is not None and (rpath / "tasks").is_file()
    full_mask = _parse_hex_mask(cbm_raw) if cbm_raw else 0
    way_count = _popcount(full_mask)
    min_cbm_bits = int(min_bits_raw.strip()) if (min_bits_raw and min_bits_raw.strip().isdigit()) else 0
    num_closids = int(closids_raw.strip()) if (closids_raw and closids_raw.strip().isdigit()) else 0

    host = HostInfo(
        hostname=platform.node() or "unknown-host",
        kernel=f"{platform.system()} {platform.release()}",
        arch=platform.machine() or "unknown",
        cpu_model=model,
        logical_cpus=logical_cpus,
        sockets=sockets,
        resctrl_mounted=resctrl_mounted,
        l3_cbm_mask_hex=f"0x{full_mask:x}" if full_mask else "0x0",
        l3_way_count=way_count,
        l3_min_cbm_bits=min_cbm_bits,
        num_closids=num_closids,
    )

    if not resctrl_mounted:
        return AuditResult(
            tool="resctrl-audit",
            version=__version__,
            generated_at_utc=now_utc,
            mode="live",
            read_only=True,
            verdict="RESCTRL_UNAVAILABLE",
            verdict_reason=f"Read-only resctrl interface not found under {resctrl_root}.",
            host=host,
            coverage_pct=0.0,
            total_user_tids=0,
            confined_user_tids=0,
            leaked_root_user_tids=0,
            kernel_tids_ignored=0,
            groups=[],
            leaking_processes=[],
            overlaps=[],
            recommendations=_build_recommendations(False, "RESCTRL_UNAVAILABLE", 0, [], []),
        )

    # Enumerate root group + immediate child control groups (excluding info/ and mon_*)
    group_entries: List[Tuple[str, bool, Path]] = [("/", True, rpath)]
    try:
        for child in sorted(rpath.iterdir(), key=lambda p: p.name):
            if not child.is_dir():
                continue
            if child.name in ("info", "mon_data", "mon_groups"):
                continue
            if (child / "tasks").is_file() and (child / "schemata").is_file():
                group_entries.append((child.name, False, child))
    except OSError:
        pass

    # Inspect tasks per group and count total threads per TGID across all groups
    pid_total_threads: Dict[int, int] = defaultdict(int)
    root_pid_threads: Dict[int, int] = defaultdict(int)
    pid_meta: Dict[int, Tuple[str, str, str]] = {}

    groups: List[ControlGroup] = []
    total_user_tids = 0
    confined_user_tids = 0
    leaked_root_user_tids = 0
    kernel_tids_ignored = 0

    for gname, is_root, gdir in group_entries:
        schemata_l3 = _parse_l3_schemata(_read_text(gdir / "schemata"))
        g_mask = _parse_hex_mask(next(iter(schemata_l3.values()))) if schemata_l3 else full_mask
        g_ways = _popcount(g_mask)
        share_pct = round((100.0 * g_ways / way_count), 1) if way_count > 0 else 0.0

        tids = _read_tasks_file(gdir / "tasks")
        g_user = 0
        g_kern = 0
        g_pids = set()

        for tid in tids:
            tgid, comm, cmdline, uid_str, is_kthread = _inspect_proc_task(ppath, tid)
            if is_kthread:
                g_kern += 1
                kernel_tids_ignored += 1
                continue
            g_user += 1
            g_pids.add(tgid)
            pid_total_threads[tgid] += 1
            if tgid not in pid_meta:
                pid_meta[tgid] = (comm, cmdline, uid_str)
            if is_root:
                root_pid_threads[tgid] += 1

        total_user_tids += g_user
        if is_root:
            leaked_root_user_tids += g_user
        else:
            confined_user_tids += g_user

        groups.append(
            ControlGroup(
                name=gname,
                is_root=is_root,
                schemata_l3=schemata_l3,
                way_count=g_ways,
                share_pct=share_pct,
                total_tids=len(tids),
                user_tids=g_user,
                kernel_tids=g_kern,
                unique_pids=len(g_pids),
            )
        )

    leaking_processes = [
        LeakingProcess(
            pid=pid,
            comm=pid_meta[pid][0],
            cmdline=pid_meta[pid][1],
            user=pid_meta[pid][2],
            thread_count_in_root=cnt,
            total_threads_seen=pid_total_threads[pid],
        )
        for pid, cnt in root_pid_threads.items()
    ]
    leaking_processes.sort(key=lambda p: (-p.thread_count_in_root, p.comm, p.pid))
    if top_n > 0:
        leaking_processes = leaking_processes[:top_n]

    has_child_groups = any(not g.is_root for g in groups)
    coverage_pct = round((100.0 * confined_user_tids / total_user_tids), 1) if total_user_tids > 0 else 100.0

    if not has_child_groups and leaked_root_user_tids > 0:
        verdict = "UNCONFINED"
        verdict_reason = (
            f"resctrl is mounted ({way_count} L3 ways), but 0 child control groups exist — "
            f"all {leaked_root_user_tids} user-space threads share root '/' (100% of L3)."
        )
    elif leaked_root_user_tids > 0:
        verdict = "PARTIAL_LEAK"
        verdict_reason = (
            f"{leaked_root_user_tids} of {total_user_tids} user-space threads "
            f"({round(100.0 - coverage_pct, 1)}%) are leaking in root '/' with full L3 access."
        )
    else:
        verdict = "CLEAN"
        verdict_reason = (
            f"100.0% of observed user-space threads ({confined_user_tids}) are isolated inside explicit control groups."
        )

    overlaps = _detect_overlaps(groups, full_mask)
    recs = _build_recommendations(True, verdict, leaked_root_user_tids, overlaps, leaking_processes)

    return AuditResult(
        tool="resctrl-audit",
        version=__version__,
        generated_at_utc=now_utc,
        mode="live",
        read_only=True,
        verdict=verdict,
        verdict_reason=verdict_reason,
        host=host,
        coverage_pct=coverage_pct,
        total_user_tids=total_user_tids,
        confined_user_tids=confined_user_tids,
        leaked_root_user_tids=leaked_root_user_tids,
        kernel_tids_ignored=kernel_tids_ignored,
        groups=groups,
        leaking_processes=leaking_processes,
        overlaps=overlaps,
        recommendations=recs,
    )


def collect_demo() -> AuditResult:
    """Deterministic offline demo scenario illustrating real-world resctrl root leaks."""
    now_utc = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = HostInfo(
        hostname="baremetal-db-04.prod.internal",
        kernel="Linux 6.12.18-baremetal",
        arch="x86_64",
        cpu_model="Intel(R) Xeon(R) Platinum 8488C (demo)",
        logical_cpus=96,
        sockets=2,
        resctrl_mounted=True,
        l3_cbm_mask_hex="0xfff",
        l3_way_count=12,
        l3_min_cbm_bits=1,
        num_closids=15,
    )
    groups = [
        ControlGroup(
            name="/",
            is_root=True,
            schemata_l3={"0": "fff", "1": "fff"},
            way_count=12,
            share_pct=100.0,
            total_tids=214,
            user_tids=74,
            kernel_tids=140,
            unique_pids=9,
        ),
        ControlGroup(
            name="oltp-critical",
            is_root=False,
            schemata_l3={"0": "0ff", "1": "0ff"},
            way_count=8,
            share_pct=66.7,
            total_tids=142,
            user_tids=142,
            kernel_tids=0,
            unique_pids=14,
        ),
        ControlGroup(
            name="batch-bulk",
            is_root=False,
            schemata_l3={"0": "f00", "1": "f00"},
            way_count=4,
            share_pct=33.3,
            total_tids=38,
            user_tids=38,
            kernel_tids=0,
            unique_pids=4,
        ),
    ]
    leaking = [
        LeakingProcess(
            pid=41892,
            comm="zstd",
            cmdline="zstd -T16 --fast=3 /var/backups/wal-archive-2026-12.tar",
            user="uid:114",
            thread_count_in_root=18,
            total_threads_seen=18,
        ),
        LeakingProcess(
            pid=39104,
            comm="pg_basebackup",
            cmdline="pg_basebackup -D /mnt/nvme-snap -Ft -z --checkpoint=fast",
            user="uid:109",
            thread_count_in_root=14,
            total_threads_seen=14,
        ),
        LeakingProcess(
            pid=28411,
            comm="otelcol-contrib",
            cmdline="/usr/bin/otelcol-contrib --config=/etc/otel/collector.yaml",
            user="uid:998",
            thread_count_in_root=12,
            total_threads_seen=12,
        ),
        LeakingProcess(
            pid=51029,
            comm="clickhouse-load",
            cmdline="/opt/etl/clickhouse-loader --workers=10 --flush-mb=256",
            user="uid:1001",
            thread_count_in_root=11,
            total_threads_seen=11,
        ),
        LeakingProcess(
            pid=19044,
            comm="vector",
            cmdline="/usr/bin/vector --config /etc/vector/vector.toml",
            user="uid:997",
            thread_count_in_root=9,
            total_threads_seen=9,
        ),
        LeakingProcess(
            pid=60312,
            comm="node_exporter",
            cmdline="/usr/local/bin/node_exporter --collector.systemd",
            user="uid:996",
            thread_count_in_root=6,
            total_threads_seen=6,
        ),
        LeakingProcess(
            pid=61108,
            comm="cron-compact",
            cmdline="/usr/local/sbin/compact-segments --threads=4",
            user="uid:0",
            thread_count_in_root=4,
            total_threads_seen=4,
        ),
    ]
    total_user = 74 + 142 + 38
    confined_user = 142 + 38
    coverage = round(100.0 * confined_user / total_user, 1)
    overlaps = _detect_overlaps(groups, 0xFFF)
    recs = _build_recommendations(True, "PARTIAL_LEAK", 74, overlaps, leaking)

    return AuditResult(
        tool="resctrl-audit",
        version=__version__,
        generated_at_utc=now_utc,
        mode="demo",
        read_only=True,
        verdict="PARTIAL_LEAK",
        verdict_reason=(
            f"74 of {total_user} user-space threads ({round(100.0 - coverage, 1)}%) "
            "are leaking in root '/' with 100% L3 cache access across all 12 ways."
        ),
        host=host,
        coverage_pct=coverage,
        total_user_tids=total_user,
        confined_user_tids=confined_user,
        leaked_root_user_tids=74,
        kernel_tids_ignored=140,
        groups=groups,
        leaking_processes=leaking,
        overlaps=overlaps,
        recommendations=recs,
    )
