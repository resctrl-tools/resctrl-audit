"""Read-only Linux /sys/fs/resctrl and /proc collector.

Written strictly from scratch using documented Linux kernel interfaces:
  - /sys/fs/resctrl/info/{L3,L3CODE,L3DATA}/{cbm_mask,min_cbm_bits,num_closids}
  - /sys/fs/resctrl/{schemata,tasks,cpus_list} and immediate child control groups
  - /proc/<tid>/{comm,cmdline,status} (status: Tgid, PPid, Uid, Kthread, Cpus_allowed_list)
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
    l3_cdp: bool = False  # code/data prioritization: schemata holds L3CODE/L3DATA lines instead of L3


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
    # CDP only: per-domain masks of the L3CODE / L3DATA lines (schemata_l3 then holds their union).
    schemata_l3code: Dict[str, str] = field(default_factory=dict)
    schemata_l3data: Dict[str, str] = field(default_factory=dict)
    code_way_count: int = 0
    data_way_count: int = 0
    # CPUs assigned to the group (cpus_list). Root-group tasks running on these CPUs use this group's mask.
    cpus_list: str = ""
    cpu_count: int = 0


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
    # Root-group user threads whose CPU affinity (Cpus_allowed_list) lies entirely on CPUs assigned to child
    # groups: per the resctrl rules they always run with those groups' masks, never with the root mask.
    cpu_confined_root_tids: int = 0
    cpu_confined_processes: List[LeakingProcess] = field(default_factory=list)
    # Root-group user threads allowed on both CPU-assigned and unassigned CPUs: counted as leaks (exposed
    # to the root mask whenever they run outside the assigned CPUs).
    cpu_partial_root_tids: int = 0
    read_errors: List[str] = field(default_factory=list)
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


L3_RESOURCES = ("L3", "L3CODE", "L3DATA")


def _parse_schemata(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    """Parse resctrl schemata lines `L3:0=fff;1=fff`, and with CDP `L3CODE:0=..` / `L3DATA:0=..`.

    Returns {resource: {domain: mask_hex}} for the L3 resources only (MB and others are ignored).
    """
    out: Dict[str, Dict[str, str]] = {}
    if not text:
        return out
    for line in text.splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        res, payload = line.split(":", 1)
        res = res.strip().upper()
        if res not in L3_RESOURCES or res in out:
            continue
        doms: Dict[str, str] = {}
        for part in payload.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            dom, mask = part.split("=", 1)
            doms[dom.strip()] = mask.strip().lower()
        out[res] = doms
    return out


def _effective_l3(parsed: Dict[str, Dict[str, str]]) -> Dict[str, str]:
    """Per-domain L3 mask a group can allocate into: the L3 line, or with CDP the union of code and data."""
    if parsed.get("L3"):
        return dict(parsed["L3"])
    code, data = parsed.get("L3CODE", {}), parsed.get("L3DATA", {})
    out: Dict[str, str] = {}
    for dom in list(code) + [d for d in data if d not in code]:
        out[dom] = f"{_parse_hex_mask(code.get(dom, '0')) | _parse_hex_mask(data.get(dom, '0')):x}"
    return out


def _parse_l3_schemata(text: Optional[str]) -> Dict[str, str]:
    """Backward-compatible helper: effective per-domain L3 masks (L3 line, or CDP code|data union)."""
    return _effective_l3(_parse_schemata(text))


def _first_mask_int(doms: Dict[str, str]) -> int:
    return _parse_hex_mask(next(iter(doms.values()))) if doms else 0


def _parse_cpu_list(text: Optional[str]) -> set:
    """Parse a Linux cpulist such as `0-3,8,10-11` (empty or unreadable -> empty set)."""
    cpus: set = set()
    if not text:
        return cpus
    for part in text.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            if lo.strip().isdigit() and hi.strip().isdigit() and int(lo) <= int(hi):
                cpus.update(range(int(lo), int(hi) + 1))
        elif part.isdigit():
            cpus.add(int(part))
    return cpus


def _read_tasks_file(path: Path) -> List[int]:
    return _read_tasks_checked(path) or []


def _read_tasks_checked(path: Path) -> Optional[List[int]]:
    """Thread IDs listed in a resctrl tasks file, or None if the file cannot be read."""
    text = _read_text(path)
    if text is None:
        return None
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
    return _inspect_proc_task_full(proc_root, tid)[:5]


def _inspect_proc_task_full(proc_root: Path, tid: int) -> Tuple[int, str, str, str, bool, Optional[set]]:
    """Return (tgid, comm, cmdline, uid_str, is_kernel_thread, allowed_cpus or None if unknown)."""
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
    allowed: Optional[set] = None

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
            elif line.startswith("Cpus_allowed_list:"):
                allowed = _parse_cpu_list(line.split(":", 1)[1]) or None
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

    return tgid, comm, cleaned, uid_str, is_kthread, allowed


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


def _detect_overlaps(groups: List[ControlGroup], full_mask: int, exposed_root_tids: Optional[int] = None) -> List[str]:
    """Ways that root '/' shares with each child group (per L3 line, or per L3CODE / L3DATA line with CDP)."""
    notes: List[str] = []
    if full_mask <= 0:
        return notes
    child_groups = [g for g in groups if not g.is_root and g.schemata_l3]
    root_group = next((g for g in groups if g.is_root), None)
    exposed = root_group.user_tids if (root_group and exposed_root_tids is None) else (exposed_root_tids or 0)

    if root_group and exposed > 0 and root_group.schemata_l3 and child_groups:
        cdp = bool(root_group.schemata_l3code or root_group.schemata_l3data)
        lines = ([("L3CODE", "schemata_l3code"), ("L3DATA", "schemata_l3data")] if cdp else [("L3", "schemata_l3")])
        for cg in child_groups:
            for label, attr in lines:
                rmask, cmask = _first_mask_int(getattr(root_group, attr)), _first_mask_int(getattr(cg, attr))
                overlap_ways = _popcount(rmask & cmask)
                if overlap_ways > 0:
                    notes.append(
                        f"Root group '/' ({exposed} user threads, {label} mask 0x{rmask:x}) "
                        f"overlaps {overlap_ways} {label} way(s) with '{cg.name}' (mask 0x{cmask:x})."
                    )
    return notes


def _build_recommendations(
    resctrl_mounted: bool,
    verdict: str,
    leaked_tids: int,
    overlaps: List[str],
    top_leaks: List[LeakingProcess],
    cpu_confined: int = 0,
    cpu_partial: int = 0,
    read_errors: Optional[List[str]] = None,
) -> List[str]:
    recs: List[str] = []
    if verdict == "RESCTRL_UNREADABLE":
        recs.append(
            "Some resctrl files could not be read (" + ", ".join(read_errors or []) + "). "
            "Run the audit as root, or check the permissions of /sys/fs/resctrl."
        )
        return recs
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
    if cpu_confined:
        recs.append(
            f"{cpu_confined} root-group thread(s) are confined only by CPU assignment (cpus_list): they stay isolated "
            "as long as their CPU affinity does not change. Placing them in a task group as well is more robust."
        )
    if cpu_partial:
        recs.append(
            f"{cpu_partial} root-group thread(s) may run both on CPU-assigned and unassigned CPUs: they use the "
            "root mask whenever they run outside the assigned CPUs (counted as leaks)."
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
    # With CDP (mount -o cdp) the kernel exposes info/L3CODE and info/L3DATA instead of info/L3.
    info_dir = next((rpath / "info" / r for r in L3_RESOURCES if (rpath / "info" / r / "cbm_mask").is_file()),
                    rpath / "info" / "L3")
    cbm_raw = _read_text(info_dir / "cbm_mask")
    min_bits_raw = _read_text(info_dir / "min_cbm_bits")
    closids_raw = _read_text(info_dir / "num_closids")
    cdp = info_dir.name in ("L3CODE", "L3DATA")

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
        l3_cdp=cdp,
    )

    def _empty(verdict: str, reason: str, errors: Optional[List[str]] = None) -> AuditResult:
        return AuditResult(
            tool="resctrl-audit",
            version=__version__,
            generated_at_utc=now_utc,
            mode="live",
            read_only=True,
            verdict=verdict,
            verdict_reason=reason,
            host=host,
            coverage_pct=0.0,
            total_user_tids=0,
            confined_user_tids=0,
            leaked_root_user_tids=0,
            kernel_tids_ignored=0,
            groups=[],
            leaking_processes=[],
            overlaps=[],
            recommendations=_build_recommendations(verdict != "RESCTRL_UNAVAILABLE", verdict, 0, [], [],
                                                   read_errors=errors),
            read_errors=errors or [],
        )

    if not resctrl_mounted:
        return _empty("RESCTRL_UNAVAILABLE", f"Read-only resctrl interface not found under {resctrl_root}.")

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

    # Read every group's files first: an unreadable tasks or schemata file makes the whole scan unreliable.
    read_errors: List[str] = []
    raw: List[Tuple[str, bool, Path, List[int], Optional[str], str]] = []
    for gname, is_root, gdir in group_entries:
        tids = _read_tasks_checked(gdir / "tasks")
        schem = _read_text(gdir / "schemata")
        if tids is None:
            read_errors.append(str(gdir / "tasks"))
        if schem is None:
            read_errors.append(str(gdir / "schemata"))
        cpus_raw = (_read_text(gdir / "cpus_list") or "").strip()
        raw.append((gname, is_root, gdir, tids or [], schem, cpus_raw))
    if read_errors:
        return _empty("RESCTRL_UNREADABLE",
                      f"resctrl is mounted under {resctrl_root} but {len(read_errors)} file(s) could not be read.",
                      read_errors)

    # CPUs assigned to child groups. Per the resctrl rules, a root-group task running on such a CPU
    # uses that group's schemata instead of the root one.
    cpu_owner: Dict[int, str] = {}
    for gname, is_root, _gdir, _tids, _schem, cpus_raw in raw:
        if not is_root:
            for cpu in _parse_cpu_list(cpus_raw):
                cpu_owner.setdefault(cpu, gname)

    # Inspect tasks per group and count total threads per TGID across all groups
    pid_total_threads: Dict[int, int] = defaultdict(int)
    root_pid_threads: Dict[int, int] = defaultdict(int)
    cpu_pid_threads: Dict[Tuple[int, str], int] = defaultdict(int)
    pid_meta: Dict[int, Tuple[str, str, str]] = {}

    groups: List[ControlGroup] = []
    total_user_tids = 0
    confined_user_tids = 0
    leaked_root_user_tids = 0
    kernel_tids_ignored = 0
    cpu_confined = 0
    cpu_partial = 0

    for gname, is_root, gdir, tids, schem, cpus_raw in raw:
        parsed = _parse_schemata(schem)
        schemata_l3 = _effective_l3(parsed)
        g_mask = _first_mask_int(schemata_l3) if schemata_l3 else full_mask
        g_ways = _popcount(g_mask)
        share_pct = round((100.0 * g_ways / way_count), 1) if way_count > 0 else 0.0

        g_user = 0
        g_kern = 0
        g_pids = set()

        for tid in tids:
            tgid, comm, cmdline, uid_str, is_kthread, allowed = _inspect_proc_task_full(ppath, tid)
            if is_kthread:
                g_kern += 1
                kernel_tids_ignored += 1
                continue
            g_user += 1
            g_pids.add(tgid)
            pid_total_threads[tgid] += 1
            if tgid not in pid_meta:
                pid_meta[tgid] = (comm, cmdline, uid_str)
            if not is_root:
                confined_user_tids += 1
                continue
            owners = {cpu_owner.get(c) for c in allowed} if (allowed and cpu_owner) else set()
            if owners and None not in owners:
                cpu_confined += 1
                confined_user_tids += 1
                cpu_pid_threads[(tgid, "+".join(sorted(owners)))] += 1
            else:
                if len(owners) > 1:  # some allowed CPUs are assigned to a group, others are not
                    cpu_partial += 1
                leaked_root_user_tids += 1
                root_pid_threads[tgid] += 1

        total_user_tids += g_user
        cpu_set = _parse_cpu_list(cpus_raw)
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
                schemata_l3code=parsed.get("L3CODE", {}),
                schemata_l3data=parsed.get("L3DATA", {}),
                code_way_count=_popcount(_first_mask_int(parsed.get("L3CODE", {}))),
                data_way_count=_popcount(_first_mask_int(parsed.get("L3DATA", {}))),
                cpus_list=cpus_raw,
                cpu_count=len(cpu_set),
            )
        )

    def _procs(counts: Dict, group_of=lambda key: "/") -> List[LeakingProcess]:
        out = []
        for key, cnt in counts.items():
            pid = key[0] if isinstance(key, tuple) else key
            out.append(LeakingProcess(
                pid=pid,
                comm=pid_meta[pid][0],
                cmdline=pid_meta[pid][1],
                user=pid_meta[pid][2],
                thread_count_in_root=cnt,
                total_threads_seen=pid_total_threads[pid],
                group_name=group_of(key),
            ))
        out.sort(key=lambda p: (-p.thread_count_in_root, p.comm, p.pid))
        return out[:top_n] if top_n > 0 else out

    leaking_processes = _procs(root_pid_threads)
    cpu_confined_processes = _procs(cpu_pid_threads, group_of=lambda key: key[1])

    has_child_groups = any(not g.is_root for g in groups)
    coverage_pct = round((100.0 * confined_user_tids / total_user_tids), 1) if total_user_tids > 0 else 100.0
    via_cpu = f" ({cpu_confined} of them through CPU-assigned groups)" if cpu_confined else ""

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
            f"100.0% of observed user-space threads ({confined_user_tids}) are isolated inside explicit control groups{via_cpu}."
        )

    overlaps = _detect_overlaps(groups, full_mask, exposed_root_tids=leaked_root_user_tids)
    recs = _build_recommendations(True, verdict, leaked_root_user_tids, overlaps, leaking_processes,
                                  cpu_confined=cpu_confined, cpu_partial=cpu_partial)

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
        cpu_confined_root_tids=cpu_confined,
        cpu_confined_processes=cpu_confined_processes,
        cpu_partial_root_tids=cpu_partial,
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
