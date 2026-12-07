"""Renderers for resctrl-audit: terminal summary, AI-ready Markdown (--summary-md),
and self-contained zero-network visual HTML report (resctrl-audit-report.html).
"""
from __future__ import annotations

import html as _html
import json
import math
import re
import urllib.parse
from typing import List

from .collector import AuditResult, ControlGroup


def _mask_bits(mask_hex: str, width: int) -> List[int]:
    s = mask_hex.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        val = int(s, 16)
    except ValueError:
        val = 0
    w = max(width, 1)
    return [1 if (val & (1 << bit)) else 0 for bit in range(w - 1, -1, -1)]


def _mask_label(g: ControlGroup) -> str:
    """`0xff`, or with CDP `C:0xff D:0x3f` (code / data masks, domain 0)."""
    if g.schemata_l3code or g.schemata_l3data:
        code = next(iter(g.schemata_l3code.values()), "-")
        data = next(iter(g.schemata_l3data.values()), "-")
        return f"C:0x{code} D:0x{data}"
    m = next(iter(g.schemata_l3.values()), "-") if g.schemata_l3 else "-"
    return f"0x{m}" if m != "-" else "-"


def _cpus_label(g: ControlGroup) -> str:
    if g.cpus_list:
        return g.cpus_list
    return "(default)" if g.is_root else "-"


def _cpu_note(res: AuditResult) -> str:
    if not res.cpu_confined_root_tids:
        return ""
    return f" | {res.cpu_confined_root_tids} root thread(s) confined by CPU-assigned groups (cpus_list)"


def render_terminal(res: AuditResult) -> str:
    h = res.host
    lines = [
        f"resctrl-audit v{res.version} ({res.mode}, 100% read-only) — {h.hostname}",
        f"Host: {h.cpu_model} | {h.kernel} ({h.arch}) | {h.logical_cpus} CPUs, {h.sockets} socket(s)",
        f"resctrl: {'MOUNTED' if h.resctrl_mounted else 'NOT MOUNTED'} | L3 mask: {h.l3_cbm_mask_hex} ({h.l3_way_count} ways, {h.num_closids} CLOSIDs)"
        + (" | CDP: L3CODE/L3DATA" if h.l3_cdp else ""),
        "-" * 78,
        f"VERDICT: {res.verdict} — {res.verdict_reason}",
        f"Coverage: {res.coverage_pct:.1f}% confined ({res.confined_user_tids}/{res.total_user_tids} user threads) | "
        f"Root leaks: {res.leaked_root_user_tids} user threads ({res.kernel_tids_ignored} kernel threads ignored)"
        + _cpu_note(res),
    ]

    if res.groups:
        lines.append("")
        lines.append("Control groups:")
        lines.append(f"  {'GROUP':<20} {'L3 MASK':<18} {'WAYS':<12} {'USER_TIDS':>10} {'PIDS':>6}  CPUS")
        for g in res.groups:
            ways_s = f"{g.way_count}/{h.l3_way_count} ({g.share_pct:.0f}%)" if h.l3_way_count else "-"
            lines.append(f"  {g.name:<20} {_mask_label(g):<18} {ways_s:<12} {g.user_tids:>10} {g.unique_pids:>6}  {_cpus_label(g)}")

    if res.leaking_processes:
        lines.append("")
        lines.append("Top processes leaking in root '/' (unconfined 100% L3 access):")
        lines.append(f"  {'PID':<8} {'THREADS':>8} {'COMM':<18} CMDLINE")
        for p in res.leaking_processes:
            cmd = p.cmdline if len(p.cmdline) <= 68 else p.cmdline[:65] + "..."
            lines.append(f"  {p.pid:<8} {p.thread_count_in_root:>8} {p.comm:<18} {cmd}")

    if res.cpu_confined_processes:
        lines.append("")
        lines.append("Root '/' threads confined by CPU-assigned groups (cpus_list, not counted as leaks):")
        lines.append(f"  {'PID':<8} {'THREADS':>8} {'COMM':<18} CPU GROUP")
        for p in res.cpu_confined_processes:
            lines.append(f"  {p.pid:<8} {p.thread_count_in_root:>8} {p.comm:<18} {p.group_name}")

    if res.overlaps:
        lines.append("")
        lines.append("L3 bitmask overlaps detected:")
        for o in res.overlaps:
            lines.append(f"  ! {o}")

    if res.read_errors:
        lines.append("")
        lines.append("Unreadable resctrl files:")
        for e in res.read_errors:
            lines.append(f"  ! {e}")

    lines.append("")
    lines.append(res.footer)
    return "\n".join(lines) + "\n"


def render_summary_md(res: AuditResult) -> str:
    """Compact Markdown summary designed to paste into Slack, PRs, or an AI assistant."""
    h = res.host
    lines = [
        f"### resctrl-audit Summary — `{h.hostname}` (`{res.verdict}`)",
        "",
        f"- **Host:** `{h.cpu_model}` · `{h.kernel}` (`{h.logical_cpus}` logical CPUs, `{h.sockets}` socket(s))",
        f"- **L3 resctrl:** `{'mounted' if h.resctrl_mounted else 'not mounted'}` · mask `{h.l3_cbm_mask_hex}` (`{h.l3_way_count}` ways, `{h.num_closids}` CLOSIDs)"
        + (" · CDP (`L3CODE`/`L3DATA`)" if h.l3_cdp else ""),
        f"- **Isolation coverage:** **{res.coverage_pct:.1f}%** (`{res.confined_user_tids}` confined / `{res.total_user_tids}` user threads; **`{res.leaked_root_user_tids}` leaking in root `/`**; `{res.kernel_tids_ignored}` kernel threads ignored)"
        + (f" · `{res.cpu_confined_root_tids}` root threads confined by CPU-assigned groups (`cpus_list`)" if res.cpu_confined_root_tids else ""),
        f"- **Assessment:** {res.verdict_reason}",
    ]

    if res.groups:
        lines += [
            "",
            "| Control Group | L3 Mask (Domain 0) | L3 Ways | User Threads | Unique PIDs | CPUs |",
            "|---|---|---:|---:|---:|---|",
        ]
        for g in res.groups:
            m = _mask_label(g)
            m_disp = f"`{m}`" if m != "-" else "—"
            lines.append(
                f"| `{g.name}` | {m_disp} | {g.way_count}/{h.l3_way_count} ({g.share_pct:.0f}%) | {g.user_tids} | {g.unique_pids} | {_cpus_label(g)} |"
            )

    if res.leaking_processes:
        lines += [
            "",
            "**Top processes leaking in root `/`:**",
            "",
            "| PID | Threads in `/` | Process | Command |",
            "|---:|---:|---|---|",
        ]
        for p in res.leaking_processes[:10]:
            cmd = p.cmdline.replace("|", "\\|")
            if len(cmd) > 84:
                cmd = cmd[:81] + "..."
            lines.append(f"| `{p.pid}` | **{p.thread_count_in_root}** | `{p.comm}` | `{cmd}` |")

    if res.cpu_confined_processes:
        lines += [
            "",
            "**Root `/` threads confined by CPU-assigned groups (`cpus_list`, not counted as leaks):**",
            "",
            "| PID | Threads | Process | CPU group |",
            "|---:|---:|---|---|",
        ]
        for p in res.cpu_confined_processes[:10]:
            lines.append(f"| `{p.pid}` | {p.thread_count_in_root} | `{p.comm}` | `{p.group_name}` |")

    if res.read_errors:
        lines += ["", "**Unreadable resctrl files:**"]
        for e in res.read_errors:
            lines.append(f"- `{e}`")

    if res.overlaps:
        lines += ["", "**Cache-way overlap warnings:**"]
        for o in res.overlaps:
            lines.append(f"- {o}")

    if res.recommendations:
        lines += ["", "**Recommended next actions:**"]
        for r in res.recommendations:
            lines.append(f"- {r}")

    lines += ["", f"> {res.footer}"]
    return "\n".join(lines) + "\n"


def render_json(res: AuditResult) -> str:
    return json.dumps(res.to_dict(), indent=2) + "\n"




# ---------------------------------------------------------------------------
# Self-contained visual HTML report
# Design tokens mirror firmcore.dev (black canvas, ocean-cyan accent, mono labels).
# Charts are inline SVG / CSS only: zero scripts, zero fonts, zero network calls.
# ---------------------------------------------------------------------------

_GROUP_COLORS = ["#00b4d8", "#2dd4bf", "#a78bfa", "#7fdcf0", "#60a5fa", "#f5b942"]
_ROOT_LEAK_COLOR = "#ff5d6c"
_ROOT_IDLE_COLOR = "#4b5563"
_GLYPH = (
    '<svg class="glyph" viewBox="0 0 100 100" aria-hidden="true" focusable="false">'
    '<path fill="currentColor" fill-rule="evenodd" '
    'd="M6 6H94V94H6Z M20 20H80V80H20Z M28 28H52V72H28Z M60 28H72V72H60Z"/></svg>'
)
_VERDICT_TONE = {
    "CLEAN": "ok",
    "PARTIAL_LEAK": "warn",
    "UNCONFINED": "bad",
    "RESCTRL_UNAVAILABLE": "muted",
    "RESCTRL_UNREADABLE": "bad",
}


def _first_mask(g: ControlGroup) -> str:
    return next(iter(g.schemata_l3.values()), "0") if g.schemata_l3 else "0"


def _mask_int(mask_hex: str) -> int:
    s = mask_hex.strip().lower()
    s = s[2:] if s.startswith("0x") else s
    try:
        return int(s, 16)
    except ValueError:
        return 0


def _group_colors(groups: List[ControlGroup]) -> dict:
    colors, i = {}, 0
    for g in groups:
        if g.is_root:
            colors[g.name] = _ROOT_LEAK_COLOR if g.user_tids > 0 else _ROOT_IDLE_COLOR
        else:
            colors[g.name] = _GROUP_COLORS[i % len(_GROUP_COLORS)]
            i += 1
    return colors


def _headline(res: AuditResult) -> str:
    if not res.host.resctrl_mounted or res.verdict == "RESCTRL_UNAVAILABLE":
        return "resctrl is not mounted: <span class=\"muted-hl\">no L3 cache isolation</span> on this host."
    if res.verdict == "RESCTRL_UNREADABLE":
        return "resctrl is mounted but <span class=\"hl-bad\">could not be read</span>: run the audit as root."
    if res.total_user_tids <= 0:
        return "No user-space threads were observed on this host."
    if res.leaked_root_user_tids > 0:
        pct = 100.0 * res.leaked_root_user_tids / res.total_user_tids
        return (
            f'<span class="hl-bad">{pct:.1f}%</span> of user-space threads '
            "bypass your L3 cache partitions."
        )
    return 'Every user-space thread is <span class="hl-ok">confined</span> to an L3 partition.'


def _render_donut(res: AuditResult, colors: dict) -> str:
    esc = _html.escape
    total = res.total_user_tids
    # (label, threads, color, is_root): root '/' is split into exposed threads and CPU-confined ones.
    segs = []
    for g in sorted((g for g in res.groups if g.user_tids > 0), key=lambda g: (g.is_root, -g.user_tids)):
        if g.is_root:
            exposed = max(g.user_tids - res.cpu_confined_root_tids, 0)
            if res.cpu_confined_root_tids:
                segs.append(("/ via CPU-assigned groups", res.cpu_confined_root_tids, "#7fdcf0", False))
            if exposed:
                segs.append(("/ (root, unconfined)", exposed, colors[g.name], True))
        else:
            segs.append((g.name, g.user_tids, colors[g.name], False))
    circ = 2 * math.pi * 42  # real circumference: pathLength is ignored when CSS animates the dash array
    circles = ['<circle class="donut-track" cx="50" cy="50" r="42"></circle>']
    legend = []
    if total > 0:
        gap = 0.9 if len(segs) > 1 else 0.0
        offset = 0.0
        for label, n, color, _is_root in segs:
            pct = 100.0 * n / total
            dash = max(pct - gap, 0.05) * circ / 100.0
            circles.append(
                f'<circle class="donut-seg" cx="50" cy="50" r="42" '
                f'style="stroke:{color}" stroke-dasharray="{dash:.3f} {circ - dash:.3f}" '
                f'stroke-dashoffset="{-offset * circ / 100.0:.3f}"><title>{esc(label)}: {n} threads ({pct:.1f}%)</title></circle>'
            )
            offset += pct
            legend.append(
                f'<li><span class="sw" style="background:{color}"></span>'
                f'<span class="lg-name">{esc(label)}</span>'
                f'<span class="lg-val">{n}</span><span class="lg-pct">{pct:.1f}%</span></li>'
            )
    if not legend:
        legend.append('<li class="lg-empty">No user-space threads observed.</li>')
    if total <= 0:
        cov_tone = "muted"
    elif res.leaked_root_user_tids == 0:
        cov_tone = "ok"
    else:
        cov_tone = "bad" if res.coverage_pct < 50 else "warn"
    return f"""
      <figure class="donut-fig" aria-label="User-space thread distribution by resctrl group">
        <div class="donut">
          <svg viewBox="0 0 100 100" role="img" aria-label="{res.coverage_pct:.1f}% of user threads confined">{"".join(circles)}</svg>
          <div class="donut-center">
            <span class="donut-val tone-{cov_tone}">{res.coverage_pct:.1f}<small>%</small></span>
            <span class="donut-lbl">confined</span>
          </div>
        </div>
        <figcaption>
          <p class="fig-title">User threads by group <span class="muted">· {total} total</span></p>
          <ul class="legend">{"".join(legend)}</ul>
        </figcaption>
      </figure>"""


def _render_way_map(res: AuditResult, colors: dict) -> str:
    esc = _html.escape
    W = res.host.l3_way_count
    if W <= 0 or not res.groups:
        return '<p class="empty">No L3 cache allocation data available on this host.</p>'
    order = sorted(res.groups, key=lambda g: (not g.is_root, g.name))
    masks = {g.name: _mask_bits(_first_mask(g), W) for g in order}

    head = ['<div class="wm-row wm-head"><span class="wm-label">Way</span>']
    head += [f'<span class="wm-num">{W - 1 - i}</span>' for i in range(W)]
    head.append("</div>")

    rows = []
    for g in order:
        bits = masks[g.name]
        color = colors[g.name]
        cells = []
        for i, b in enumerate(bits):
            way = W - 1 - i
            if b:
                cls = "wm-cell on root" if g.is_root else "wm-cell on"
                cells.append(f'<span class="{cls}" style="--c:{color}" title="{esc(g.name)} · way {way}: assigned"></span>')
            else:
                cells.append(f'<span class="wm-cell off" title="{esc(g.name)} · way {way}: not assigned"></span>')
        tag = ""
        if g.is_root:
            tag = (' <span class="tag tag-bad">unconfined</span>' if res.leaked_root_user_tids > 0
                   else ' <span class="tag">default</span>')
        rows.append(
            f'<div class="wm-row"><span class="wm-label"><code>{esc(g.name)}</code>{tag}'
            f'<span class="wm-sub">{g.way_count}/{W} ways · {g.user_tids} thr</span></span>{"".join(cells)}</div>'
        )

    # Contention: how many groups holding live user threads can allocate into each way.
    live = [g for g in order if g.user_tids > 0 or not g.is_root]
    cont = []
    for i in range(W):
        n = sum(masks[g.name][i] for g in live)
        cls = "wm-cont hot" if n > 1 else ("wm-cont" if n == 1 else "wm-cont zero")
        cont.append(f'<span class="{cls}" title="Way {W - 1 - i}: {n} group(s) allocate here">{n}</span>')
    rows.append(
        '<div class="wm-row wm-foot"><span class="wm-label">Sharing<span class="wm-sub">groups per way</span></span>'
        + "".join(cont) + "</div>"
    )
    return (
        f'<div class="waymap" style="--ways:{W}" role="table" aria-label="L3 cache way allocation per group">'
        + "".join(head) + "".join(rows) + "</div>"
        '<ul class="wm-legend"><li><span class="sw" style="background:#00b4d8"></span>Reserved for an isolated group</li>'
        f'<li><span class="sw" style="background:{_ROOT_LEAK_COLOR}"></span>Reachable from root <code>/</code></li>'
        '<li><span class="sw sw-off"></span>Not assigned</li>'
        '<li><span class="sw sw-hot">2</span>Way shared by several groups (eviction risk)</li></ul>'
    )


def _exposure_chips(res: AuditResult) -> str:
    """Per protected group: how many of its reserved ways unconfined root threads can evict."""
    esc = _html.escape
    root = next((g for g in res.groups if g.is_root), None)
    if not root or res.leaked_root_user_tids <= 0:
        return ""
    rmask = _mask_int(_first_mask(root))
    chips = []
    for g in res.groups:
        if g.is_root or g.way_count <= 0:
            continue
        gmask = _mask_int(_first_mask(g))
        exposed = bin(rmask & gmask).count("1")
        reserved = bin(gmask).count("1")
        if reserved <= 0:
            continue
        tone = "bad" if exposed == reserved else ("warn" if exposed else "ok")
        chips.append(
            f'<div class="chip tone-{tone}"><span class="chip-val">{exposed}/{reserved}</span>'
            f'<span class="chip-lbl">ways of <code>{esc(g.name)}</code> exposed to root <code>/</code></span></div>'
        )
    return f'<div class="chips">{"".join(chips)}</div>' if chips else ""


def _render_leak_bars(res: AuditResult) -> str:
    esc = _html.escape
    procs = res.leaking_processes
    if not procs:
        return '<p class="empty ok">No user-space threads leaking in root <code>/</code>.</p>'
    top = max(p.thread_count_in_root for p in procs) or 1
    denom = res.leaked_root_user_tids or sum(p.thread_count_in_root for p in procs) or 1
    rows = []
    for p in procs:
        w = 100.0 * p.thread_count_in_root / top
        share = 100.0 * p.thread_count_in_root / denom
        rows.append(
            f'<li class="bar-row" title="{esc(p.cmdline)}">'
            f'<span class="bar-name"><code>{esc(p.comm)}</code><span class="bar-pid">pid {p.pid}</span></span>'
            f'<span class="bar-track"><span class="bar" style="width:{w:.1f}%"></span></span>'
            f'<span class="bar-val"><strong>{p.thread_count_in_root}</strong> thr<span class="bar-share">{share:.0f}%</span></span>'
            "</li>"
        )
    return f'<ol class="bars">{"".join(rows)}</ol>'


def _remediation_points(res: AuditResult) -> List[dict]:
    """Coverage reached when the top-k leaking processes are moved out of root '/', k = 0..N.

    Pure arithmetic on the scan itself (no projection, no model): each step re-counts the
    threads of one more listed process as confined.
    """
    total = res.total_user_tids
    procs = sorted(res.leaking_processes, key=lambda p: -p.thread_count_in_root)
    if total <= 0 or not procs:
        return []
    leaked = res.leaked_root_user_tids or sum(p.thread_count_in_root for p in procs)
    pts = [{"k": 0, "name": "", "threads": 0, "cum": 0,
            "cov": 100.0 * res.confined_user_tids / total, "removed": 0.0}]
    cum = 0
    for i, p in enumerate(procs, 1):
        cum += p.thread_count_in_root
        pts.append({
            "k": i, "name": p.comm, "pid": p.pid, "threads": p.thread_count_in_root, "cum": cum,
            "cov": min(100.0, 100.0 * (res.confined_user_tids + cum) / total),
            "removed": min(100.0, 100.0 * cum / leaked) if leaked else 0.0,
        })
    return pts


def _render_curve(res: AuditResult) -> str:
    esc = _html.escape
    pts = _remediation_points(res)
    if res.total_user_tids <= 0:
        return '<p class="empty">No user-space thread data to chart on this host.</p>'
    if len(pts) < 2:
        return '<p class="empty ok">No root leaks to remediate: every observed user thread is already confined.</p>'
    n = len(pts) - 1
    cov0 = pts[0]["cov"]
    y_min = max(0.0, math.floor((cov0 - 15.0) / 10.0) * 10.0)
    step = 10.0 if 100.0 - y_min <= 50.0 else 20.0
    y_min = 100.0 - step * math.ceil((100.0 - y_min) / step)

    def x(k: int) -> float:
        return 3.0 + 94.0 * k / n

    def y(v: float) -> float:
        return 100.0 * (100.0 - v) / (100.0 - y_min)

    # Critical points: today, the 80/20 knee, and the end of the listed processes.
    knee = next((p["k"] for p in pts[1:] if p["removed"] >= 80.0), None)
    crit = {0: "now"}
    if knee is not None and knee < n:
        crit[knee] = "knee"
    crit[n] = "end"

    line = " ".join(f"{x(p['k']):.2f},{y(p['cov']):.2f}" for p in pts)
    area = f"{x(0):.2f},100 {line} {x(n):.2f},100"

    grid = []
    v = y_min
    while v <= 100.0 + 1e-6:
        grid.append(f'<span class="cv-grid" style="top:{y(v):.2f}%"><i>{v:.0f}%</i></span>')
        v += step

    dots, annos, xlabels, callouts = [], [], [], []
    for p in pts:
        k, cx, cy = p["k"], x(p["k"]), y(p["cov"])
        kind = crit.get(k, "")
        if k == 0:
            tip = f"Today: {p['cov']:.1f}% of user threads confined"
        else:
            tip = (f"+ {p['name']} (pid {p['pid']}, {p['threads']} threads) → {p['cov']:.1f}% confined · "
                   f"{p['removed']:.0f}% of root leaks removed")
        tip_al = " tip-l" if cx < 20 else (" tip-r" if cx > 80 else "")
        dots.append(
            f'<span class="cv-pt{" crit crit-" + kind if kind else ""}{tip_al}" style="left:{cx:.2f}%;top:{cy:.2f}%" '
            f'tabindex="0" aria-label="{esc(tip)}"><span class="cv-tip">{esc(tip)}</span></span>'
        )
        lbl = "now" if k == 0 else "+" + p["name"]
        xlabels.append(
            f'<span class="cv-x{" crit" if kind else ""}" style="left:{cx:.2f}%">'
            f'<b>{k}</b><em>{esc(lbl)}</em></span>'
        )
        if kind:
            if kind == "now":
                head, desc = "Today", f"{p['cov']:.1f}% of user threads confined, {res.leaked_root_user_tids} leaking in root /"
            elif kind == "knee":
                head = f"Quick win · top {k} process{'es' if k > 1 else ''}"
                desc = f"{p['removed']:.0f}% of root leaks removed ({', '.join(q['name'] for q in pts[1:k + 1][:3])}{'…' if k > 3 else ''})"
            else:
                rest = res.leaked_root_user_tids - p["cum"]
                head = f"All {k} listed processes" if k > 1 else "The only listed process"
                desc = (f"{rest} threads still leaking from processes not listed in this report" if rest > 0
                        else "Every user-space thread confined: no root leak left")
            tone = "bad" if kind == "now" else "ok"
            # Value badge on the chart: "now" goes below-right (always free: the curve only rises),
            # later points go above, kept inside the plot near the right edge.
            if kind == "now":
                pos = "below" if cy <= 70 else "above-r"
            else:
                pos = "above a-r" if cx > 85 else "above"
            annos.append(
                f'<span class="cv-badge {pos} tone-{tone}" style="left:{cx:.2f}%;top:{cy:.2f}%">{p["cov"]:.1f}%</span>'
            )
            callouts.append(
                f'<li class="cv-call tone-{tone}"><span class="cv-call-dot"></span>'
                f'<div><p class="cv-call-head">{esc(head)}</p>'
                f'<p class="cv-call-val">{p["cov"]:.1f}<small>%</small></p>'
                f'<p class="cv-call-desc">{esc(desc)}</p></div></li>'
            )

    return f"""
      <div class="curve">
        <div class="cv-plot" role="img" aria-label="Isolation coverage from {cov0:.1f}% to {pts[-1]['cov']:.1f}% as the top {n} leaking processes are confined">
          {"".join(grid)}
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">
            <defs><linearGradient id="cvfill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stop-color="#00b4d8" stop-opacity=".32"/><stop offset="1" stop-color="#00b4d8" stop-opacity="0"/>
            </linearGradient></defs>
            <polygon points="{area}" fill="url(#cvfill)"/>
            <line class="cv-target" x1="0" y1="{y(100):.2f}" x2="100" y2="{y(100):.2f}"/>
            <polyline class="cv-line" points="{line}"/>
          </svg>
          <span class="cv-target-lbl">full isolation</span>
          {"".join(dots)}
          {"".join(annos)}
        </div>
        <div class="cv-xaxis">{"".join(xlabels)}</div>
        <p class="cv-xtitle">Leaking processes moved out of root <code>/</code>, largest first →</p>
        <ol class="cv-calls">{"".join(callouts)}</ol>
      </div>"""


def render_html(res: AuditResult) -> str:
    """Self-contained zero-network HTML report (zero external fonts/scripts/CSS)."""
    esc = _html.escape
    h = res.host
    tone = _VERDICT_TONE.get(res.verdict, "muted")
    colors = _group_colors(res.groups)
    W = max(h.l3_way_count, 0)
    root = next((g for g in res.groups if g.is_root), None)

    group_rows = []
    for g in res.groups:
        ml = _mask_label(g)
        m_disp = "—" if ml == "-" else ml
        tag = ' <span class="tag tag-bad">root</span>' if g.is_root and g.user_tids > 0 else (
            ' <span class="tag">root</span>' if g.is_root else "")
        group_rows.append(
            f'<tr><td><span class="sw" style="background:{colors[g.name]}"></span><code>{esc(g.name)}</code>{tag}</td>'
            f"<td><code>{esc(m_disp)}</code></td>"
            f'<td class="num">{g.way_count}/{h.l3_way_count} <span class="muted">({g.share_pct:.0f}%)</span></td>'
            f'<td class="num"><strong>{g.user_tids}</strong></td>'
            f'<td class="num">{g.kernel_tids}</td>'
            f'<td class="num">{g.unique_pids}</td>'
            f'<td><code>{esc(_cpus_label(g))}</code></td></tr>'
        )
    if not group_rows:
        group_rows.append('<tr><td colspan="7" class="empty">No resctrl control groups found.</td></tr>')

    cpu_html = ""
    if res.cpu_confined_processes:
        items = "".join(
            f"<li><code>{esc(p.comm)}</code> <span class=\"muted\">pid {p.pid}</span> · <strong>{p.thread_count_in_root}</strong> thr "
            f"→ <code>{esc(p.group_name)}</code></li>"
            for p in res.cpu_confined_processes
        )
        cpu_html = (
            '<div class="alert alert-info"><p class="alert-title">Confined by CPU-assigned groups (cpus_list)</p>'
            f"<p>{res.cpu_confined_root_tids} thread(s) listed in root <code>/</code> can only run on CPUs assigned to a "
            "child group, so they use that group's mask, not the root one. They are not counted as leaks.</p>"
            f"<ul>{items}</ul></div>"
        )
    if res.read_errors:
        items = "".join(f"<li><code>{esc(e)}</code></li>" for e in res.read_errors)
        cpu_html += f'<div class="alert"><p class="alert-title">Unreadable resctrl files</p><ul>{items}</ul></div>'

    leak_rows = []
    for p in res.leaking_processes:
        leak_rows.append(
            "<tr>"
            f'<td class="num"><code>{p.pid}</code></td>'
            f'<td class="num"><span class="leak-cnt">{p.thread_count_in_root}</span></td>'
            f"<td><code>{esc(p.comm)}</code></td>"
            f'<td><span class="muted mono">{esc(p.user)}</span></td>'
            f'<td class="cmd"><code>{esc(p.cmdline)}</code></td>'
            "</tr>"
        )
    if not leak_rows:
        leak_rows.append('<tr><td colspan="5" class="empty ok">No user-space threads leaking in root <code>/</code>.</td></tr>')

    overlap_html = ""
    if res.overlaps:
        items = "".join(f"<li>{esc(o)}</li>" for o in res.overlaps)
        overlap_html = f'<div class="alert"><p class="alert-title">L3 way overlap detected</p><ul>{items}</ul></div>'

    rec_items = "".join(f"<li><span>{esc(r)}</span></li>" for r in res.recommendations)
    md_text = render_summary_md(res)
    md_block = esc(md_text)
    # Download without JavaScript: percent-encoded data URI (keeps the page free of plain URLs).
    md_href = "data:text/markdown;charset=utf-8," + urllib.parse.quote(md_text, safe="")
    md_name = "resctrl-audit-" + (re.sub(r"[^A-Za-z0-9._-]+", "-", h.hostname).strip("-.") or "host") + ".md"
    cov = max(0.0, min(100.0, res.coverage_pct))
    leak_tone = "bad" if res.leaked_root_user_tids > 0 else "ok"
    reach = f"{root.way_count}/{W}" if root and W else "—"
    reach_pct = f"{root.share_pct:.0f}% of L3" if root and W else "no root mask"
    n_procs = len(res.leaking_processes)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex">
<title>resctrl-audit · {esc(h.hostname)} · {esc(res.verdict)}</title>
<style>
:root {{
  --bg: #000; --bg-2: #0a0a0b; --bg-3: #121214;
  --fg: #fff; --fg-2: rgba(255,255,255,.72); --muted: rgba(255,255,255,.48);
  --line: rgba(255,255,255,.1); --line-strong: rgba(255,255,255,.2);
  --accent: #00b4d8; --accent-2: #7fdcf0; --pos: #2dd4bf; --ref: #a78bfa; --warn: #f5b942; --neg: {_ROOT_LEAK_COLOR};
  --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --display: "Barlow", "Bahnschrift", "Avenir Next Condensed", "Roboto Condensed", "Arial Narrow", var(--sans);
  --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
  --ease: cubic-bezier(.2,.7,.1,1);
  color-scheme: dark;
}}
*, *::before, *::after {{ box-sizing: border-box; }}
html {{ -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }}
body {{
  margin: 0; color: var(--fg); font: 400 15px/1.6 var(--sans); -webkit-font-smoothing: antialiased;
  background: radial-gradient(1100px 520px at 78% -8%, rgba(0,180,216,.16), transparent 62%), var(--bg);
  background-repeat: no-repeat; background-color: var(--bg);
}}
h1, h2, p, ul, ol, figure {{ margin: 0; }}
ul, ol {{ padding: 0; list-style: none; }}
a {{ color: inherit; text-decoration: none; }}
code {{ font: .86em/1.3 var(--mono); padding: .14em .4em; border-radius: 4px; background: rgba(255,255,255,.07); }}
strong {{ font-weight: 600; }}
.mono {{ font-family: var(--mono); font-size: 12px; }}
.muted {{ color: var(--muted); }}
::selection {{ background: var(--accent); color: var(--bg); }}
:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 2px; }}
.tone-ok {{ color: var(--pos); }} .tone-warn {{ color: var(--warn); }} .tone-bad {{ color: var(--neg); }} .tone-muted {{ color: var(--muted); }}

.wrap {{ max-width: 1160px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 40px) 56px; }}

/* Top bar */
.top {{ display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 22px 0; border-bottom: 1px solid var(--line); }}
.brand {{ display: inline-flex; align-items: center; gap: 12px; }}
.glyph {{ width: 22px; height: 22px; color: var(--accent); display: block; flex: none; }}
.brand-name {{ font: 600 13px/1 var(--mono); letter-spacing: .24em; text-transform: uppercase; white-space: nowrap; }}
.brand-sub {{ font: 500 11px/1 var(--mono); color: var(--muted); letter-spacing: .12em; text-transform: uppercase; padding-left: 12px; border-left: 1px solid var(--line-strong); }}
.ro {{ display: inline-flex; align-items: center; gap: 8px; font: 500 11px/1 var(--mono); letter-spacing: .12em; text-transform: uppercase; color: var(--pos); border: 1px solid rgba(45,212,191,.35); border-radius: 999px; padding: 7px 12px; white-space: nowrap; }}
.ro::before {{ content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--pos); box-shadow: 0 0 0 3px rgba(45,212,191,.18); }}

/* Hero */
.hero {{ display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); gap: clamp(28px, 5vw, 64px); align-items: center; padding: clamp(36px, 6vw, 64px) 0 clamp(28px, 4vw, 44px); }}
.eyebrow {{ font: 500 12px/1.4 var(--mono); letter-spacing: .16em; text-transform: uppercase; color: var(--accent); margin-bottom: 18px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
.verdict {{ display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 999px; font: 700 11px/1 var(--mono); letter-spacing: .12em; border: 1px solid currentColor; }}
.verdict::before {{ content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }}
.verdict.tone-warn {{ background: rgba(245,185,66,.1); }} .verdict.tone-bad {{ background: rgba(255,93,108,.1); }}
.verdict.tone-ok {{ background: rgba(45,212,191,.1); }} .verdict.tone-muted {{ background: rgba(255,255,255,.05); }}
h1 {{ font: 500 clamp(2rem, 1.2rem + 3.2vw, 3.6rem)/1.02 var(--display); letter-spacing: -.01em; max-width: 16em; }}
.hl-bad {{ color: var(--neg); }} .hl-ok {{ color: var(--pos); }} .muted-hl {{ color: var(--muted); }}
.lead {{ margin-top: 20px; color: var(--fg-2); font-size: clamp(15px, 1vw + 10px, 17px); max-width: 38em; }}
.host {{ margin-top: 24px; display: flex; flex-wrap: wrap; gap: 8px 18px; font: 12px/1.5 var(--mono); color: var(--muted); }}
.host b {{ color: var(--fg-2); font-weight: 500; }}

/* Donut */
.donut-fig {{ display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 24px; align-items: center; padding: 26px; border: 1px solid var(--line); border-radius: 16px; background: linear-gradient(180deg, rgba(255,255,255,.03), rgba(255,255,255,.01)); }}
.donut {{ position: relative; width: clamp(150px, 16vw, 196px); aspect-ratio: 1; }}
.donut svg {{ width: 100%; height: 100%; transform: rotate(-90deg); display: block; }}
.donut-track {{ fill: none; stroke: rgba(255,255,255,.06); stroke-width: 11; }}
.donut-seg {{ fill: none; stroke-width: 11; stroke-linecap: butt; animation: grow 1s var(--ease) both; }}
.donut-center {{ position: absolute; inset: 0; display: grid; place-content: center; text-align: center; }}
.donut-val {{ font: 500 clamp(30px, 3vw, 40px)/1 var(--display); }}
.donut-val small {{ font-size: .5em; margin-left: 2px; }}
.donut-lbl {{ font: 500 10px/1 var(--mono); letter-spacing: .16em; text-transform: uppercase; color: var(--muted); margin-top: 8px; }}
.fig-title {{ font: 500 11px/1.3 var(--mono); letter-spacing: .12em; text-transform: uppercase; margin-bottom: 14px; }}
.legend {{ display: grid; gap: 10px; }}
.legend li {{ display: grid; grid-template-columns: 10px minmax(0, 1fr) auto 46px; gap: 4px 10px; align-items: center; font-size: 13px; }}
.legend li.lg-empty {{ display: block; color: var(--muted); }}
.lg-name {{ overflow-wrap: anywhere; line-height: 1.3; color: var(--fg-2); font-family: var(--mono); font-size: 12px; }}
.lg-val {{ font: 600 13px/1 var(--mono); }}
.lg-pct {{ font: 12px/1 var(--mono); color: var(--muted); text-align: right; }}
.sw {{ display: inline-block; width: 10px; height: 10px; border-radius: 2px; flex: none; vertical-align: middle; }}
td .sw {{ margin-right: 10px; }}
@keyframes grow {{ from {{ stroke-dasharray: 0 264; }} }}

/* KPI strip */
.kpis {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--line); border-radius: 16px; overflow: hidden; background: var(--bg-2); }}
.kpi {{ padding: 22px 24px; border-left: 1px solid var(--line); }}
.kpi:first-child {{ border-left: 0; }}
.kpi-lbl {{ font: 500 11px/1.3 var(--mono); text-transform: uppercase; letter-spacing: .12em; color: var(--muted); }}
.kpi-val {{ font: 500 clamp(28px, 2.4vw, 38px)/1.1 var(--display); margin-top: 10px; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ font-size: 12.5px; color: var(--muted); margin-top: 6px; }}
.meter {{ height: 6px; margin-top: 12px; border-radius: 3px; background: rgba(255,93,108,.55); overflow: hidden; }}
.meter > span {{ display: block; height: 100%; background: linear-gradient(90deg, var(--accent), var(--pos)); border-radius: 3px 0 0 3px; transform-origin: left; animation: scale 1s var(--ease) both; }}
@keyframes scale {{ from {{ transform: scaleX(0); }} }}

/* Sections */
.section {{ margin-top: clamp(40px, 6vw, 72px); }}
.section-head {{ display: flex; flex-wrap: wrap; align-items: end; justify-content: space-between; gap: 12px 24px; margin-bottom: 22px; }}
.section-index {{ font: 500 12px/1.4 var(--mono); letter-spacing: .16em; text-transform: uppercase; color: var(--accent); margin-bottom: 10px; }}
h2 {{ font: 500 clamp(1.5rem, 1rem + 1.6vw, 2.2rem)/1.05 var(--display); }}
.section-note {{ color: var(--muted); font-size: 14px; max-width: 34em; }}
.panel {{ border: 1px solid var(--line); border-radius: 16px; background: var(--bg-2); padding: clamp(18px, 2.4vw, 28px); }}
.grid-2 {{ display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 20px; align-items: start; }}

/* Exposure chips */
.chips {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 22px; }}
.chip {{ display: flex; align-items: center; gap: 14px; padding: 12px 16px; border: 1px solid var(--line); border-radius: 12px; background: rgba(255,255,255,.02); }}
.chip.tone-bad {{ border-color: rgba(255,93,108,.4); background: rgba(255,93,108,.06); }}
.chip.tone-warn {{ border-color: rgba(245,185,66,.4); background: rgba(245,185,66,.06); }}
.chip-val {{ font: 500 26px/1 var(--display); }}
.chip-lbl {{ font-size: 13px; color: var(--fg-2); }}

/* Way map */
.waymap {{ display: grid; gap: 8px; }}
.wm-row {{ display: grid; grid-template-columns: minmax(130px, 210px) repeat(var(--ways), minmax(0, 1fr)); gap: 4px; align-items: center; }}
.wm-label {{ display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; padding-right: 12px; font-size: 13px; min-width: 0; }}
.wm-sub {{ flex-basis: 100%; font: 11px/1.2 var(--mono); color: var(--muted); }}
.wm-head .wm-label {{ font: 500 10px/1 var(--mono); letter-spacing: .14em; text-transform: uppercase; color: var(--muted); }}
.wm-num {{ text-align: center; font: 10px/1 var(--mono); color: var(--muted); }}
.wm-cell {{ height: 34px; border-radius: 5px; }}
.wm-cell.on {{ background: var(--c); box-shadow: inset 0 1px 0 rgba(255,255,255,.25); animation: pop .6s var(--ease) both; }}
.wm-cell.on.root {{ background: repeating-linear-gradient(135deg, var(--c) 0 6px, color-mix(in srgb, var(--c) 72%, #000) 6px 12px); }}
.wm-cell.off {{ background: rgba(255,255,255,.035); border: 1px dashed rgba(255,255,255,.12); }}
.wm-foot {{ margin-top: 6px; padding-top: 12px; border-top: 1px solid var(--line); }}
.wm-cont {{ height: 26px; display: grid; place-items: center; border-radius: 5px; font: 600 12px/1 var(--mono); color: var(--fg-2); background: rgba(255,255,255,.05); }}
.wm-cont.hot {{ color: #fff; background: rgba(255,93,108,.28); box-shadow: inset 0 0 0 1px rgba(255,93,108,.6); }}
.wm-cont.zero {{ color: var(--muted); background: transparent; border: 1px dashed rgba(255,255,255,.12); }}
.wm-legend {{ display: flex; flex-wrap: wrap; gap: 10px 22px; margin-top: 20px; font-size: 12.5px; color: var(--muted); }}
.wm-legend li {{ display: inline-flex; align-items: center; gap: 8px; }}
.sw-off {{ background: rgba(255,255,255,.035); border: 1px dashed rgba(255,255,255,.25); }}
.sw-hot {{ width: 16px; height: 16px; display: inline-grid; place-items: center; font: 600 9px/1 var(--mono); color: #fff; background: rgba(255,93,108,.28); box-shadow: inset 0 0 0 1px rgba(255,93,108,.6); border-radius: 3px; }}
@keyframes pop {{ from {{ opacity: 0; transform: scaleY(.4); }} }}
.tag {{ display: inline-block; padding: 3px 7px; border-radius: 4px; font: 700 9.5px/1 var(--mono); letter-spacing: .1em; text-transform: uppercase; color: var(--muted); background: rgba(255,255,255,.07); }}
.tag-bad {{ color: var(--neg); background: rgba(255,93,108,.14); }}

/* Leak bars */
.bars {{ display: grid; gap: 12px; }}
.bar-row {{ display: grid; grid-template-columns: minmax(110px, 170px) minmax(0, 1fr) 92px; gap: 14px; align-items: center; }}
.bar-name {{ display: grid; gap: 2px; min-width: 0; font-size: 13px; }}
.bar-name code {{ justify-self: start; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.bar-pid {{ font: 10.5px/1 var(--mono); color: var(--muted); padding-left: .4em; }}
.bar-track {{ height: 14px; border-radius: 4px; background: rgba(255,255,255,.04); overflow: hidden; }}
.bar {{ display: block; height: 100%; border-radius: 4px; background: linear-gradient(90deg, rgba(255,93,108,.55), var(--neg)); transform-origin: left; animation: scale .9s var(--ease) both; }}
.bar-val {{ font: 12px/1 var(--mono); color: var(--muted); text-align: right; white-space: nowrap; }}
.bar-val strong {{ color: var(--fg); font-size: 14px; margin-right: 3px; }}
.bar-share {{ display: inline-block; min-width: 34px; margin-left: 6px; color: var(--fg-2); }}

/* Alert + actions */
.alert {{ margin-top: 20px; padding: 16px 18px; border-radius: 12px; border: 1px solid rgba(245,185,66,.35); background: rgba(245,185,66,.06); }}
.alert-title {{ font: 600 11px/1.3 var(--mono); letter-spacing: .12em; text-transform: uppercase; color: var(--warn); margin-bottom: 8px; }}
.alert ul {{ display: grid; gap: 6px; font-size: 13.5px; color: var(--fg-2); }}
.alert p {{ font-size: 13.5px; color: var(--fg-2); margin-bottom: 8px; }}
.alert-info {{ border-color: rgba(127,220,240,.35); background: rgba(127,220,240,.06); }}
.alert-info .alert-title {{ color: #7fdcf0; }}
.actions {{ counter-reset: step; display: grid; gap: 14px; }}
.actions li {{ counter-increment: step; display: grid; grid-template-columns: 36px minmax(0, 1fr); gap: 14px; align-items: start; color: var(--fg-2); }}
.actions li::before {{ content: counter(step, decimal-leading-zero); font: 500 12px/36px var(--mono); text-align: center; color: var(--accent); border: 1px solid var(--line-strong); border-radius: 50%; height: 36px; }}
.actions li span {{ padding-top: 7px; }}
.assess {{ font-size: 15px; color: var(--fg); margin-bottom: 18px; }}

/* Tables */
.table-wrap {{ overflow-x: auto; -webkit-overflow-scrolling: touch; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
th {{ text-align: left; font: 500 10.5px/1.3 var(--mono); text-transform: uppercase; letter-spacing: .12em; color: var(--muted); padding: 0 12px 12px; border-bottom: 1px solid var(--line-strong); white-space: nowrap; }}
td {{ padding: 12px; border-bottom: 1px solid var(--line); vertical-align: middle; }}
tr:last-child td {{ border-bottom: 0; }}
td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
td.cmd {{ min-width: 280px; word-break: break-all; }}
td.cmd code {{ background: none; padding: 0; color: var(--fg-2); }}
.leak-cnt {{ display: inline-block; min-width: 30px; text-align: center; padding: 3px 8px; border-radius: 4px; font: 700 12px/1.2 var(--mono); background: rgba(255,93,108,.14); color: var(--neg); }}
.empty {{ color: var(--muted); text-align: center; padding: 18px; }}
.empty.ok {{ color: var(--pos); }}

/* CTA */
.cta {{ position: relative; overflow: hidden; display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 24px 40px; align-items: center; padding: clamp(26px, 4vw, 44px); border-radius: 20px; border: 1px solid rgba(0,180,216,.35); background: radial-gradient(600px 260px at 100% 0%, rgba(0,180,216,.22), transparent 70%), var(--bg-3); }}
.cta h2 {{ max-width: 18em; }}
.cta p {{ margin-top: 12px; color: var(--fg-2); max-width: 40em; }}
.btn {{ display: inline-flex; align-items: center; gap: 10px; min-height: 48px; padding: 0 24px; border-radius: 999px; font-weight: 500; font-size: 15px; background: var(--fg); color: var(--bg); white-space: nowrap; transition: background-color .2s var(--ease), transform .2s var(--ease); }}
.btn:hover {{ background: var(--accent); }}
.btn:active {{ transform: translateY(1px); }}

.md-box {{ border: 1px solid var(--line); border-radius: 16px; padding: clamp(18px, 2.4vw, 26px); background: var(--bg-2); }}
.md-head {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px 24px; }}
.md-head .fig-title {{ margin-bottom: 6px; }}
.md-note {{ font-size: 13.5px; color: var(--muted); }}
details {{ margin-top: 16px; border-top: 1px solid var(--line); padding-top: 14px; }}
.top-actions {{ display: flex; align-items: center; gap: 10px; }}
.btn-ghost {{ display: inline-flex; align-items: center; gap: 6px; font: 500 11px/1 var(--mono); letter-spacing: .1em; text-transform: uppercase; color: var(--fg-2); border: 1px solid var(--line-strong); border-radius: 999px; padding: 7px 12px; white-space: nowrap; transition: color .2s, border-color .2s; }}
.btn-ghost:hover {{ color: var(--fg); border-color: var(--fg); }}

/* Remediation curve */
.curve {{ padding: 26px 8px 0 46px; }}
.cv-plot {{ position: relative; height: clamp(230px, 26vw, 320px); }}
.cv-plot svg {{ position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; display: block; }}
.cv-line {{ fill: none; stroke: var(--accent); stroke-width: 2.5; stroke-linejoin: round; stroke-linecap: round; vector-effect: non-scaling-stroke; }}
.cv-target {{ stroke: var(--pos); stroke-width: 1.2; stroke-dasharray: 5 5; vector-effect: non-scaling-stroke; }}
.cv-target-lbl {{ position: absolute; left: 0; top: 0; transform: translateY(calc(-100% - 6px)); font: 500 10px/1 var(--mono); letter-spacing: .14em; text-transform: uppercase; color: var(--pos); }}
.cv-grid {{ position: absolute; left: 0; right: 0; border-top: 1px solid var(--line); }}
.cv-grid i {{ position: absolute; left: -46px; width: 36px; transform: translateY(-50%); text-align: right; font: 10.5px/1 var(--mono); font-style: normal; color: var(--muted); }}
.cv-pt {{ position: absolute; z-index: 2; width: 10px; height: 10px; margin: -5px 0 0 -5px; border-radius: 50%; background: var(--bg-2); border: 2px solid var(--accent); outline: none; }}
.cv-pt::before {{ content: ""; position: absolute; inset: -11px; border-radius: 50%; }}
.cv-pt.crit {{ width: 14px; height: 14px; margin: -7px 0 0 -7px; background: var(--pos); border-color: var(--bg-2); box-shadow: 0 0 0 2px var(--pos), 0 0 0 7px rgba(45,212,191,.18); }}
.cv-pt.crit-now {{ background: var(--neg); box-shadow: 0 0 0 2px var(--neg), 0 0 0 7px rgba(255,93,108,.2); }}
.cv-pt:hover, .cv-pt:focus-visible {{ z-index: 6; transform: scale(1.25); }}
.cv-tip {{ position: absolute; bottom: calc(100% + 12px); left: 50%; transform: translateX(-50%); width: max-content; max-width: 260px; padding: 8px 11px; border-radius: 8px; background: var(--bg-3); border: 1px solid var(--line-strong); box-shadow: 0 8px 24px rgba(0,0,0,.6); font: 12px/1.45 var(--sans); color: var(--fg); pointer-events: none; opacity: 0; transition: opacity .15s; }}
.cv-pt.tip-l .cv-tip {{ left: -6px; transform: none; }}
.cv-pt.tip-r .cv-tip {{ left: auto; right: -6px; transform: none; }}
.cv-pt:hover .cv-tip, .cv-pt:focus-visible .cv-tip {{ opacity: 1; }}
.cv-badge {{ position: absolute; z-index: 3; pointer-events: none; white-space: nowrap; padding: 4px 8px; border-radius: 6px; background: var(--bg-2); border: 1px solid currentColor; font: 600 12px/1 var(--mono); transform: translate(-50%, calc(-100% - 14px)); }}
.cv-badge.below {{ transform: translate(10px, 12px); }}
.cv-badge.above-r {{ transform: translate(10px, calc(-100% - 10px)); }}
.cv-badge.a-r {{ transform: translate(calc(-100% + 8px), calc(-100% - 14px)); }}
.cv-calls {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin: 22px 0 0 -38px; }}
.cv-call {{ display: grid; grid-template-columns: 12px minmax(0, 1fr); gap: 12px; padding: 14px 16px; border-radius: 12px; border: 1px solid var(--line); background: rgba(255,255,255,.02); }}
.cv-call.tone-bad {{ border-color: rgba(255,93,108,.35); }}
.cv-call.tone-ok {{ border-color: rgba(45,212,191,.3); }}
.cv-call-dot {{ width: 12px; height: 12px; margin-top: 2px; border-radius: 50%; background: currentColor; box-shadow: 0 0 0 4px color-mix(in srgb, currentColor 22%, transparent); }}
.cv-call-head {{ font: 500 10.5px/1.3 var(--mono); letter-spacing: .12em; text-transform: uppercase; color: var(--fg-2); }}
.cv-call-val {{ font: 500 30px/1.1 var(--display); margin-top: 6px; }}
.cv-call-val small {{ font-size: .55em; margin-left: 2px; }}
.cv-call-desc {{ font-size: 12.5px; color: var(--muted); margin-top: 4px; }}
.cv-xaxis {{ position: relative; height: 42px; margin-top: 12px; }}
.cv-x {{ position: absolute; top: 0; transform: translateX(-50%); display: grid; justify-items: center; gap: 4px; }}
.cv-x b {{ font: 600 11px/1 var(--mono); color: var(--muted); }}
.cv-x em {{ font: 10px/1 var(--mono); font-style: normal; color: var(--muted); max-width: 84px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.cv-x.crit b, .cv-x.crit em {{ color: var(--fg); }}
.cv-xtitle {{ margin-top: 6px; font: 11px/1.4 var(--mono); color: var(--muted); text-align: right; }}
summary {{ cursor: pointer; font: 500 12px/1.3 var(--mono); letter-spacing: .08em; color: var(--fg-2); }}
summary:hover {{ color: var(--fg); }}
pre {{ margin: 14px 0 0; padding: 16px; background: #000; border: 1px solid var(--line); border-radius: 8px; overflow-x: auto; font: 12px/1.5 var(--mono); color: var(--fg-2); }}

footer {{ margin-top: 48px; padding-top: 22px; border-top: 1px solid var(--line); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px 24px; font: 12px/1.5 var(--mono); color: var(--muted); }}
footer a {{ color: var(--fg-2); border-bottom: 1px solid var(--line-strong); }}
footer a:hover {{ color: var(--fg); border-color: var(--fg); }}

@media (max-width: 960px) {{
  .cv-calls {{ grid-template-columns: minmax(0, 1fr); }}
  .hero, .grid-2 {{ grid-template-columns: minmax(0, 1fr); }}
  .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .kpi:nth-child(3) {{ border-left: 0; }}
  .kpi:nth-child(n+3) {{ border-top: 1px solid var(--line); }}
}}
@media (max-width: 640px) {{
  .brand-sub {{ display: none; }}
  .brand-name {{ letter-spacing: .14em; }}
  .ro {{ letter-spacing: .06em; padding: 7px 10px; }}
  .donut-fig {{ grid-template-columns: minmax(0, 1fr); justify-items: center; }}
  .donut-fig figcaption {{ width: 100%; }}
  .wm-row {{ grid-template-columns: 92px repeat(var(--ways), minmax(0, 1fr)); gap: 3px; }}
  .wm-label .tag {{ display: none; }}
  .wm-cell {{ height: 26px; }}
  .wm-num {{ font-size: 8.5px; }}
  .bar-row {{ grid-template-columns: minmax(0, 1fr) 84px; gap: 6px 10px; }}
  .bar-track {{ grid-column: 1 / -1; grid-row: 2; }}
  .cta {{ grid-template-columns: minmax(0, 1fr); }}
  .top-actions .ro {{ display: none; }}
  .curve {{ padding-left: 34px; padding-right: 0; }}
  .cv-grid i {{ left: -36px; width: 30px; }}
  .cv-x em {{ display: none; }}
  .cv-calls {{ grid-template-columns: minmax(0, 1fr); margin-left: -28px; }}
  .md-head .btn {{ width: 100%; }}
  .btn {{ justify-content: center; }}
}}
@media (prefers-reduced-motion: reduce) {{ *, *::before, *::after {{ animation: none !important; transition: none !important; }} }}
@media print {{
  * {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; animation: none !important; }}
  details:not([open]) {{ display: none; }}
  .section, .cta {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">{_GLYPH}<span class="brand-name">resctrl-audit</span><span class="brand-sub">L3 cache isolation report</span></div>
    <div class="top-actions">
      <a class="btn-ghost" href="{md_href}" download="{esc(md_name)}"><span aria-hidden="true">&darr;</span> Markdown</a>
      <span class="ro">100% read-only · {esc(res.mode)}</span>
    </div>
  </header>

  <section class="hero">
    <div>
      <p class="eyebrow">Verdict <span class="verdict tone-{tone}">{esc(res.verdict)}</span></p>
      <h1>{_headline(res)}</h1>
      <p class="lead">{esc(res.verdict_reason)}</p>
      <div class="host">
        <span>host <b>{esc(h.hostname)}</b></span>
        <span>cpu <b>{esc(h.cpu_model)}</b></span>
        <span>kernel <b>{esc(h.kernel)} ({esc(h.arch)})</b></span>
        <span>topology <b>{h.logical_cpus} CPUs · {h.sockets} socket(s)</b></span>
        <span>scanned <b>{esc(res.generated_at_utc)}</b></span>
      </div>
    </div>
    {_render_donut(res, colors)}
  </section>

  <section class="kpis" aria-label="Key figures">
    <div class="kpi">
      <p class="kpi-lbl">Isolation coverage</p>
      <p class="kpi-val">{res.coverage_pct:.1f}%</p>
      <div class="meter" role="img" aria-label="{cov:.1f}% confined"><span style="width:{cov:.1f}%"></span></div>
      <p class="kpi-sub">{res.confined_user_tids} of {res.total_user_tids} user threads confined</p>
    </div>
    <div class="kpi">
      <p class="kpi-lbl">Unconfined threads</p>
      <p class="kpi-val tone-{leak_tone}">{res.leaked_root_user_tids}</p>
      <p class="kpi-sub">in root <code>/</code> · {res.kernel_tids_ignored} kernel threads ignored{f" · {res.cpu_confined_root_tids} confined by CPU" if res.cpu_confined_root_tids else ""}</p>
    </div>
    <div class="kpi">
      <p class="kpi-lbl">Root <code>/</code> L3 reach</p>
      <p class="kpi-val{' tone-bad' if root and root.user_tids > 0 and W and root.way_count == W else ''}">{reach}</p>
      <p class="kpi-sub">ways · {reach_pct}</p>
    </div>
    <div class="kpi">
      <p class="kpi-lbl">L3 geometry</p>
      <p class="kpi-val">{h.l3_way_count} ways</p>
      <p class="kpi-sub">mask {esc(h.l3_cbm_mask_hex)} · {h.num_closids} CLOSIDs · {len(res.groups)} group(s){" · CDP" if h.l3_cdp else ""}</p>
    </div>
  </section>

  <section class="section">
    <div class="section-head">
      <div><p class="section-index">01 — Cache-way map</p><h2>Who can allocate into which L3 way</h2></div>
      <p class="section-note">Each column is one L3 cache way (domain 0). Ways shared by several groups are where unconfined threads evict protected data.</p>
    </div>
    <div class="panel">
      {_exposure_chips(res)}
      {_render_way_map(res, colors)}
      {overlap_html}
    </div>
  </section>

  <section class="section">
    <div class="section-head">
      <div><p class="section-index">02 — Root leaks</p><h2>Processes leaking into root <code>/</code></h2></div>
      <p class="section-note">Threads attached to no control group inherit the root mask: {reach} ways of L3. Top {n_procs} process(es) by threads in <code>/</code>.</p>
    </div>
    <div class="grid-2">
      <div class="panel">{_render_leak_bars(res)}{cpu_html}</div>
      <div class="panel">
        <p class="fig-title">Assessment</p>
        <p class="assess">{esc(res.verdict_reason)}</p>
        <p class="fig-title">Recommended actions</p>
        <ol class="actions">{rec_items}</ol>
      </div>
    </div>
  </section>

  <section class="section">
    <div class="section-head">
      <div><p class="section-index">03 — Remediation path</p><h2>Critical points on the way to full isolation</h2></div>
      <p class="section-note">Each step moves one more leaking process out of root <code>/</code>, largest first. A what-if computed from this scan's own thread counts. Hover a point for details.</p>
    </div>
    <div class="panel">{_render_curve(res)}</div>
  </section>

  <section class="section">
    <div class="section-head">
      <div><p class="section-index">04 — Details</p><h2>Control groups &amp; leaking PIDs</h2></div>
    </div>
    <div class="panel table-wrap">
      <table>
        <thead><tr><th>Group</th><th>L3 mask</th><th class="num">Ways</th><th class="num">User threads</th><th class="num">Kernel threads</th><th class="num">PIDs</th><th>CPUs</th></tr></thead>
        <tbody>{"".join(group_rows)}</tbody>
      </table>
    </div>
    <div class="panel table-wrap" style="margin-top:20px">
      <table>
        <thead><tr><th class="num">PID</th><th class="num">Threads in /</th><th>Process</th><th>Owner</th><th>Command</th></tr></thead>
        <tbody>{"".join(leak_rows)}</tbody>
      </table>
    </div>
  </section>

  <section class="section cta">
    <div>
      <p class="section-index">Firmcore</p>
      <h2>Static partitions decay. Keep isolation enforced.</h2>
      <p>This report is a point-in-time snapshot: every restart, cron job or new worker can fall back to root <code>/</code>. Looking for autonomous, zero-toil sched_ext + resctrl isolation? Start with a free audit.</p>
    </div>
    <a class="btn" href="https://firmcore.dev" rel="noopener">Request a free audit <span aria-hidden="true">&rarr;</span></a>
  </section>

  <section class="section">
    <div class="md-box">
      <div class="md-head">
        <div><p class="fig-title">Markdown summary</p><p class="md-note">Ready to paste into Slack, a ticket or an AI assistant (same output as <code>--summary-md</code>).</p></div>
        <a class="btn" href="{md_href}" download="{esc(md_name)}"><span aria-hidden="true">&darr;</span> Download .md</a>
      </div>
      <details>
        <summary>Preview</summary>
        <pre>{md_block}</pre>
      </details>
    </div>
  </section>

  <footer>
    <span>resctrl-audit v{esc(res.version)} · Apache-2.0 · read-only scan · zero network requests</span>
    <span>Read-only open-source diagnostic by <a href="https://firmcore.dev" rel="noopener">firmcore.dev</a></span>
  </footer>
</div>
</body>
</html>
"""
