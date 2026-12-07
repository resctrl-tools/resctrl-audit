"""Command-line interface for resctrl-audit (Apache-2.0, 100% read-only)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .collector import collect_demo, collect_live
from .report import render_html, render_json, render_summary_md, render_terminal

# Exit codes with --fail-on-leak (without it, a completed scan always exits 0):
EXIT_CLEAN = 0        # resctrl mounted and readable, no user-space thread exposed to the root mask
EXIT_LEAK = 1         # root leaks or unconfined workloads detected
EXIT_ENVIRONMENT = 2  # resctrl not mounted, unreadable, or another environment error (also argparse errors)
LEAK_VERDICTS = ("PARTIAL_LEAK", "UNCONFINED")
ENV_VERDICTS = ("RESCTRL_UNAVAILABLE", "RESCTRL_UNREADABLE")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="resctrl-audit",
        description=(
            "100% read-only Linux /sys/fs/resctrl root-group leak detector and "
            "L3 cache partition auditor (zero system writes, zero network traffic)."
        ),
    )
    p.add_argument("--demo", action="store_true", help="Run deterministic offline demo scenario (no OS access)")
    p.add_argument("--resctrl-root", default="/sys/fs/resctrl", help="Path to mounted resctrl root (default: /sys/fs/resctrl)")
    p.add_argument("--proc-root", default="/proc", help="Path to procfs root (default: /proc)")
    p.add_argument("--top", type=int, default=15, help="Maximum leaking root processes to list (default: 15)")
    p.add_argument(
        "--html",
        nargs="?",
        const="resctrl-audit-report.html",
        default=None,
        metavar="PATH",
        help="Write self-contained local HTML report (default path: resctrl-audit-report.html)",
    )
    p.add_argument("--summary-md", action="store_true", help="Print compact Markdown diagnostic summary (AI/Slack ready)")
    p.add_argument("--json", action="store_true", help="Print structured JSON output to stdout")
    p.add_argument(
        "--fail-on-leak",
        action="store_true",
        help=(
            "Deterministic exit code for cron/CI/monitoring: 0 = resctrl mounted and readable, no leak; "
            "1 = root leaks or unconfined workloads; 2 = resctrl not mounted, unreadable or environment error"
        ),
    )
    p.add_argument("--version", action="version", version=f"resctrl-audit {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    res = collect_demo() if args.demo else collect_live(
        resctrl_root=args.resctrl_root,
        proc_root=args.proc_root,
        top_n=args.top,
    )

    if args.html:
        out_path = Path(args.html)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(render_html(res), encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"resctrl-audit: cannot write HTML report {out_path}: {exc}\n")
            return EXIT_ENVIRONMENT
        if not args.json and not args.summary_md:
            sys.stderr.write(f"Wrote self-contained HTML report: {out_path}\n")

    if args.json:
        sys.stdout.write(render_json(res))
    elif args.summary_md:
        sys.stdout.write(render_summary_md(res))
    else:
        sys.stdout.write(render_terminal(res))

    return exit_code(res.verdict, args.fail_on_leak)


def exit_code(verdict: str, fail_on_leak: bool) -> int:
    """0 / 1 / 2 with --fail-on-leak (never a silent 0 when resctrl is missing); always 0 otherwise."""
    if not fail_on_leak:
        return EXIT_CLEAN
    if verdict in ENV_VERDICTS:
        return EXIT_ENVIRONMENT
    if verdict in LEAK_VERDICTS:
        return EXIT_LEAK
    return EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
