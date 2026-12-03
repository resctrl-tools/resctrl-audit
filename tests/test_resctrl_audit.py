"""Unit & read-only safety tests for resctrl-audit (Apache-2.0)."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from resctrl_audit import FOOTER_LINE
from resctrl_audit.cli import main as cli_main
from resctrl_audit.collector import collect_demo, collect_live
from resctrl_audit.report import render_html, render_summary_md


def _mk_proc_task(proc_root: Path, tid: int, tgid: int, comm: str, cmdline: str, uid: int = 1000, ppid: int = 1, kthread: bool = False) -> None:
    tdir = proc_root / str(tid)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "comm").write_text(comm + "\n", encoding="utf-8")
    (tdir / "cmdline").write_bytes(b"" if kthread else cmdline.replace(" ", "\x00").encode("utf-8"))
    status = [
        f"Name:\t{comm}",
        f"Tgid:\t{tgid}",
        f"Pid:\t{tid}",
        f"PPid:\t{ppid}",
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}",
    ]
    if kthread:
        status.append("Kthread:\t1")
    (tdir / "status").write_text("\n".join(status) + "\n", encoding="utf-8")


def _mk_resctrl_fixture(base: Path, *, child_groups: dict, root_tids: list[int], root_mask: str = "fff", full_mask: str = "fff") -> tuple[Path, Path]:
    r = base / "resctrl"
    p = base / "proc"
    (r / "info" / "L3").mkdir(parents=True)
    p.mkdir(parents=True)
    (r / "info" / "L3" / "cbm_mask").write_text(full_mask + "\n", encoding="utf-8")
    (r / "info" / "L3" / "min_cbm_bits").write_text("1\n", encoding="utf-8")
    (r / "info" / "L3" / "num_closids").write_text("15\n", encoding="utf-8")
    (r / "schemata").write_text(f"L3:0={root_mask}\n", encoding="utf-8")
    (r / "tasks").write_text("\n".join(str(t) for t in root_tids) + ("\n" if root_tids else ""), encoding="utf-8")
    (p / "cpuinfo").write_text("processor\t: 0\nmodel name\t: Test Bare-Metal CPU\nphysical id\t: 0\n", encoding="utf-8")

    for gname, (gmask, gtids) in child_groups.items():
        gd = r / gname
        gd.mkdir(parents=True)
        (gd / "schemata").write_text(f"L3:0={gmask}\n", encoding="utf-8")
        (gd / "tasks").write_text("\n".join(str(t) for t in gtids) + ("\n" if gtids else ""), encoding="utf-8")
    return r, p


class TestResctrlAudit(unittest.TestCase):
    def test_demo_mode_outputs_and_footer(self):
        res = collect_demo()
        self.assertTrue(res.read_only)
        self.assertEqual(res.verdict, "PARTIAL_LEAK")
        self.assertGreater(res.leaked_root_user_tids, 0)
        self.assertAlmostEqual(res.coverage_pct, 70.9, places=1)
        self.assertIn("https://firmcore.dev", res.footer)

        md = render_summary_md(res)
        self.assertIn("PARTIAL_LEAK", md)
        self.assertIn("zstd", md)
        self.assertIn(FOOTER_LINE, md)

        html = render_html(res)
        self.assertIn("<!doctype html>", html.lower())
        self.assertIn("resctrl-audit", html)
        self.assertIn("https://firmcore.dev", html)
        # Ensure zero external network assets (scripts, stylesheets, images, fonts)
        self.assertNotRegex(html, r'(?i)<(script|link|img)[^>]+https?://')
        self.assertNotIn("@import", html)

    def test_live_fixture_partial_leak_and_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r, p = _mk_resctrl_fixture(
                base,
                child_groups={"db-oltp": ("0ff", [101, 102]), "batch": ("f00", [201])},
                root_tids=[2, 3, 301, 302, 401],
            )
            _mk_proc_task(p, 2, 2, "kthreadd", "", uid=0, ppid=0, kthread=True)
            _mk_proc_task(p, 3, 3, "kworker/0:0", "", uid=0, ppid=2, kthread=True)
            _mk_proc_task(p, 101, 101, "postgres", "postgres: writer")
            _mk_proc_task(p, 102, 101, "postgres", "postgres: backend")
            _mk_proc_task(p, 201, 201, "etl", "/usr/bin/etl --batch")
            _mk_proc_task(p, 301, 301, "zstd", "zstd -T2 backup.tar")
            _mk_proc_task(p, 302, 301, "zstd", "zstd -T2 backup.tar")
            _mk_proc_task(p, 401, 401, "vector", "/usr/bin/vector")

            # Enforce strict read-only permissions on resctrl fixture tree
            os.chmod(r, 0o555)
            try:
                res = collect_live(resctrl_root=str(r), proc_root=str(p))
            finally:
                os.chmod(r, 0o755)

            self.assertEqual(res.verdict, "PARTIAL_LEAK")
            self.assertEqual(res.kernel_tids_ignored, 2)
            self.assertEqual(res.confined_user_tids, 3)
            self.assertEqual(res.leaked_root_user_tids, 3)
            self.assertEqual(res.total_user_tids, 6)
            self.assertAlmostEqual(res.coverage_pct, 50.0, places=1)
            self.assertEqual(res.leaking_processes[0].comm, "zstd")
            self.assertEqual(res.leaking_processes[0].thread_count_in_root, 2)
            self.assertTrue(len(res.overlaps) >= 1)

    def test_live_fixture_clean_and_unconfined_and_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Clean: only kernel threads in root
            r1, p1 = _mk_resctrl_fixture(base / "c", child_groups={"app": ("0ff", [100])}, root_tids=[2])
            _mk_proc_task(p1, 2, 2, "kthreadd", "", uid=0, ppid=0, kthread=True)
            _mk_proc_task(p1, 100, 100, "redis-server", "redis-server *:6379")
            res_clean = collect_live(str(r1), str(p1))
            self.assertEqual(res_clean.verdict, "CLEAN")
            self.assertAlmostEqual(res_clean.coverage_pct, 100.0, places=1)

            # Unconfined: mounted resctrl with zero child groups
            r2, p2 = _mk_resctrl_fixture(base / "u", child_groups={}, root_tids=[500])
            _mk_proc_task(p2, 500, 500, "postgres", "postgres -D /var/lib/pg")
            res_unc = collect_live(str(r2), str(p2))
            self.assertEqual(res_unc.verdict, "UNCONFINED")
            self.assertAlmostEqual(res_unc.coverage_pct, 0.0, places=1)

            # Unavailable
            res_na = collect_live(str(base / "does-not-exist"), str(p2))
            self.assertEqual(res_na.verdict, "RESCTRL_UNAVAILABLE")

    def test_cli_flags_and_fail_on_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "resctrl-audit-report.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--demo", "--json", "--html", str(html_out), "--fail-on-leak"])
            self.assertEqual(rc, 2)
            data = json.loads(buf.getvalue())
            self.assertTrue(data["read_only"])
            self.assertEqual(data["verdict"], "PARTIAL_LEAK")
            self.assertTrue(html_out.is_file())
            self.assertIn("resctrl-audit", html_out.read_text(encoding="utf-8"))

    def test_c_scanner_against_real_fixture(self):
        repo_root = Path(__file__).resolve().parent.parent
        c_bin = repo_root / "build" / "resctrl-leak-scan"
        if not c_bin.is_file():
            self.skipTest("C scanner binary not built yet")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r, p = _mk_resctrl_fixture(
                base,
                child_groups={"oltp": ("0ff", [101])},
                root_tids=[2, 301],
            )
            _mk_proc_task(p, 2, 2, "kthreadd", "", uid=0, ppid=0, kthread=True)
            _mk_proc_task(p, 101, 101, "postgres", "postgres")
            _mk_proc_task(p, 301, 301, "zstd", "zstd backup")
            out = subprocess.check_output(
                [str(c_bin), "--json", "--resctrl-root", str(r), "--proc-root", str(p)],
                text=True,
            )
            payload = json.loads(out)
            self.assertTrue(payload["read_only"])
            self.assertEqual(payload["verdict"], "PARTIAL_LEAK")
            self.assertEqual(payload["leaked_root_user_tids"], 1)
            self.assertEqual(payload["confined_user_tids"], 1)

    def test_html_has_zero_external_assets(self):
        res = collect_demo()
        html = render_html(res)
        urls = re.findall(r'https?://[^\s"\'<>]+', html)
        self.assertEqual(set(urls), {"https://firmcore.dev"})


if __name__ == "__main__":
    unittest.main()
