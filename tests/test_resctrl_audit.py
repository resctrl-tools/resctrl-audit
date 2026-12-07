"""Unit & read-only safety tests for resctrl-audit (Apache-2.0)."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from resctrl_audit import FOOTER_LINE
from resctrl_audit.cli import main as cli_main
from resctrl_audit.collector import collect_demo, collect_live
from resctrl_audit.report import render_html, render_json, render_summary_md


def _mk_proc_task(proc_root: Path, tid: int, tgid: int, comm: str, cmdline: str, uid: int = 1000, ppid: int = 1, kthread: bool = False, cpus: str = "") -> None:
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
    if cpus:
        status.append(f"Cpus_allowed_list:\t{cpus}")
    (tdir / "status").write_text("\n".join(status) + "\n", encoding="utf-8")


def _schemata(mask, cdp: bool) -> str:
    """mask: 'fff' or, with CDP, a (code, data) tuple."""
    if cdp:
        code, data = mask if isinstance(mask, tuple) else (mask, mask)
        return f"L3CODE:0={code};1={code}\nL3DATA:0={data};1={data}\nMB:0=100;1=100\n"
    return f"L3:0={mask}\n"


def _mk_resctrl_fixture(base: Path, *, child_groups: dict, root_tids: list[int], root_mask="fff", full_mask: str = "fff",
                        cdp: bool = False, cpus: dict = None) -> tuple[Path, Path]:
    r = base / "resctrl"
    p = base / "proc"
    info_dirs = ("L3CODE", "L3DATA") if cdp else ("L3",)
    for d in info_dirs:
        (r / "info" / d).mkdir(parents=True)
        (r / "info" / d / "cbm_mask").write_text(full_mask + "\n", encoding="utf-8")
        (r / "info" / d / "min_cbm_bits").write_text("1\n", encoding="utf-8")
        (r / "info" / d / "num_closids").write_text("8\n" if cdp else "15\n", encoding="utf-8")
    p.mkdir(parents=True)
    (r / "schemata").write_text(_schemata(root_mask, cdp), encoding="utf-8")
    (r / "tasks").write_text("\n".join(str(t) for t in root_tids) + ("\n" if root_tids else ""), encoding="utf-8")
    (p / "cpuinfo").write_text("processor\t: 0\nmodel name\t: Test Bare-Metal CPU\nphysical id\t: 0\n", encoding="utf-8")

    for gname, (gmask, gtids) in child_groups.items():
        gd = r / gname
        gd.mkdir(parents=True)
        (gd / "schemata").write_text(_schemata(gmask, cdp), encoding="utf-8")
        (gd / "tasks").write_text("\n".join(str(t) for t in gtids) + ("\n" if gtids else ""), encoding="utf-8")
        (gd / "cpus_list").write_text((cpus or {}).get(gname, "") + "\n", encoding="utf-8")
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
            self.assertEqual(rc, 1)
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

    # ------------------------------------------------------------------ cpus_list precedence
    def _cpu_fixture(self, base: Path, all_pinned: bool = False):
        r, p = _mk_resctrl_fixture(
            base,
            child_groups={"db": ("0ff", [101]), "pinned": ("f00", [])},
            root_tids=[2, 301, 302] if all_pinned else [2, 301, 302, 401, 501, 601],
            cpus={"db": "", "pinned": "4-7"},
        )
        (r / "cpus_list").write_text("0-3\n", encoding="utf-8")
        _mk_proc_task(p, 2, 2, "kthreadd", "", uid=0, ppid=0, kthread=True, cpus="0-7")
        _mk_proc_task(p, 101, 101, "postgres", "postgres -D /data", cpus="0-7")
        _mk_proc_task(p, 301, 301, "zstd", "zstd -T2 backup.tar", cpus="4-5")      # only on 'pinned' CPUs
        _mk_proc_task(p, 302, 301, "zstd", "zstd -T2 backup.tar", cpus="6,7")      # same process, other thread
        if not all_pinned:
            _mk_proc_task(p, 401, 401, "vector", "/usr/bin/vector", cpus="0-7")    # partly on pinned CPUs
            _mk_proc_task(p, 501, 501, "etl", "/usr/bin/etl", cpus="0-3")          # never on pinned CPUs
            _mk_proc_task(p, 601, 601, "cron", "/usr/sbin/cron")                   # affinity unknown -> exposed
        return r, p

    def test_cpus_list_precedence_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, p = self._cpu_fixture(Path(tmp))
            res = collect_live(str(r), str(p))
            self.assertEqual(res.verdict, "PARTIAL_LEAK")
            self.assertEqual(res.cpu_confined_root_tids, 2)
            self.assertEqual(res.cpu_partial_root_tids, 1)
            self.assertEqual(res.leaked_root_user_tids, 3)
            self.assertEqual(res.confined_user_tids, 3)          # postgres + 2 CPU-confined zstd threads
            self.assertEqual(res.total_user_tids, 6)
            self.assertEqual([p_.comm for p_ in res.leaking_processes], ["cron", "etl", "vector"])
            self.assertEqual(len(res.cpu_confined_processes), 1)
            self.assertEqual(res.cpu_confined_processes[0].comm, "zstd")
            self.assertEqual(res.cpu_confined_processes[0].group_name, "pinned")
            self.assertEqual(res.cpu_confined_processes[0].thread_count_in_root, 2)
            pinned = next(g for g in res.groups if g.name == "pinned")
            self.assertEqual((pinned.cpus_list, pinned.cpu_count), ("4-7", 4))
            self.assertEqual(next(g for g in res.groups if g.is_root).cpus_list, "0-3")
            # Shown in every output format
            out = io.StringIO()
            with redirect_stdout(out):
                cli_main(["--resctrl-root", str(r), "--proc-root", str(p)])
            self.assertIn("confined by CPU-assigned groups", out.getvalue())
            self.assertIn("4-7", out.getvalue())
            md = render_summary_md(res)
            self.assertIn("`cpus_list`", md)
            self.assertIn("| `301` | 2 | `zstd` | `pinned` |", md)
            html = render_html(res)
            self.assertIn("Confined by CPU-assigned groups", html)
            self.assertIn("<th>CPUs</th>", html)
            data = json.loads(render_json(res))
            self.assertEqual(data["cpu_confined_root_tids"], 2)
            self.assertEqual(data["cpu_confined_processes"][0]["group_name"], "pinned")

    def test_cpus_list_all_pinned_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, p = self._cpu_fixture(Path(tmp), all_pinned=True)
            res = collect_live(str(r), str(p))
            self.assertEqual(res.verdict, "CLEAN")
            self.assertEqual(res.leaked_root_user_tids, 0)
            self.assertEqual(res.cpu_confined_root_tids, 2)
            self.assertIn("through CPU-assigned groups", res.verdict_reason)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--resctrl-root", str(r), "--proc-root", str(p), "--fail-on-leak", "--json"]), 0)

    # ------------------------------------------------------------------ CDP (L3CODE / L3DATA)
    def test_cdp_schemata(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, p = _mk_resctrl_fixture(
                Path(tmp),
                child_groups={"oltp": (("0f0", "00f"), [101])},
                root_tids=[301],
                root_mask=("ff0", "fff"),
                cdp=True,
            )
            self.assertFalse((r / "info" / "L3").exists())
            _mk_proc_task(p, 101, 101, "postgres", "postgres")
            _mk_proc_task(p, 301, 301, "zstd", "zstd backup")
            res = collect_live(str(r), str(p))
            self.assertTrue(res.host.resctrl_mounted)
            self.assertTrue(res.host.l3_cdp)
            self.assertEqual(res.host.l3_way_count, 12)
            self.assertEqual(res.verdict, "PARTIAL_LEAK")
            root = next(g for g in res.groups if g.is_root)
            oltp = next(g for g in res.groups if g.name == "oltp")
            self.assertEqual((root.code_way_count, root.data_way_count, root.way_count), (8, 12, 12))
            self.assertEqual((oltp.code_way_count, oltp.data_way_count, oltp.way_count), (4, 4, 8))
            self.assertEqual(oltp.schemata_l3, {"0": "ff", "1": "ff"})     # union of code and data
            self.assertTrue(all(g.way_count > 0 for g in res.groups))
            self.assertTrue(any("4 L3CODE way(s)" in o for o in res.overlaps))
            self.assertTrue(any("4 L3DATA way(s)" in o for o in res.overlaps))
            out = io.StringIO()
            with redirect_stdout(out):
                cli_main(["--resctrl-root", str(r), "--proc-root", str(p)])
            self.assertIn("CDP: L3CODE/L3DATA", out.getvalue())
            self.assertIn("C:0x0f0 D:0x00f", out.getvalue())
            self.assertIn("CDP (`L3CODE`/`L3DATA`)", render_summary_md(res))
            self.assertIn("C:0x0f0 D:0x00f", render_html(res))
            self.assertTrue(json.loads(render_json(res))["host"]["l3_cdp"])

    # ------------------------------------------------------------------ exit codes 0 / 1 / 2
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r_ok, p_ok = _mk_resctrl_fixture(base / "ok", child_groups={"app": ("0ff", [100])}, root_tids=[2])
            _mk_proc_task(p_ok, 2, 2, "kthreadd", "", uid=0, ppid=0, kthread=True)
            _mk_proc_task(p_ok, 100, 100, "redis-server", "redis-server *:6379")
            r_leak, p_leak = _mk_resctrl_fixture(base / "leak", child_groups={"app": ("0ff", [100])}, root_tids=[300])
            _mk_proc_task(p_leak, 100, 100, "redis-server", "redis-server")
            _mk_proc_task(p_leak, 300, 300, "zstd", "zstd backup")
            r_unc, p_unc = _mk_resctrl_fixture(base / "unc", child_groups={}, root_tids=[300])
            _mk_proc_task(p_unc, 300, 300, "zstd", "zstd backup")

            def rc(*args):
                with redirect_stdout(io.StringIO()):
                    return cli_main(list(args))

            self.assertEqual(rc("--resctrl-root", str(r_ok), "--proc-root", str(p_ok), "--fail-on-leak"), 0)
            self.assertEqual(rc("--resctrl-root", str(r_leak), "--proc-root", str(p_leak), "--fail-on-leak"), 1)
            self.assertEqual(rc("--resctrl-root", str(r_unc), "--proc-root", str(p_unc), "--fail-on-leak"), 1)
            self.assertEqual(rc("--resctrl-root", str(base / "missing"), "--fail-on-leak"), 2)
            self.assertEqual(rc("--resctrl-root", str(base / "missing"), "--fail-on-leak", "--json"), 2)
            self.assertEqual(rc("--demo", "--fail-on-leak"), 1)
            # Without --fail-on-leak a completed scan always exits 0, even without resctrl.
            self.assertEqual(rc("--resctrl-root", str(r_leak), "--proc-root", str(p_leak)), 0)
            self.assertEqual(rc("--resctrl-root", str(base / "missing")), 0)
            # HTML report that cannot be written: environment error
            blocker = base / "file-not-dir"
            blocker.write_text("x", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(rc("--demo", "--html", str(blocker / "report.html")), 2)

            # Unreadable resctrl files (permission denied): never a silent 0
            if os.geteuid() != 0:
                os.chmod(r_ok / "tasks", 0)
                try:
                    res = collect_live(str(r_ok), str(p_ok))
                    self.assertEqual(res.verdict, "RESCTRL_UNREADABLE")
                    self.assertIn(str(r_ok / "tasks"), res.read_errors)
                    self.assertEqual(rc("--resctrl-root", str(r_ok), "--proc-root", str(p_ok), "--fail-on-leak"), 2)
                    self.assertIn("could not be read", render_html(res))
                finally:
                    os.chmod(r_ok / "tasks", 0o644)

    # ------------------------------------------------------------------ C11 scanner parity
    def _c_bin(self) -> Path:
        c_bin = Path(__file__).resolve().parent.parent / "build" / "resctrl-leak-scan"
        if not c_bin.is_file():
            self.skipTest("C scanner binary not built yet (make c-tool)")
        return c_bin

    def test_c_scanner_cpus_cdp_and_exit_codes(self):
        c_bin = self._c_bin()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r, p = self._cpu_fixture(base / "cpu")
            run = subprocess.run([str(c_bin), "--json", "--fail-on-leak", "--resctrl-root", str(r), "--proc-root", str(p)],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["cpu_confined_root_tids"], 2)
            self.assertEqual(payload["cpu_partial_root_tids"], 1)
            self.assertEqual(payload["leaked_root_user_tids"], 3)
            self.assertEqual(payload["confined_user_tids"], 3)
            self.assertNotIn("zstd", [x["comm"] for x in payload["top_root_leaks"]])

            r2, p2 = self._cpu_fixture(base / "pinned", all_pinned=True)
            run = subprocess.run([str(c_bin), "--json", "--fail-on-leak", "--resctrl-root", str(r2), "--proc-root", str(p2)],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 0)
            self.assertEqual(json.loads(run.stdout)["verdict"], "CLEAN")

            r3, p3 = _mk_resctrl_fixture(base / "cdp", child_groups={"oltp": (("0f0", "00f"), [101])},
                                         root_tids=[301], root_mask=("ff0", "fff"), cdp=True)
            _mk_proc_task(p3, 101, 101, "postgres", "postgres")
            _mk_proc_task(p3, 301, 301, "zstd", "zstd backup")
            payload = json.loads(subprocess.check_output([str(c_bin), "--json", "--resctrl-root", str(r3), "--proc-root", str(p3)], text=True))
            self.assertTrue(payload["l3_cdp"])
            self.assertEqual(payload["verdict"], "PARTIAL_LEAK")
            self.assertEqual(payload["l3_way_count"], 12)
            oltp = next(g for g in payload["groups"] if g["name"] == "oltp")
            self.assertEqual((oltp["l3_ways"], oltp["l3code_mask_hex"], oltp["l3data_mask_hex"]), (8, "0xf0", "0xf"))

            run = subprocess.run([str(c_bin), "--fail-on-leak", "--resctrl-root", str(base / "missing")], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            run = subprocess.run([str(c_bin), "--resctrl-root", str(base / "missing")], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0)
            if os.geteuid() != 0:
                os.chmod(r2 / "tasks", 0)
                try:
                    run = subprocess.run([str(c_bin), "--json", "--fail-on-leak", "--resctrl-root", str(r2), "--proc-root", str(p2)],
                                         capture_output=True, text=True)
                    self.assertEqual(run.returncode, 2)
                    self.assertEqual(json.loads(run.stdout)["verdict"], "RESCTRL_UNREADABLE")
                finally:
                    os.chmod(r2 / "tasks", 0o644)

    def test_no_writes_outside_requested_report(self):
        """Scanning a read-only fixture leaves every file byte-identical (Python and C)."""
        with tempfile.TemporaryDirectory() as tmp:
            r, p = self._cpu_fixture(Path(tmp))
            snap = lambda: {str(x): (x.stat().st_mtime_ns, x.read_bytes()) for x in sorted(Path(tmp).rglob("*")) if x.is_file()}
            before = snap()
            with redirect_stdout(io.StringIO()):
                cli_main(["--resctrl-root", str(r), "--proc-root", str(p), "--json"])
                cli_main(["--resctrl-root", str(r), "--proc-root", str(p), "--summary-md"])
            c_bin = Path(__file__).resolve().parent.parent / "build" / "resctrl-leak-scan"
            if c_bin.is_file():
                subprocess.run([str(c_bin), "--json", "--resctrl-root", str(r), "--proc-root", str(p)], capture_output=True)
            self.assertEqual(before, snap())

    def test_html_has_zero_external_assets(self):
        res = collect_demo()
        html = render_html(res)
        urls = re.findall(r'https?://[^\s"\'<>]+', html)
        self.assertEqual(set(urls), {"https://firmcore.dev"})


if __name__ == "__main__":
    unittest.main()
