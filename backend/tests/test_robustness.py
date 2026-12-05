"""Hostile / pathological inputs must never abort a scan, hang it, or surface as raw tracebacks."""
import os
import stat
import threading
import unittest
from pathlib import Path
from unittest import mock

from codeguard.analyzers import base
from codeguard.analyzers.static_analyzer import StaticAnalyzer
from codeguard.core.exceptions import FileReadError
from codeguard.core.models import Category, Severity
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.scanner.file_discovery import classify_file, discover_files, read_raw, SkippedFile

from .helpers import TmpDirTestCase, make_config

OK_PY = "import os\nos.system('echo ' + input())\n"


def within(seconds, fn):
    """Run fn in a thread; fail instead of hanging the test run if it does not finish."""
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("v", _capture(fn)), daemon=True)
    t.start(); t.join(seconds)
    return None if t.is_alive() else box["v"]


def _capture(fn):
    try:
        return ("ok", fn())
    except BaseException as exc:  # noqa: BLE001
        return ("err", exc)


class PathologicalCodeTests(TmpDirTestCase):
    def test_absurdly_deep_expression_does_not_abort_the_scan_and_is_reported(self):
        self.write("ok.py", OK_PY)
        self.write("deep.py", "x = " + " + ".join(["a"] * 3000) + "\n")   # RecursionError in recursive rules
        res = Orchestrator(make_config()).scan(ScanRequest([self.tmp], use_ai=False))
        self.assertTrue(res.complete)
        self.assertIn("PY-SEC-TAINT-COMMAND", {f.rule_id for f in res.findings if f.file_path == "ok.py"})  # other files unaffected
        warn = [w for w in res.warnings if w.startswith("deep.py") and "RecursionError" in w]
        self.assertTrue(warn, res.warnings)                                  # reported, never silent

    def test_a_buggy_rule_is_isolated_and_reported(self):
        meta = base.RuleMeta("X-OK", "ok rule", Category.BUG, Severity.LOW, 0.5, "w", "i", "f")

        @base.python_rule("quality")
        def exploding(ctx):
            yield ctx.finding(meta, 1)          # a finding produced BEFORE the failure is kept
            raise ValueError("rule bug")

        try:
            self.write("a.py", "x = 1\n")
            res = Orchestrator(make_config()).scan(ScanRequest([self.tmp], use_ai=False))
        finally:
            base._PY_RULES["quality"].remove(exploding)
        self.assertIn("X-OK", {f.rule_id for f in res.findings})
        self.assertTrue(any("exploding" in w and "ValueError" in w for w in res.warnings), res.warnings)

    def test_a_whole_analyzer_crashing_is_reported_and_other_analyzers_still_run(self):
        self.write("a.py", OK_PY)
        with mock.patch.object(StaticAnalyzer, "analyze", side_effect=MemoryError("boom")):
            res = Orchestrator(make_config()).scan(ScanRequest([self.tmp], use_ai=False))
        self.assertTrue(any("static analyzer failed" in w for w in res.warnings))
        self.assertIn("PY-SEC-TAINT-COMMAND", {f.rule_id for f in res.findings})

    def test_nested_parentheses_and_giant_single_line_do_not_crash(self):
        self.write("p.py", "x = " + "(" * 150 + "1" + ")" * 150 + "\n")
        self.write("one.py", "x = '" + "a" * 500_000 + "'\n")
        res = Orchestrator(make_config(max_file_bytes=1_000_000)).scan(ScanRequest([self.tmp], use_ai=False))
        self.assertTrue(res.complete)


@unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this platform")
class SpecialFileTests(TmpDirTestCase):
    def test_named_pipe_is_skipped_as_not_a_regular_file(self):
        fifo = self.tmp / "pipe.py"; os.mkfifo(fifo)
        res = classify_file(fifo, self.tmp, make_config())
        self.assertIsInstance(res, SkippedFile); self.assertIn("not a regular file", res.reason)

    def test_directory_containing_a_pipe_scans_without_hanging(self):
        self.write("ok.py", "x = 1\n"); os.mkfifo(self.tmp / "pipe.py")
        out = within(10, lambda: discover_files([self.tmp], make_config()))
        self.assertIsNotNone(out, "discovery hung on a named pipe")
        self.assertEqual([f.rel_path for f in out[1].files], ["ok.py"])

    def test_file_swapped_for_a_pipe_after_discovery_is_refused_without_blocking(self):
        p = self.write("f.py", "x = 1\n")
        p.unlink(); os.mkfifo(p)                                             # no writer: a blocking open() would hang forever
        out = within(10, lambda: read_raw(p, 1000, self.tmp))
        self.assertIsNotNone(out, "read blocked on a named pipe")
        self.assertEqual(out[0], "err"); self.assertIsInstance(out[1], FileReadError)

    def test_target_that_is_a_pipe_is_not_read(self):
        fifo = self.tmp / "pipe.py"; os.mkfifo(fifo)
        out = within(10, lambda: Orchestrator(make_config()).scan(ScanRequest([fifo], use_ai=False)))
        self.assertIsNotNone(out); self.assertEqual(out[1].files, [])


class EnvironmentErrorTests(TmpDirTestCase):
    def test_deleted_working_directory_is_a_clean_error(self):
        gone = self.tmp / "gone"; gone.mkdir(); original = os.getcwd()
        os.chdir(gone); gone.rmdir()
        try:
            with self.assertRaisesRegex(FileReadError, "not accessible"):
                discover_files([Path("x.py")], make_config())
        finally:
            os.chdir(original)

    def test_doctor_checks_the_packaged_dashboard_app(self):
        from codeguard.cli import commands
        checks = {c.name: c for c in commands.doctor(None)}
        self.assertEqual(checks["Dashboard app (packaged)"].status, "ok")


if __name__ == "__main__":
    unittest.main()
