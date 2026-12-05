import json
import unittest
from pathlib import Path

from codeguard.core.models import Category, Finding, Severity, Source, SuggestedFix, ValidationError
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.reporting import FORMATS, export, write_report
from codeguard.reporting.formatter import filter_findings, render_text, skipped_summary, meets_threshold

from .helpers import FIXTURES, TmpDirTestCase, make_config


class ReportTests(TmpDirTestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = Orchestrator(make_config()).scan(ScanRequest([FIXTURES], use_ai=False))

    def test_json_report_is_valid_redacted_and_relative(self):
        data = json.loads(export(self.result, "json"))
        self.assertEqual(data["summary"]["total_findings"], len(self.result.findings))
        self.assertEqual(data["privacy"]["processed_locally"], True)
        text = json.dumps(data)
        for secret in ("SuperSecret123", "sk_live_abcdefghijklmnop1234"):
            self.assertNotIn(secret, text)
        self.assertNotIn(str(FIXTURES), text)
        f = data["findings"][0]
        for key in ("id", "title", "category", "severity", "confidence", "source", "file_path", "start_line", "end_line",
                    "code_excerpt", "explanation", "impact", "conditions", "recommendation", "fix"):
            self.assertIn(key, f)

    def test_json_roundtrip_through_strict_validator(self):
        data = json.loads(export(self.result, "json"))
        loaded = [Finding.from_dict(f) for f in data["findings"]]
        self.assertEqual(len(loaded), len(self.result.findings))
        bad = dict(data["findings"][0], severity="SEVERE")
        with self.assertRaises(ValidationError): Finding.from_dict(bad)
        with self.assertRaises(ValidationError): Finding.from_dict(dict(data["findings"][0], start_line=0))

    def test_markdown_report(self):
        md = export(self.result, "markdown")
        self.assertIn("# CodeGuard report", md); self.assertIn("## Skipped files", md)
        self.assertIn("does not prove", md)
        self.assertNotIn("SuperSecret123", md)
        self.assertRegex(md, r"### \[HIGH\]")

    def test_sarif_structure(self):
        s = json.loads(export(self.result, "sarif"))
        self.assertEqual(s["version"], "2.1.0"); self.assertIn("$schema", s)
        run = s["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "codeguard")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(len(run["results"]), len(self.result.findings))
        for r in run["results"]:
            self.assertIn(r["ruleId"], rule_ids); self.assertIn(r["level"], {"error", "warning", "note"})
            loc = r["locations"][0]["physicalLocation"]
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertFalse(loc["artifactLocation"]["uri"].startswith("/"))
            self.assertIn("codeguard/v1", r["partialFingerprints"])

    def test_ai_findings_are_labelled_as_assessments(self):
        f = Finding("CG-X", "t", Category.BUG, Severity.LOW, 0.5, Source.AI, "a.py", 1, 1, fix=SuggestedFix('password = "abcdefgh1"', "y"))
        self.result.findings.append(f)
        try:
            self.assertIn("AI assessment", json.loads(export(self.result, "json"))["findings"][-1]["assessment"])
            self.assertIn("abcdefgh1", f.fix.original_code)  # in-memory object untouched…
            self.assertNotIn("abcdefgh1", export(self.result, "json"))  # …but export is redacted
        finally:
            self.result.findings.pop()

    def test_write_report_permissions_and_unknown_format(self):
        p = write_report(self.result, "json", self.tmp / "out" / "r.json")
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        self.assertTrue(json.loads(p.read_text()))
        from codeguard.core.exceptions import CodeGuardError
        with self.assertRaises(CodeGuardError): export(self.result, "pdf")
        with self.assertRaises(CodeGuardError): write_report(self.result, "json", Path("/proc/nope/r.json"))

    def test_text_summary_and_filters(self):
        text = render_text(self.result)
        self.assertIn("Severity:", text); self.assertIn("AI analysis: not run", text)
        hi = filter_findings(self.result.findings, severities={"HIGH"})
        self.assertTrue(hi and all(f.severity is Severity.HIGH for f in hi))
        self.assertTrue(all(f.file_path == "vulnerable.c" for f in filter_findings(self.result.findings, files={"vulnerable.c"})))
        by_file = filter_findings(self.result.findings, sort="file")
        self.assertEqual([f.file_path for f in by_file], sorted(f.file_path for f in by_file))
        self.assertTrue(meets_threshold(self.result, Severity.CRITICAL))
        self.assertTrue(skipped_summary(self.result) is not None)

    def test_empty_result_report(self):
        res = Orchestrator(make_config()).scan(ScanRequest([FIXTURES / "safe.py"], use_ai=False))
        self.assertEqual(res.findings, [])
        self.assertIn("not a guarantee", export(res, "markdown"))
        self.assertEqual(json.loads(export(res, "sarif"))["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()


import os as _os
import stat as _stat
from unittest import mock as _mock

from codeguard.core.exceptions import CodeGuardError


def _mode(p) -> int:
    return _stat.S_IMODE(_os.lstat(p).st_mode)


@unittest.skipIf(_os.name == "nt", "POSIX permission bits do not apply on Windows")
class ReportPermissionTests(TmpDirTestCase):
    """Reports contain code excerpts: they must END with mode 0600 — also when overwriting an existing file."""

    @classmethod
    def setUpClass(cls):
        cls.result = Orchestrator(make_config()).scan(ScanRequest([FIXTURES / "vulnerable.py"], use_ai=False))

    def test_existing_0644_report_ends_up_0600_for_every_format(self):
        for fmt, ext in (("json", ".json"), ("markdown", ".md"), ("sarif", ".sarif")):
            p = self.tmp / f"report{ext}"
            p.write_text("old report"); p.chmod(0o644)                      # the reproduced state
            write_report(self.result, fmt, p)
            self.assertEqual(oct(_mode(p)), "0o600", fmt)
            self.assertEqual(p.read_text(encoding="utf-8"), export(self.result, fmt), fmt)  # content intact

    def test_new_report_is_0600_whatever_the_umask(self):
        for umask in (0o000, 0o022, 0o077):
            old = _os.umask(umask)
            try:
                p = write_report(self.result, "json", self.tmp / f"n{umask:o}" / "sub" / "r.json")
            finally:
                _os.umask(old)
            self.assertEqual(oct(_mode(p)), "0o600", f"umask {umask:o}")

    def test_existing_0666_and_0600_and_0400_reports(self):
        for start in (0o666, 0o600, 0o400):
            p = self.tmp / f"r{start:o}.json"; p.write_text("x"); p.chmod(start)
            write_report(self.result, "json", p)
            self.assertEqual(oct(_mode(p)), "0o600", oct(start))

    def test_symlink_at_the_destination_is_refused_and_its_target_untouched(self):
        victim = self.tmp / "victim.txt"; victim.write_text("precious"); victim.chmod(0o644)
        link = self.tmp / "report.json"; link.symlink_to(victim)
        with self.assertRaisesRegex(CodeGuardError, "symlink"): write_report(self.result, "json", link)
        self.assertEqual((victim.read_text(), oct(_mode(victim))), ("precious", "0o644"))

    def test_dangling_symlink_destination_is_refused(self):
        link = self.tmp / "report.json"; link.symlink_to(self.tmp / "created-elsewhere.json")
        with self.assertRaises(CodeGuardError): write_report(self.result, "json", link)
        self.assertFalse((self.tmp / "created-elsewhere.json").exists())

    def test_overwrite_is_atomic_and_never_modifies_a_hard_linked_copy(self):
        p = self.tmp / "r.json"; p.write_text("original"); twin = self.tmp / "twin.json"; _os.link(p, twin)
        write_report(self.result, "json", p)
        self.assertEqual(twin.read_text(), "original")                      # the other name still has the old inode/content
        self.assertEqual(oct(_mode(p)), "0o600")

    def test_failed_write_leaves_the_old_report_and_no_temp_files(self):
        p = self.tmp / "r.json"; p.write_text("keep me"); p.chmod(0o644)
        with _mock.patch("codeguard.reporting.os.replace", side_effect=OSError(28, "No space left on device")):
            with self.assertRaisesRegex(CodeGuardError, "cannot write report"): write_report(self.result, "json", p)
        self.assertEqual((p.read_text(), oct(_mode(p))), ("keep me", "0o644"))
        self.assertEqual(sorted(x.name for x in self.tmp.iterdir()), ["r.json"])

    def test_filesystem_errors_are_clean_errors_not_tracebacks(self):
        (self.tmp / "afile").write_text("x")
        for bad in (self.tmp, self.tmp / "afile" / "r.json", Path("/proc/nope/r.json")):
            with self.assertRaises(CodeGuardError): write_report(self.result, "json", bad)

    def test_unknown_format_fails_before_touching_the_disk(self):
        p = self.tmp / "r.out"; p.write_text("keep")
        with self.assertRaises(CodeGuardError): write_report(self.result, "pdf", p)
        self.assertEqual(p.read_text(), "keep")
