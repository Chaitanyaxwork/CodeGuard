import hashlib
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from codeguard.core.exceptions import GitError, PatchError
from codeguard.core.models import Finding, Source
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.core.patching import apply_fix, plan_fix

from .fake_ollama import FakeOllama, free_closed_port_url
from .helpers import FIXTURES, TmpDirTestCase, make_config


def tree_hash(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()}


def ai_responder(body):
    user = body["messages"][1]["content"]
    if "File: vulnerable.py" in user:
        return json.dumps({"findings": [{
            "title": "eval executes caller-supplied code", "category": "security", "severity": "CRITICAL", "confidence": 0.9,
            "start_line": 31, "end_line": 31, "explanation": "eval of a parameter", "impact": "RCE",
            "conditions": "expr is attacker controlled", "recommendation": "use ast.literal_eval",
            "suggested_fix": {"original_code": "return eval(expr)", "replacement_code": "return ast.literal_eval(expr)",
                              "explanation": "literal_eval only parses literals", "expected_benefit": "no code execution",
                              "compatibility_notes": "rejects non-literal expressions"}},
            {"title": "Possible race in cache", "category": "bug", "severity": "MEDIUM", "confidence": 0.4,
             "start_line": 5, "end_line": 6, "explanation": "unsynchronised access"}]})
    return json.dumps({"findings": []})


class ScanTests(TmpDirTestCase):
    def project(self) -> Path:
        proj = self.tmp / "proj"
        shutil.copytree(FIXTURES, proj)
        (proj / ".env").write_text("SECRET=1\n")
        (proj / "node_modules").mkdir(); (proj / "node_modules" / "x.js").write_text("eval(1)\n")
        return proj

    def test_static_scan_never_modifies_files_and_reports_exclusions(self):
        proj = self.project(); before = tree_hash(proj)
        res = Orchestrator(make_config()).scan(ScanRequest([proj], use_ai=False))
        self.assertEqual(tree_hash(proj), before)  # read-only by default
        self.assertTrue(res.complete); self.assertGreater(len(res.findings), 15)
        self.assertFalse(res.ai.requested)
        reasons = " | ".join(s.reason for s in res.skipped)
        self.assertIn("sensitive file", reasons); self.assertIn("excluded directory", reasons)
        self.assertEqual({f.language for f in res.files}, {"python", "javascript", "c", "java"})
        self.assertTrue(all(f.source is Source.STATIC for f in res.findings))
        sev = [f.severity.rank for f in res.findings]; self.assertEqual(sev, sorted(sev))
        self.assertTrue(all(not Path(f.file_path).is_absolute() for f in res.findings))

    def test_single_file_scan(self):
        res = Orchestrator(make_config()).scan(ScanRequest([FIXTURES / "vulnerable.py"], use_ai=False))
        self.assertEqual([f.path for f in res.files], ["vulnerable.py"])

    def test_scan_end_to_end_with_local_model(self):
        proj = self.project()
        with FakeOllama(responder=ai_responder) as srv:
            res = Orchestrator(make_config(ollama_host=srv.url)).scan(ScanRequest([proj / "vulnerable.py"]))
        self.assertTrue(res.ai.available); self.assertGreaterEqual(res.ai.chunks_ok, 1)
        ai = [f for f in res.findings if f.source is Source.AI]
        self.assertTrue(ai)
        eval_f = [f for f in res.findings if f.start_line == 31 and f.category.value == "security"]
        self.assertEqual(len(eval_f), 1)  # static + AI merged into one finding
        self.assertIs(eval_f[0].source, Source.STATIC); self.assertIsNotNone(eval_f[0].fix)  # AI fix carried over
        low = [f for f in ai if f.title.startswith("Possible race")][0]
        self.assertEqual((low.file_path, low.start_line), ("vulnerable.py", 5))

    def test_ai_unavailable_degrades_loudly_to_static(self):
        res = Orchestrator(make_config(ollama_host=free_closed_port_url())).scan(ScanRequest([FIXTURES / "vulnerable.py"]))
        self.assertFalse(res.ai.available); self.assertTrue(res.ai.requested)
        self.assertTrue(any("AI analysis skipped" in w and "ollama serve" in w for w in res.warnings))
        self.assertGreater(len(res.findings), 5)

    def test_missing_model_degrades_with_install_hint(self):
        with FakeOllama(models=["other:1b"]) as srv:
            res = Orchestrator(make_config(ollama_host=srv.url)).scan(ScanRequest([FIXTURES / "safe.py"], model="qwen2.5-coder:3b"))
            self.assertEqual(srv.requests, [])
        self.assertTrue(any("ollama pull qwen2.5-coder:3b" in w for w in res.warnings))

    def test_ai_failure_midscan_is_reported(self):
        with FakeOllama(responder=lambda b: "garbage") as srv:
            res = Orchestrator(make_config(ollama_host=srv.url, max_retries=0, max_consecutive_ai_failures=1)).scan(
                ScanRequest([FIXTURES / "vulnerable.py"]))
        self.assertTrue(any("AI analysis stopped" in w for w in res.warnings)); self.assertGreater(len(res.findings), 5)

    def test_progress_callback(self):
        events = []
        Orchestrator(make_config(), progress=lambda *e: events.append(e)).scan(ScanRequest([FIXTURES / "safe.py"], use_ai=False))
        stages = [e[0] for e in events]
        self.assertEqual(stages[0], "discovered"); self.assertEqual(stages[-1], "done")
        self.assertEqual(stages[1:4], ["files", "file_done", "finalize"])           # per-file start, completion, then finalisation
        done = [e for e in events if e[0] == "file_done"]
        self.assertEqual([(e[1], e[2]) for e in done], [(1, 1)])                    # progress counts COMPLETED files

    def test_prompt_injection_file_does_not_change_results(self):
        with FakeOllama(responder=lambda b: '{"findings": []}') as srv:
            res = Orchestrator(make_config(ollama_host=srv.url)).scan(ScanRequest([FIXTURES / "injection.py"]))
        self.assertEqual([f.rule_id for f in res.findings], ["GEN-SEC-PROMPT-INJECTION-TEXT"] * len(res.findings))

    def test_best_effort_language_scanned(self):
        p = self.write("a.rb", "password = 'hunter2hunter2'\n")
        res = Orchestrator(make_config()).scan(ScanRequest([p], use_ai=False))
        self.assertEqual(res.files[0].support, "best-effort")
        self.assertIn("GEN-SEC-HARDCODED-SECRET", {f.rule_id for f in res.findings})


class GitScanTests(TmpDirTestCase):
    def git(self, *a):
        subprocess.run(["git", *a], cwd=self.tmp, check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})

    def test_diff_and_staged_modes_only_report_changed_lines(self):
        self.git("init", "-q")
        self.write("a.py", "import os\nos.system('a' + x)\nprint(1)\nprint(2)\n")
        self.write("untouched.py", "eval(user)\n")
        self.git("add", "."); self.git("commit", "-qm", "init")
        (self.tmp / "a.py").write_text("import os\nos.system('a' + x)\nprint(1)\nprint(2)\nyaml.load(data)\n")
        res = Orchestrator(make_config()).scan(ScanRequest([self.tmp], mode="diff", use_ai=False))
        self.assertEqual([f.path for f in res.files], ["a.py"])
        self.assertEqual([(f.rule_id, f.start_line) for f in res.findings], [("PY-SEC-YAML-LOAD", 5)])  # old line 2 is not in the diff
        self.git("add", "a.py")
        self.assertEqual(Orchestrator(make_config()).scan(ScanRequest([self.tmp], mode="diff", use_ai=False)).files, [])
        self.assertEqual(len(Orchestrator(make_config()).scan(ScanRequest([self.tmp], mode="staged", use_ai=False)).findings), 1)

    def test_not_a_repo_is_a_clear_error(self):
        with self.assertRaises(GitError): Orchestrator(make_config()).scan(ScanRequest([self.tmp], mode="diff", use_ai=False))


class PatchTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "proj"; self.proj.mkdir()
        self.src = "import ast\n\n\ndef calc(expr):\n    return eval(expr)\n"
        self.file = self.proj / "calc.py"; self.file.write_text(self.src)
        self.backups = self.tmp / "backups"
        from codeguard.core.models import Category, Severity, SuggestedFix
        self.finding = Finding(id="CG-1", title="eval", category=Category.SECURITY, severity=Severity.HIGH, confidence=0.9,
                               source=Source.AI, file_path="calc.py", start_line=5, end_line=5,
                               fix=SuggestedFix("return eval(expr)", "return ast.literal_eval(expr)"))

    def test_plan_is_pure_and_shows_diff(self):
        plan = plan_fix(self.finding, self.proj)
        self.assertEqual(self.file.read_text(), self.src)
        self.assertIn("-    return eval(expr)", plan.diff); self.assertIn("+    return ast.literal_eval(expr)", plan.diff)

    def test_refused_confirmation_changes_nothing(self):
        plan = plan_fix(self.finding, self.proj)
        r = apply_fix(plan, confirm=lambda d: False, backup_root=self.backups)
        self.assertFalse(r.applied); self.assertEqual(self.file.read_text(), self.src); self.assertFalse(self.backups.exists())

    def test_confirmed_apply_backs_up_and_verifies(self):
        plan = plan_fix(self.finding, self.proj)
        seen = []
        r = apply_fix(plan, confirm=lambda d: seen.append(d) or True, backup_root=self.backups)
        self.assertTrue(r.applied); self.assertTrue(seen and "ast.literal_eval" in seen[0])  # diff was shown for confirmation
        self.assertIn("ast.literal_eval(expr)", self.file.read_text())
        self.assertEqual(r.backup_path.read_text(), self.src)  # backup holds the original
        self.assertEqual(r.verification, "syntax check passed")

    def test_failing_verify_command_rolls_back(self):
        plan = plan_fix(self.finding, self.proj)
        r = apply_fix(plan, confirm=lambda d: True, backup_root=self.backups, verify_cmd=["false"])
        self.assertFalse(r.applied); self.assertEqual(self.file.read_text(), self.src); self.assertIn("restored", r.verification)

    def test_stale_or_unsafe_patches_rejected(self):
        self.file.write_text(self.src.replace("eval", "int"))
        with self.assertRaises(PatchError): plan_fix(self.finding, self.proj)  # code changed since the scan
        self.file.write_text(self.src)
        plan = plan_fix(self.finding, self.proj)
        self.file.write_text(self.src + "# edited after planning\n")
        with self.assertRaises(PatchError): apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        for evil in ("../outside.py", "/etc/passwd", "a/../../x.py"):
            self.finding.file_path = evil
            with self.assertRaises(PatchError): plan_fix(self.finding, self.proj)

    def test_symlink_and_missing_fix_rejected(self):
        (self.proj / "ln.py").symlink_to(self.file)
        self.finding.file_path = "ln.py"
        with self.assertRaises(PatchError): plan_fix(self.finding, self.proj)
        self.finding.file_path, self.finding.fix = "calc.py", None
        with self.assertRaises(PatchError): plan_fix(self.finding, self.proj)

    def test_syntax_breaking_patch_rejected_and_crlf_preserved(self):
        from codeguard.core.models import SuggestedFix
        self.finding.fix = SuggestedFix("return eval(expr)", "return (((")
        with self.assertRaises(PatchError): plan_fix(self.finding, self.proj)
        self.finding.fix = SuggestedFix("return eval(expr)", "return ast.literal_eval(expr)")
        self.file.write_bytes(self.src.replace("\n", "\r\n").encode())
        apply_fix(plan_fix(self.finding, self.proj), confirm=lambda d: True, backup_root=self.backups)
        data = self.file.read_bytes()
        self.assertIn(b"literal_eval(expr)\r\n", data); self.assertNotIn(b"\n", data.replace(b"\r\n", b""))


if __name__ == "__main__":
    unittest.main()
