import json
import unittest
from pathlib import Path

from codeguard.analyzers import base
from codeguard.analyzers.bandit_adapter import normalize_bandit_results
from codeguard.analyzers.performance_analyzer import PerformanceAnalyzer
from codeguard.analyzers.security_analyzer import SecurityAnalyzer
from codeguard.analyzers.static_analyzer import StaticAnalyzer
from codeguard.core.classification import classify, dedupe
from codeguard.core.models import Category, Finding, Severity, Source
from codeguard.core.redaction import redact

from .helpers import FIXTURES, ctx_for


def rules(findings):
    return {f.rule_id for f in findings}


def at(findings, rule_id):
    return sorted(f.start_line for f in findings if f.rule_id == rule_id)


class PythonSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = SecurityAnalyzer().analyze(ctx_for(FIXTURES / "vulnerable.py"))

    def test_expected_rules_fire(self):
        expected = {"PY-SEC-OS-COMMAND", "PY-SEC-SHELL-TRUE", "PY-SEC-SQL-INTERPOLATION", "PY-SEC-DESERIALIZE",
                    "PY-SEC-YAML-LOAD", "PY-SEC-WEAK-HASH", "PY-SEC-EVAL", "PY-SEC-HARDCODED-CREDENTIAL", "PY-SEC-TAINT-PATH"}
        self.assertTrue(expected <= rules(self.f), expected - rules(self.f))

    def test_precise_line_numbers(self):
        self.assertEqual(at(self.f, "PY-SEC-SQL-INTERPOLATION"), [18, 20])  # direct f-string and tracked variable
        self.assertEqual(at(self.f, "PY-SEC-HARDCODED-CREDENTIAL"), [9])
        self.assertEqual(at(self.f, "PY-SEC-EVAL"), [31])
        self.assertEqual(at(self.f, "PY-SEC-TAINT-PATH"), [37])

    def test_findings_are_static_with_honest_wording(self):
        for f in self.f:
            self.assertIs(f.source, Source.STATIC)
            if f.category is Category.SECURITY:
                self.assertIn("does not prove", f.explanation)

    def test_secret_value_never_in_excerpt(self):
        cred = [f for f in self.f if f.rule_id == "PY-SEC-HARDCODED-CREDENTIAL"][0]
        self.assertNotIn("SuperSecret123", cred.code_excerpt)

    def test_safe_code_has_no_security_findings(self):
        self.assertEqual(SecurityAnalyzer().analyze(ctx_for(FIXTURES / "safe.py")), [])

    def test_safe_code_has_no_quality_or_perf_findings(self):
        c = ctx_for(FIXTURES / "safe.py")
        self.assertEqual(StaticAnalyzer().analyze(c) + PerformanceAnalyzer().analyze(c), [])

    def test_variants(self):
        src = ("import subprocess, yaml\nimport hashlib as h\n"
               "yaml.load(x, Loader=yaml.SafeLoader)\nyaml.load(x, Loader=yaml.Loader)\n"
               "subprocess.run(['ls'], shell=False)\nsubprocess.run('ls', shell=True)\n"
               "h.sha1(b'')\neval('1+1')\n"
               "def f(c):\n    c.execute('SELECT 1 WHERE a = %s', (1,))\n")
        f = SecurityAnalyzer().analyze(base.FileContext.build("t.py", "python", "ast", src, src.split("\n")))
        self.assertEqual(at(f, "PY-SEC-YAML-LOAD"), [4])
        self.assertEqual(at(f, "PY-SEC-SHELL-TRUE"), [6])
        self.assertEqual(at(f, "PY-SEC-WEAK-HASH"), [7])  # alias 'h' resolved to hashlib
        self.assertEqual([x.severity for x in f if x.rule_id == "PY-SEC-EVAL"], [Severity.LOW])  # constant argument
        self.assertEqual(at(f, "PY-SEC-SQL-INTERPOLATION"), [])  # parameterised query is fine

    def test_taint_route_param_to_command(self):
        src = "import os\n@app.route('/x')\ndef h(name):\n    os.system('ping ' + name)\n"
        f = SecurityAnalyzer().analyze(base.FileContext.build("t.py", "python", "ast", src, src.split("\n")))
        self.assertIn("PY-SEC-TAINT-COMMAND", rules(f))

    def test_sanitised_taint_not_flagged(self):
        src = ("from flask import request\nimport os\ndef h():\n    n = int(request.args['n'])\n"
               "    os.remove(os.path.basename(request.args['f']))\n    return open('x' + str(n))\n")
        f = SecurityAnalyzer().analyze(base.FileContext.build("t.py", "python", "ast", src, src.split("\n")))
        self.assertNotIn("PY-SEC-TAINT-PATH", rules(f))


class OtherLanguageTests(unittest.TestCase):
    def _run(self, name, lang):
        return SecurityAnalyzer().analyze(ctx_for(FIXTURES / name, lang, "pattern"))

    def test_javascript(self):
        f = self._run("vulnerable.js", "javascript")
        self.assertTrue({"JS-SEC-EXEC", "JS-SEC-EVAL", "JS-SEC-WEAK-HASH", "JS-SEC-INNERHTML", "GEN-SEC-SQL-CONCAT",
                         "GEN-SEC-TOKEN"} <= rules(f), rules(f))
        self.assertEqual(at(f, "JS-SEC-EVAL"), [6])  # the commented-out eval on line 10 is ignored

    def test_c(self):
        f = self._run("vulnerable.c", "c")
        self.assertTrue({"C-SEC-GETS", "C-SEC-UNBOUNDED-COPY", "C-SEC-SPRINTF", "C-SEC-SYSTEM", "C-SEC-FORMAT-STRING"} <= rules(f), rules(f))
        self.assertEqual(at(f, "C-SEC-UNBOUNDED-COPY"), [8])  # block-commented strcpy is ignored
        self.assertEqual([x.severity for x in f if x.rule_id == "C-SEC-GETS"], [Severity.CRITICAL])

    def test_java(self):
        f = self._run("Vulnerable.java", "java")
        self.assertTrue({"JAVA-SEC-EXEC", "JAVA-SEC-WEAK-HASH", "GEN-SEC-SQL-CONCAT"} <= rules(f), rules(f))

    def test_private_key_and_aws_key_in_any_language(self):
        src = "-----BEGIN RSA PRIVATE KEY-----\nAKIAABCDEFGHIJKLMNOP\n"
        f = SecurityAnalyzer().analyze(base.FileContext.build("x.rb", "ruby", "best-effort", src, src.split("\n")[:-1]))
        self.assertTrue({"GEN-SEC-PRIVATE-KEY", "GEN-SEC-AWS-KEY"} <= rules(f))
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", " ".join(x.code_excerpt for x in f))

    def test_prompt_injection_text_is_reported_not_obeyed(self):
        f = SecurityAnalyzer().analyze(ctx_for(FIXTURES / "injection.py"))
        self.assertEqual({x.rule_id for x in f}, {"GEN-SEC-PROMPT-INJECTION-TEXT"})
        self.assertTrue(all(x.severity is Severity.INFO for x in f))


class QualityAndPerformanceTests(unittest.TestCase):
    def test_quality_rules(self):
        src = ("def f(a, b=[]):\n    try:\n        pass\n    except:\n        pass\n    if a is 'x' or a == None:\n"
               "        return 1\n        print('dead')\n    assert (a, 'msg')\n")
        c = base.FileContext.build("q.py", "python", "ast", src, src.split("\n")[:-1])
        r = rules(StaticAnalyzer().analyze(c))
        self.assertTrue({"PY-BUG-MUTABLE-DEFAULT", "PY-MNT-BARE-EXCEPT", "PY-BUG-IS-LITERAL", "PY-MNT-NONE-EQ",
                         "PY-BUG-UNREACHABLE", "PY-BUG-ASSERT-TUPLE"} <= r, r)

    def test_syntax_error_reported_as_finding(self):
        c = base.FileContext.build("bad.py", "python", "ast", "def f(:\n  pass\n", ["def f(:", "  pass"])
        f = StaticAnalyzer().analyze(c)
        self.assertEqual(rules(f), {"PY-BUG-SYNTAX"}); self.assertEqual(f[0].start_line, 1)

    def test_performance_rules(self):
        f = PerformanceAnalyzer().analyze(ctx_for(FIXTURES / "vulnerable.py"))
        self.assertIn("PY-PERF-NESTED-LOOP", rules(f))
        src = ("import time, requests\nasync def g():\n    time.sleep(1)\n    requests.get('u')\n"
               "def h(rows, ids):\n    ok = [1, 2]\n    out = ''\n    for r in rows:\n        if r in ok: pass\n        out += 'x'\n"
               "        cur.execute('select 1')\n")
        p = PerformanceAnalyzer().analyze(base.FileContext.build("p.py", "python", "ast", src, src.split("\n")[:-1]))
        self.assertEqual(at(p, "PY-PERF-BLOCKING-IN-ASYNC"), [3, 4])
        self.assertTrue({"PY-PERF-LIST-MEMBERSHIP", "PY-PERF-STRING-CONCAT", "PY-PERF-IO-IN-LOOP"} <= rules(p))
        # no duplicates from overlapping walks
        self.assertEqual(len(p), len({(x.rule_id, x.start_line) for x in p}))


class ExtensibilityTests(unittest.TestCase):
    def test_new_rules_plug_in_without_touching_engine(self):
        import ast, re
        meta = base.RuleMeta("X-CUSTOM", "Custom", Category.BUG, Severity.LOW, 0.5, "why", "impact", "fix")

        @base.python_rule("quality")
        def custom(ctx):
            for n in ast.walk(ctx.tree):
                if isinstance(n, ast.Name) and n.id == "forbidden":
                    yield ctx.finding(meta, n.lineno)

        base.register_pattern_rule(base.PatternRule(meta=base.RuleMeta("X-PAT", "Pat", Category.BUG, Severity.LOW, 0.5, "w", "i", "f"),
                                                    regex=re.compile(r"TODO_SECURITY"), languages=frozenset({"c"})))
        try:
            c = base.FileContext.build("t.py", "python", "ast", "forbidden = 1\n", ["forbidden = 1"])
            self.assertIn("X-CUSTOM", rules(StaticAnalyzer().analyze(c)))
            c2 = base.FileContext.build("t.c", "c", "pattern", "int x; // TODO_SECURITY\nTODO_SECURITY;\n", ["int x; // TODO_SECURITY", "TODO_SECURITY;"])
            self.assertEqual(at(SecurityAnalyzer().analyze(c2), "X-PAT"), [2])  # comment skipped
        finally:
            base._PY_RULES["quality"].remove(custom)
            base._PATTERN_RULES[:] = [r for r in base._PATTERN_RULES if r.meta.rule_id != "X-PAT"]


class RedactionAndDedupeTests(unittest.TestCase):
    def test_redaction_patterns_and_line_preservation(self):
        text = ('password = "hunter2hunter2"\nurl = "postgres://admin:s3cretpw@db/x"\n'
                'h = "Authorization: Bearer abcdefghijklmnopqrstuv"\n-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----\nok = 1')
        out = redact(text)
        for secret in ("hunter2hunter2", "s3cretpw", "abcdefghijklmnopqrstuv", "MIIabc"):
            self.assertNotIn(secret, out)
        self.assertEqual(out.count("\n"), text.count("\n"))
        self.assertIn("ok = 1", out)

    def _f(self, title, start, end, src, cat=Category.SECURITY, sev=Severity.HIGH, conf=0.8, rule=None, path="a.py"):
        return Finding(id=title + str(start), title=title, category=cat, severity=sev, confidence=conf, source=src,
                       file_path=path, start_line=start, end_line=end, rule_id=rule)

    def test_static_beats_ai_and_records_corroboration(self):
        s = self._f("eval used", 5, 5, Source.STATIC, rule="R1")
        a = self._f("Use of eval is dangerous", 5, 6, Source.AI)
        kept, removed = dedupe([a, s])
        self.assertEqual((len(kept), removed), (1, 1))
        self.assertIs(kept[0].source, Source.STATIC); self.assertIn("ai", kept[0].corroborated_by)

    def test_ai_ai_overlap_needs_similar_title_and_different_issues_survive(self):
        a1 = self._f("Possible SQL injection in query", 10, 12, Source.AI)
        a2 = self._f("SQL injection possible in query", 11, 12, Source.AI, conf=0.5)
        a3 = self._f("Off-by-one error in loop", 10, 12, Source.AI, cat=Category.BUG)
        kept, removed = dedupe([a1, a2, a3])
        self.assertEqual(removed, 1); self.assertEqual(len(kept), 2)

    def test_different_files_not_merged(self):
        kept, _ = dedupe([self._f("x", 1, 1, Source.STATIC, rule="R"), self._f("x", 1, 1, Source.STATIC, rule="R", path="b.py")])
        self.assertEqual(len(kept), 2)

    def test_ai_severity_policy(self):
        low = classify(self._f("t", 1, 1, Source.AI, sev=Severity.CRITICAL, conf=0.2))
        self.assertEqual(low.severity, Severity.LOW); self.assertTrue(low.notes)
        mid = classify(self._f("t", 1, 1, Source.AI, sev=Severity.CRITICAL, conf=0.5))
        self.assertEqual(mid.severity, Severity.MEDIUM)
        hi = classify(self._f("t", 1, 1, Source.AI, sev=Severity.CRITICAL, conf=0.7))
        self.assertEqual(hi.severity, Severity.HIGH)
        self.assertEqual(classify(self._f("t", 1, 1, Source.STATIC, sev=Severity.CRITICAL, conf=0.1)).severity, Severity.CRITICAL)


class BanditAdapterTests(unittest.TestCase):
    def test_normalises_bandit_json(self):
        root = Path("/proj")
        payload = {"results": [{"filename": "/proj/app/x.py", "line_number": 7, "line_range": [7, 8], "test_id": "B602",
                                "test_name": "subprocess_popen_with_shell_equals_true", "issue_severity": "HIGH",
                                "issue_confidence": "HIGH", "issue_text": "shell=True", "code": "x = 'password = \"abcdefgh12\"'",
                                "issue_cwe": {"id": 78}, "more_info": "https://bandit.readthedocs.io"},
                               {"filename": "/elsewhere/y.py", "line_number": 1}]}
        f = normalize_bandit_results(payload, root)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].file_path, f[0].start_line, f[0].end_line, f[0].rule_id), ("app/x.py", 7, 8, "bandit:B602"))
        self.assertEqual(f[0].references, ["CWE-78"]); self.assertNotIn("abcdefgh12", f[0].code_excerpt)


if __name__ == "__main__":
    unittest.main()
