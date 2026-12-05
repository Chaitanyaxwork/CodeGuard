import importlib.util
import io
import json
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from codeguard.cli import commands
from codeguard.core.exceptions import ConfigError
from codeguard.core.models import Severity

from .fake_ollama import FakeOllama, free_closed_port_url
from .helpers import FIXTURES, TmpDirTestCase, make_config

HAS_TYPER = importlib.util.find_spec("typer") is not None and importlib.util.find_spec("rich") is not None


class CommandTests(TmpDirTestCase):
    def test_run_scan_modes_and_validation(self):
        res, orch = commands.run_scan([FIXTURES / "vulnerable.py"], no_ai=True, config=make_config())
        self.assertEqual(res.mode, "path"); self.assertEqual(orch.last_root, FIXTURES.resolve())
        with self.assertRaises(ConfigError): commands.run_scan([], diff=True, staged=True, config=make_config())
        with self.assertRaises(ConfigError): commands.run_scan([], base="main", config=make_config())

    def test_exit_codes(self):
        res, _ = commands.run_scan([FIXTURES / "vulnerable.py"], no_ai=True, config=make_config())
        self.assertEqual(commands.exit_code_for(res), 0)
        self.assertEqual(commands.exit_code_for(res, fail_on="high"), 1)
        safe, _ = commands.run_scan([FIXTURES / "safe.py"], no_ai=True, config=make_config())
        self.assertEqual(commands.exit_code_for(safe, fail_on="info"), 0)
        self.assertEqual(commands.exit_code_for(res, require_ai=True), 3)  # AI never ran
        with self.assertRaises(ConfigError): commands.parse_severity("catastrophic")
        self.assertIs(commands.parse_severity("high"), Severity.HIGH)

    def test_require_ai_satisfied_when_model_available(self):
        with FakeOllama() as srv:
            res, _ = commands.run_scan([FIXTURES / "safe.py"], config=make_config(ollama_host=srv.url))
        self.assertEqual(commands.exit_code_for(res, require_ai=True), 0)

    def test_doctor_reports_each_requirement(self):
        with FakeOllama(models=["qwen2.5-coder:3b"]) as srv:
            cfg = self.write("cfg.toml", f'[codeguard]\nuse_bandit = false\nollama_host = "{srv.url}"\nbackup_dir = "{self.tmp}/b"\n')
            checks = {c.name: c for c in commands.doctor(cfg)}
        self.assertEqual(checks["Python"].status, "ok")
        self.assertEqual(checks["Ollama service"].status, "ok")
        self.assertEqual(checks["Model 'qwen2.5-coder:3b'"].status, "ok")
        self.assertEqual(checks["Local-only endpoint"].status, "ok")
        self.assertEqual(checks["Backup directory"].status, "ok")
        self.assertIn("Hardware profile", checks)

    def test_doctor_with_service_down_and_bad_config(self):
        cfg = self.write("cfg.toml", f'[codeguard]\nuse_bandit = false\nollama_host = "{free_closed_port_url()}"\n')
        checks = {c.name: c for c in commands.doctor(cfg)}
        self.assertEqual(checks["Ollama service"].status, "fail"); self.assertIn("ollama serve", checks["Ollama service"].hint)
        bad = self.write("bad.toml", '[codeguard]\nollama_host = "http://203.0.113.9:11434"\n')
        c = {x.name: x for x in commands.doctor(bad)}
        self.assertEqual(c["Configuration"].status, "fail"); self.assertIn("loopback", c["Configuration"].detail)
        unknown = self.write("u.toml", '[codeguard]\nmodle = "x"\n')
        self.assertEqual({x.name: x for x in commands.doctor(unknown)}["Configuration"].status, "fail")

    def test_models_status(self):
        with FakeOllama(models=["a:1b"]) as srv:
            st = commands.models_status(make_config(ollama_host=srv.url))
        self.assertTrue(st.service_running); self.assertFalse(st.ready)


class RenderFallbackTests(unittest.TestCase):
    @unittest.skipUnless(HAS_TYPER, "rich not installed")
    def test_rich_output_escapes_markup_in_scanned_text(self):
        from rich.console import Console
        from codeguard.cli import render
        res, _ = commands.run_scan([FIXTURES / "vulnerable.py"], no_ai=True, config=make_config())
        res.findings[0].title = "[bold red]injected[/bold red] markup"
        buf = io.StringIO()
        render.print_result(res, Console(file=buf, width=200, force_terminal=False))
        self.assertIn("[bold red]injected[/bold red]", buf.getvalue())  # shown literally, not interpreted


class EntryPointTests(unittest.TestCase):
    @unittest.skipIf(HAS_TYPER, "only meaningful when typer/rich are absent")
    def test_missing_cli_dependencies_give_friendly_error(self):
        from codeguard.cli.main import main
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            main()
        self.assertEqual(cm.exception.code, 2); self.assertIn("pip install", err.getvalue())

    @unittest.skipUnless(HAS_TYPER, "typer/rich not installed (the Typer layer could not be exercised in the dev sandbox)")
    def test_typer_cli_scan_json_and_exit_codes(self):
        from typer.testing import CliRunner
        from codeguard.cli.main import build_app
        runner = CliRunner()
        app = build_app()
        r = runner.invoke(app, ["scan", str(FIXTURES / "vulnerable.py"), "--no-ai", "--format", "json"])
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertGreater(json.loads(r.stdout)["summary"]["total_findings"], 5)
        r = runner.invoke(app, ["scan", str(FIXTURES / "vulnerable.py"), "--no-ai", "--fail-on", "high"])
        self.assertEqual(r.exit_code, 1)
        r = runner.invoke(app, ["scan", str(FIXTURES / "safe.py"), "--no-ai", "--format", "pdf"])
        self.assertEqual(r.exit_code, 2)
        self.assertEqual(runner.invoke(app, ["--version"]).exit_code, 0)
        self.assertIn(runner.invoke(app, ["doctor"]).exit_code, (0, 1))
        self.assertEqual(runner.invoke(app, ["models", "list"]).exit_code, 0)


class IntegrationTests(unittest.TestCase):
    """Optional: runs against a REAL local Ollama model. Enable with CODEGUARD_INTEGRATION=1."""

    @unittest.skipUnless(__import__("os").environ.get("CODEGUARD_INTEGRATION") == "1", "set CODEGUARD_INTEGRATION=1 to run")
    def test_real_model_end_to_end(self):
        from codeguard.core.config import Config
        cfg = Config.load(); cfg.use_bandit = False
        res, _ = commands.run_scan([FIXTURES / "vulnerable.py"], config=cfg)
        self.assertTrue(res.ai.available, res.ai.reason)
        self.assertGreater(res.ai.chunks_ok, 0)


if __name__ == "__main__":
    unittest.main()


class TyperConstructionRegressionTests(unittest.TestCase):
    """Regression for 'NameError: name Optional is not defined' — runs WITHOUT typer installed.

    Typer resolves parameter annotations with typing.get_type_hints against the module globals. That fails if
    (a) the module uses postponed annotations while annotation symbols are imported lazily inside build_app(), or
    (b) an annotation is a quoted string naming a lazily imported symbol.
    """

    SRC = Path(__file__).resolve().parents[1] / "src" / "codeguard" / "cli" / "main.py"

    def test_no_postponed_annotations_in_typer_module(self):
        import ast
        tree = ast.parse(self.SRC.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                self.assertNotIn("annotations", [a.name for a in node.names])

    def test_annotation_symbols_are_module_level_and_none_are_strings(self):
        import ast, builtins
        tree = ast.parse(self.SRC.read_text())
        module_names = {n.id for node in tree.body for n in ast.walk(node) if isinstance(node, (ast.Import, ast.ImportFrom)) for n in [ast.Name(id=(a.asname or a.name).split(".")[0]) for a in node.names]}
        module_names |= {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        build_app = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_app")
        local_imports = {(a.asname or a.name).split(".")[0] for n in ast.walk(build_app) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        checked = 0
        for fn in [n for n in ast.walk(build_app) if isinstance(n, ast.FunctionDef)]:
            anns = [a.annotation for a in [*fn.args.args, *fn.args.kwonlyargs] if a.annotation] + ([fn.returns] if fn.returns else [])
            for ann in anns:
                checked += 1
                for sub in ast.walk(ann):
                    self.assertFalse(isinstance(sub, ast.Constant) and isinstance(sub.value, str),
                                     f"{fn.name}: quoted annotation would be resolved against module globals")
                    if isinstance(sub, ast.Name) and sub.id not in local_imports:
                        self.assertTrue(sub.id in module_names or hasattr(builtins, sub.id), f"{fn.name}: {sub.id} not module-level")
        self.assertGreater(checked, 20)

    def test_version_is_an_eager_option_callback_not_a_callback_body_check(self):
        text = self.SRC.read_text()
        self.assertIn('callback=_show_version, is_eager=True', text)  # body checks run only AFTER click demands a sub-command


@unittest.skipUnless(HAS_TYPER, "typer/rich not installed — the real Typer CLI could not be executed in this environment")
class RealTyperCliTests(TmpDirTestCase):
    """Exercises the actual Typer app: construction, --help, --version, scans, models, doctor, invalid input."""

    def setUp(self):
        super().setUp()
        from typer.testing import CliRunner
        from codeguard.cli.main import build_app
        self.runner, self.app = CliRunner(), build_app()
        self.dead = self.write("cfg.toml", f'[codeguard]\nuse_bandit = false\nollama_host = "{free_closed_port_url()}"\nbackup_dir = "{self.tmp}/b"\n')

    def run_cli(self, *args):
        return self.runner.invoke(self.app, [str(a) for a in args])

    def test_help_and_version(self):
        from codeguard import __version__
        r = self.run_cli("--help"); self.assertEqual(r.exit_code, 0, r.output)
        for cmd in ("scan", "models", "doctor", "apply", "dashboard"): self.assertIn(cmd, r.output)
        r = self.run_cli("--version"); self.assertEqual(r.exit_code, 0, r.output); self.assertIn("codeguard", r.output)
        self.assertRegex(r.output, r"\d+\.\d+\.\d+")
        self.assertEqual(self.run_cli("scan", "--help").exit_code, 0); self.assertEqual(self.run_cli("models", "--help").exit_code, 0)

    def test_scan_terminal_json_markdown_sarif(self):
        r = self.run_cli("scan", FIXTURES / "vulnerable.py", "--no-ai", "--config", self.dead); self.assertEqual(r.exit_code, 0, r.output)
        self.assertIn("vulnerable.py", r.output)
        for fmt in ("json", "markdown", "sarif"):
            r = self.run_cli("scan", FIXTURES, "--no-ai", "--format", fmt, "--config", self.dead); self.assertEqual(r.exit_code, 0, r.output)
        self.assertEqual(json.loads(self.run_cli("scan", FIXTURES, "--no-ai", "-f", "json", "--config", self.dead).stdout)["schema_version"], "1.0")
        out = self.tmp / "r.sarif"
        self.assertEqual(self.run_cli("scan", FIXTURES, "--no-ai", "-f", "sarif", "-o", out, "--config", self.dead).exit_code, 0)
        self.assertEqual(json.loads(out.read_text())["version"], "2.1.0")

    def test_exit_codes_and_invalid_arguments(self):
        c = ("--config", self.dead)
        self.assertEqual(self.run_cli("scan", FIXTURES / "vulnerable.py", "--no-ai", "--fail-on", "high", *c).exit_code, 1)
        self.assertEqual(self.run_cli("scan", FIXTURES / "safe.py", "--no-ai", "--fail-on", "info", *c).exit_code, 0)
        self.assertEqual(self.run_cli("scan", FIXTURES / "safe.py", *c, "--require-ai").exit_code, 3)  # local model unreachable
        for bad in (("scan", FIXTURES, "--no-ai", "--format", "pdf"), ("scan", self.tmp / "nope", "--no-ai"),
                    ("scan", FIXTURES, "--no-ai", "--fail-on", "bogus"), ("scan", "--diff", "--staged", "--no-ai"),
                    ("scan", "--base", "main", "--no-ai"), ("bogus-command",), ("scan", "--no-such-flag"),
                    ("apply", self.tmp / "missing.json", "CG-X"), ("scan", FIXTURES, "--config", self.tmp / "absent.toml")):
            r = self.run_cli(*bad); self.assertEqual(r.exit_code, 2, f"{bad}: {r.output}")
        # a config trying to disable local-only enforcement is rejected cleanly
        evil = self.write("evil.toml", '[codeguard]\nollama_host = "http://203.0.113.9:11434"\n')
        r = self.run_cli("scan", FIXTURES, "--no-ai", "--config", evil); self.assertEqual(r.exit_code, 2); self.assertIn("loopback", r.output)

    def test_scan_with_local_model_end_to_end(self):
        with FakeOllama() as srv:
            cfg = self.write("ok.toml", f'[codeguard]\nuse_bandit = false\nollama_host = "{srv.url}"\n')
            r = self.run_cli("scan", FIXTURES / "safe.py", "--config", cfg, "--require-ai", "-f", "json")
            self.assertEqual(r.exit_code, 0, r.output); self.assertTrue(json.loads(r.stdout)["ai"]["available"])
            self.assertEqual(self.run_cli("models", "list", "--config", cfg).exit_code, 0)
            self.assertEqual(self.run_cli("models", "status", "--config", cfg).exit_code, 0)
            self.assertIn(self.run_cli("doctor", "--config", cfg).exit_code, (0, 1))

    def test_models_and_doctor_when_ollama_is_down(self):
        self.assertEqual(self.run_cli("models", "list", "--config", self.dead).exit_code, 0)
        r = self.run_cli("models", "status", "--config", self.dead); self.assertEqual(r.exit_code, 1); self.assertIn("ollama serve", r.output)
        r = self.run_cli("doctor", "--config", self.dead); self.assertEqual(r.exit_code, 1); self.assertIn("Ollama", r.output)

    def test_apply_command_confirmation_and_yes(self):
        proj = self.tmp / "p"; proj.mkdir(); (proj / "c.py").write_text("import ast\n\n\ndef f(e):\n    return eval(e)\n")
        rep = self.tmp / "rep.json"
        finding = {"id": "CG-1", "title": "eval", "category": "security", "severity": "HIGH", "confidence": 0.9, "source": "ai",
                   "file_path": "c.py", "start_line": 5, "end_line": 5,
                   "fix": {"original_code": "return eval(e)", "replacement_code": "return ast.literal_eval(e)"}}
        rep.write_text(json.dumps({"findings": [finding]}))
        r = self.runner.invoke(self.app, ["apply", str(rep), "CG-1", "--root", str(proj), "--config", str(self.dead)], input="n\n")
        self.assertEqual(r.exit_code, 1, r.output); self.assertIn("eval(e)", (proj / "c.py").read_text())
        r = self.runner.invoke(self.app, ["apply", str(rep), "CG-1", "--root", str(proj), "--config", str(self.dead), "--yes"])
        self.assertEqual(r.exit_code, 0, r.output); self.assertIn("literal_eval", (proj / "c.py").read_text())
        self.assertEqual(self.runner.invoke(self.app, ["apply", str(rep), "NOPE", "--root", str(proj)]).exit_code, 2)


class SubprocessEntryPointTests(unittest.TestCase):
    """Runs the real `python -m codeguard` as a separate process (same entry point as the console script)."""

    def run_mod(self, *args):
        import os, subprocess, sys
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        return subprocess.run([sys.executable, "-m", "codeguard", *args], capture_output=True, text=True, env=env, timeout=120)

    @unittest.skipUnless(HAS_TYPER, "typer/rich not installed")
    def test_module_launch_help_version_scan(self):
        self.assertEqual(self.run_mod("--help").returncode, 0)
        v = self.run_mod("--version"); self.assertEqual(v.returncode, 0, v.stderr); self.assertRegex(v.stdout, r"codeguard \d+\.\d+\.\d+")
        s = self.run_mod("scan", str(FIXTURES / "safe.py"), "--no-ai", "-f", "json"); self.assertEqual(s.returncode, 0, s.stderr)
        self.assertEqual(self.run_mod("scan", "/definitely/not/here", "--no-ai").returncode, 2)

    @unittest.skipIf(HAS_TYPER, "only meaningful when typer/rich are absent")
    def test_module_launch_without_cli_dependencies_is_a_friendly_error(self):
        r = self.run_mod("--version"); self.assertEqual(r.returncode, 2); self.assertIn("pip install", r.stderr); self.assertNotIn("Traceback", r.stderr)


import socket
from unittest import mock

from codeguard.core.exceptions import CodeGuardError


class DashboardBindingTests(unittest.TestCase):
    """The dashboard has no authentication: only loopback may ever be used. Rejections must happen BEFORE any launch."""

    def launch(self, *args, **kw):
        calls = []
        rc = commands.launch_dashboard(*args, runner=lambda cmd, env: calls.append((cmd, env)) or 0, streamlit_available=True, **kw)
        return rc, calls

    @staticmethod
    def opt(cmd, name):
        return cmd[cmd.index(name) + 1]

    def test_default_invocation_binds_to_127_0_0_1_on_8501(self):
        rc, calls = self.launch()
        cmd, env = calls[0]
        self.assertEqual((rc, self.opt(cmd, "--server.address"), self.opt(cmd, "--server.port")), (0, "127.0.0.1", "8501"))

    def test_telemetry_stays_disabled_and_xsrf_protection_stays_enabled(self):
        _, calls = self.launch("::1", 9000)
        cmd, env = calls[0]
        self.assertEqual(self.opt(cmd, "--browser.gatherUsageStats"), "false")
        self.assertEqual(self.opt(cmd, "--server.enableXsrfProtection"), "true")
        self.assertEqual(env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"], "false")
        self.assertNotIn("STREAMLIT_SERVER_ADDRESS", commands.dashboard_env({"STREAMLIT_SERVER_ADDRESS": "0.0.0.0"}))

    def test_localhost_is_accepted_and_canonicalised_to_the_loopback_ip(self):
        for h in ("localhost", "LOCALHOST", " localhost "):
            _, calls = self.launch(h)
            self.assertEqual(self.opt(calls[0][0], "--server.address"), "127.0.0.1", h)

    def test_explicit_loopback_addresses_work(self):
        for h, canonical in (("127.0.0.1", "127.0.0.1"), ("::1", "::1"), ("[::1]", "::1")):
            _, calls = self.launch(h)
            self.assertEqual(self.opt(calls[0][0], "--server.address"), canonical, h)

    @unittest.skipUnless(socket.has_ipv6, "this machine has no IPv6 support")
    def test_ipv6_loopback_is_really_bindable_when_supported(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                s.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 is compiled in but ::1 cannot be bound here")
        self.assertEqual(commands.validate_dashboard_host("::1"), "::1")

    def test_wildcard_lan_public_and_arbitrary_addresses_are_rejected_without_launching(self):
        for h in ("0.0.0.0", "::", "[::]", "0", "192.168.1.20", "10.0.0.5", "172.16.0.9", "169.254.1.1", "8.8.8.8",
                  "127.0.0.2", "127.0.0.0", "127.255.255.255", "::ffff:127.0.0.1", "example.com", "my-pc.local",
                  "127.0.0.1.evil.com", "127.0.0.1@evil.com", "127.0.0.1:8501", "", " ", "*", "all"):
            calls = []
            with self.assertRaises(CodeGuardError, msg=repr(h)):
                commands.launch_dashboard(h, runner=lambda c, env: calls.append(c) or 0, streamlit_available=True)
            self.assertEqual(calls, [], f"{h!r}: streamlit was started despite the rejection")

    def test_the_command_builder_cannot_be_used_to_bypass_validation(self):
        with self.assertRaises(CodeGuardError): commands.dashboard_command("0.0.0.0", 8501, Path("app.py"))

    def test_ports_stay_configurable_and_are_validated(self):
        for port in (1, 1024, 8502, 65535):
            _, calls = self.launch(port=port)
            self.assertEqual(self.opt(calls[0][0], "--server.port"), str(port))
        for bad in (0, -1, 65536, "8501", None, True, 8501.0):
            with self.assertRaises(CodeGuardError, msg=repr(bad)): self.launch(port=bad)

    def test_missing_streamlit_is_a_clean_error_and_nothing_is_launched(self):
        calls = []
        with self.assertRaisesRegex(CodeGuardError, "streamlit is not installed"):
            commands.launch_dashboard(runner=lambda c, env: calls.append(c), streamlit_available=False)
        self.assertEqual(calls, [])

    def test_the_launched_app_is_the_packaged_file(self):
        _, calls = self.launch()
        app = Path(calls[0][0][4])
        self.assertEqual(app.name, "app.py"); self.assertEqual(app.parent.name, "dashboard")
        self.assertIn("enforce_local_binding", app.read_text())

    def test_app_side_guard_refuses_exposed_or_unset_addresses(self):
        from codeguard.dashboard.guard import binding_problem
        for ok in ("127.0.0.1", "localhost", "::1", "[::1]", "LOCALHOST"):
            self.assertIsNone(binding_problem(ok, False), ok)
        for bad in ("0.0.0.0", "::", "192.168.1.5", "example.com"):
            self.assertIn("Refusing", binding_problem(bad, True), bad)          # explicit exposure is refused EVEN via the CLI flag
        self.assertIn("ALL interfaces", binding_problem(None, False)); self.assertIn("ALL interfaces", binding_problem("", False))
        self.assertIsNone(binding_problem(None, True))                          # unset + started by the validated launcher

    def test_project_streamlit_config_is_private_by_default(self):
        cfg = (Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml").read_text()
        self.assertIn('address = "127.0.0.1"', cfg); self.assertIn("gatherUsageStats = false", cfg)
        self.assertIn("enableXsrfProtection = true", cfg)


@unittest.skipUnless(HAS_TYPER, "typer/rich not installed — the real Typer `dashboard` command could not be executed here")
class RealTyperDashboardTests(unittest.TestCase):
    def setUp(self):
        from typer.testing import CliRunner
        from codeguard.cli.main import build_app
        self.runner, self.app = CliRunner(), build_app()
        real = importlib.util.find_spec
        patches = [mock.patch("importlib.util.find_spec", lambda n, *a: object() if n == "streamlit" else real(n, *a)),
                   mock.patch("subprocess.call", return_value=0)]
        self.call = patches[1].start(); patches[0].start()
        self.addCleanup(mock.patch.stopall)

    def test_default_and_loopback_hosts_launch(self):
        for args in ([], ["--host", "localhost"], ["--host", "127.0.0.1", "--port", "9100"], ["--host", "::1"]):
            self.call.reset_mock()
            r = self.runner.invoke(self.app, ["dashboard", *args]); self.assertEqual(r.exit_code, 0, f"{args}: {r.output}")
            cmd = self.call.call_args[0][0]
            self.assertIn(cmd[cmd.index("--server.address") + 1], ("127.0.0.1", "::1"))

    def test_wildcard_and_lan_hosts_are_rejected_with_exit_2_and_no_process_started(self):
        for host in ("0.0.0.0", "192.168.1.20", "::", "example.com"):
            self.call.reset_mock()
            r = self.runner.invoke(self.app, ["dashboard", "--host", host])
            self.assertEqual(r.exit_code, 2, f"{host}: {r.output}"); self.assertIn("loopback", r.output)
            self.call.assert_not_called()

    def test_invalid_ports_are_rejected(self):
        for p in ("0", "70000", "abc"):
            self.assertEqual(self.runner.invoke(self.app, ["dashboard", "--port", p]).exit_code, 2, p)


class ServeLauncherTests(TmpDirTestCase):
    """`codeguard serve`: all validation happens BEFORE anything is started, and no input can expose the API."""

    def launch(self, *a, **kw):
        started = []
        rc = commands.launch_server(*a, runner=lambda settings, cfg: started.append(settings), deps_available=True,
                                    data_dir=kw.pop("data_dir", self.tmp / "d"), **kw)
        return rc, started

    def roots(self):
        (self.tmp / "p").mkdir(exist_ok=True)
        return [self.tmp / "p"]

    def test_defaults_are_loopback_8765_and_same_origin_only(self):
        rc, started = self.launch(allow_roots=self.roots())
        s = started[0]
        self.assertEqual((rc, s.host, s.port, s.dev_origins), (0, "127.0.0.1", 8765, ()))
        self.assertEqual(s.allowed_hosts(), frozenset({"127.0.0.1:8765", "localhost:8765", "[::1]:8765"}))
        self.assertEqual(Path(self.tmp / "p").resolve(), s.allow_roots[0])

    def test_default_scan_root_is_the_users_home_never_the_filesystem_root(self):
        _, started = self.launch()
        self.assertEqual(started[0].allow_roots, (Path.home().resolve(),))
        for bad in ("/", Path("/")):
            with self.assertRaises(ConfigError): self.launch(allow_roots=[bad])

    def test_non_loopback_hosts_are_rejected_before_anything_starts(self):
        for h in ("0.0.0.0", "::", "192.168.1.10", "8.8.8.8", "example.com", "", "127.0.0.2"):
            started = []
            with self.assertRaises(ConfigError, msg=h):
                commands.launch_server(h, 8765, self.roots(), runner=lambda s, c: started.append(1), deps_available=True, data_dir=self.tmp / "d")
            self.assertEqual(started, [], h)
        for h, canon in (("localhost", "127.0.0.1"), ("::1", "::1"), ("127.0.0.1", "127.0.0.1")):
            self.assertEqual(self.launch(h, allow_roots=self.roots())[1][0].host, canon)

    def test_ports_and_dev_origins_are_validated(self):
        self.assertEqual(self.launch(port=9000, allow_roots=self.roots())[1][0].port, 9000)
        for bad in (0, 65536, -5, "8765", True, None):
            with self.assertRaises(ConfigError, msg=repr(bad)): self.launch(port=bad, allow_roots=self.roots())
        s = self.launch(allow_roots=self.roots(), dev_origins=["http://localhost:5173/"])[1][0]
        self.assertEqual(s.dev_origins, ("http://localhost:5173",))
        s = self.launch(allow_roots=self.roots(), dev=True)[1][0]
        self.assertEqual(set(s.dev_origins), {"http://localhost:5173", "http://127.0.0.1:5173"})
        for bad in ("*", "http://evil.com:5173", "http://localhost", "http://localhost:5173/x", "https://attacker.example"):
            with self.assertRaises(ConfigError, msg=bad): self.launch(allow_roots=self.roots(), dev_origins=[bad])

    def test_allow_roots_must_be_real_directories(self):
        (self.tmp / "real").mkdir(); (self.tmp / "ln").symlink_to(self.tmp / "real", target_is_directory=True); (self.tmp / "f").write_text("x")
        for bad in (self.tmp / "ln", self.tmp / "nope", self.tmp / "f"):
            with self.assertRaises(ConfigError, msg=str(bad)): self.launch(allow_roots=[bad])

    def test_frontend_dir_must_be_a_real_directory_with_index_html(self):
        site = self.tmp / "dist"; site.mkdir(); (site / "index.html").write_text("<html></html>")
        self.assertEqual(self.launch(allow_roots=self.roots(), frontend_dir=site)[1][0].frontend_dir, site.resolve())
        (self.tmp / "empty").mkdir(); (self.tmp / "dl").symlink_to(site, target_is_directory=True)
        for bad in (self.tmp / "empty", self.tmp / "dl", self.tmp / "nope"):
            with self.assertRaises(ConfigError, msg=str(bad)): self.launch(allow_roots=self.roots(), frontend_dir=bad)

    def test_missing_web_stack_is_a_clear_error_and_nothing_starts(self):
        started = []
        with self.assertRaisesRegex(CodeGuardError, r"pip install 'codeguard\[api\]'"):
            commands.launch_server(allow_roots=self.roots(), runner=lambda s, c: started.append(1), deps_available=False, data_dir=self.tmp / "d")
        self.assertEqual(started, [])

    def test_banner_goes_to_stderr_and_never_contains_a_token(self):
        import contextlib, io
        err = io.StringIO()
        with contextlib.redirect_stderr(err): self.launch(allow_roots=self.roots(), dev=True)
        text = err.getvalue()
        self.assertIn("http://127.0.0.1:8765", text); self.assertIn("loopback only", text); self.assertNotIn("token", text.lower())


@unittest.skipUnless(HAS_TYPER, "typer/rich not installed — the real Typer `serve` command could not be executed here")
class RealTyperServeTests(TmpDirTestCase):
    def test_serve_rejects_bad_hosts_with_exit_2(self):
        from typer.testing import CliRunner
        from codeguard.cli.main import build_app
        runner, app = CliRunner(), build_app()
        for host in ("0.0.0.0", "192.168.1.5", "example.com"):
            r = runner.invoke(app, ["serve", "--host", host, "--allow-root", str(self.tmp)])
            self.assertEqual(r.exit_code, 2, f"{host}: {r.output}"); self.assertIn("loopback", r.output)
        self.assertEqual(runner.invoke(app, ["serve", "--help"]).exit_code, 0)
