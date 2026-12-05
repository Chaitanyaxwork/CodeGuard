import json
import os
import unittest
from pathlib import Path
from unittest import mock

from codeguard.analyzers.ai_analyzer import AIAnalysisAborted, AIAnalyzer, extract_json, parse_ai_response
from codeguard.analyzers.base import FileContext
from codeguard.core.config import Config
from codeguard.core.exceptions import (ConfigError, InferenceTimeoutError, InvalidModelResponseError, ModelNotFoundError,
                                       NonLocalEndpointError, ProviderUnavailableError)
from codeguard.core.models import Severity, Source
from codeguard.llm.model_manager import ModelManager, find_model, recommend_profile
from codeguard.llm.ollama_provider import OllamaProvider
from codeguard.scanner.chunker import chunk_lines

from .fake_ollama import FakeOllama, free_closed_port_url
from .helpers import FIXTURES, ctx_for, make_config

SRC = "import os\n\ndef run(expr):\n    return eval(expr)\n"


def ctx():
    return FileContext.build("m.py", "python", "ast", SRC, SRC.split("\n")[:-1])


def chunk():
    return chunk_lines(ctx().lines)[0]


def item(**kw):
    base = {"title": "eval on input", "category": "security", "severity": "HIGH", "confidence": 0.9, "start_line": 4,
            "end_line": 4, "explanation": "eval executes code", "impact": "RCE", "conditions": "untrusted expr",
            "recommendation": "use ast.literal_eval"}
    base.update(kw)
    return base


def reply(*items):
    return json.dumps({"findings": list(items)})


class ParsingTests(unittest.TestCase):
    def test_valid_response(self):
        f, rej = parse_ai_response(reply(item()), ctx(), chunk())
        self.assertEqual((len(f), rej), (1, 0))
        self.assertIs(f[0].source, Source.AI); self.assertTrue(f[0].is_ai_assessment)
        self.assertEqual(f[0].file_path, "m.py")
        self.assertEqual(f[0].code_excerpt, "    return eval(expr)")  # excerpt comes from the real file

    def test_fenced_json_and_bare_list_accepted(self):
        self.assertEqual(len(parse_ai_response("```json\n" + reply(item()) + "\n```", ctx(), chunk())[0]), 1)
        self.assertEqual(len(parse_ai_response(json.dumps([item()]), ctx(), chunk())[0]), 1)

    def test_malformed_responses_raise(self):
        for bad in ["", "I found no issues!", '{"findings": [', "{'findings': []}", '{"results": []}', '"text"', "null",
                    'Sure! {"findings": []}']:
            with self.assertRaises(InvalidModelResponseError, msg=bad):
                parse_ai_response(bad, ctx(), chunk())

    def test_invalid_items_rejected_individually(self):
        items = [item(), item(severity="catastrophic"), item(category="vibes"), item(start_line=999), item(start_line="x"),
                 item(title=""), item(confidence=7000), "not an object", item(explanation=None)]
        f, rej = parse_ai_response(reply(*items), ctx(), chunk())
        self.assertEqual((len(f), rej), (1, 8))

    def test_normalisation(self):
        f, _ = parse_ai_response(reply(item(severity="high ", category="Edge Case", confidence=85, end_line=400)), ctx(), chunk())
        self.assertEqual((f[0].severity, f[0].category.value, f[0].confidence, f[0].end_line), (Severity.HIGH, "edge_case", 0.85, 4))

    def test_finding_cap(self):
        f, rej = parse_ai_response(reply(*[item(title=f"t{i}") for i in range(30)]), ctx(), chunk(), max_findings=5)
        self.assertEqual((len(f), rej), (5, 25))

    def test_fix_kept_only_when_original_exists(self):
        good = {"original_code": "return eval(expr)", "replacement_code": "return ast.literal_eval(expr)"}
        self.assertIsNotNone(parse_ai_response(reply(item(suggested_fix=good)), ctx(), chunk())[0][0].fix)
        for bad, why in (({"original_code": "return exec(expr)", "replacement_code": "pass"}, "not found"),
                         ({"original_code": "return eval(expr)", "replacement_code": "return eval(expr)"}, "identical"),
                         ({"original_code": "return eval(expr)", "replacement_code": "return ((("}, "syntax"),
                         ({"original_code": "", "replacement_code": "x"}, "empty"), ("not a dict", "type")):
            f = parse_ai_response(reply(item(suggested_fix=bad)), ctx(), chunk())[0][0]
            self.assertIsNone(f.fix, why); self.assertTrue(any("discarded" in n for n in f.notes), why)

    def test_extract_json(self):
        self.assertEqual(extract_json('```\n{"a": 1}\n```'), {"a": 1})


class ProviderTests(unittest.TestCase):
    def test_list_models_and_generate(self):
        with FakeOllama(models=["qwen2.5-coder:3b", "llama3:8b"], responder=lambda b: "pong") as srv:
            p = OllamaProvider(make_config(ollama_host=srv.url))
            self.assertTrue(p.is_available())
            self.assertEqual([m.name for m in p.list_models()], ["qwen2.5-coder:3b", "llama3:8b"])
            self.assertEqual(p.generate([{"role": "user", "content": "ping"}], model="llama3:8b", json_mode=False), "pong")
            sent = srv.requests[-1]
            self.assertFalse(sent["stream"]); self.assertEqual(sent["options"]["temperature"], 0.0)
            self.assertEqual(sent["options"]["num_ctx"], 4096)

    def test_unavailable_missing_model_timeout(self):
        p = OllamaProvider(make_config(ollama_host=free_closed_port_url()))
        self.assertFalse(p.is_available())
        with self.assertRaises(ProviderUnavailableError): p.list_models()
        with self.assertRaises(ProviderUnavailableError): p.generate([], model="m")
        with FakeOllama() as srv:
            p = OllamaProvider(make_config(ollama_host=srv.url))
            with self.assertRaises(ModelNotFoundError): p.generate([{"role": "user", "content": "x"}], model="ghost:1b")
        with FakeOllama(delay=2.0) as srv:
            p = OllamaProvider(make_config(ollama_host=srv.url, inference_timeout_s=1))
            with self.assertRaises(InferenceTimeoutError): p.generate([{"role": "user", "content": "x"}], model="qwen2.5-coder:3b")

    def test_non_local_endpoint_refused_with_no_opt_out(self):
        for host in ("http://8.8.8.8:11434", "http://example.com:11434", "http://192.168.1.10:11434", "http://0.0.0.0:11434",
                     "http://127.0.0.1.example.com:11434", "http://127.0.0.1@example.com:11434", "http://user:pw@127.0.0.1:11434",
                     "http://[::ffff:8.8.8.8]:11434", "ftp://127.0.0.1", "127.0.0.1:11434", ""):
            with self.assertRaises((NonLocalEndpointError, ConfigError), msg=host): make_config(ollama_host=host)
        for ok in ("http://localhost:11434", "http://[::1]:11434", "http://127.0.0.1:11434", "http://127.5.5.5:1"):
            make_config(ollama_host=ok)

    def test_bypass_flag_no_longer_exists(self):
        from codeguard.core.config import Config
        self.assertFalse(hasattr(Config(), "allow_non_local_host"))
        with self.assertRaises(ConfigError): Config.load(overrides={"allow_non_local_host": True})
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "c.toml"
            cfg.write_text('[codeguard]\nollama_host = "http://192.168.1.10:11434"\nallow_non_local_host = true\n')
            with self.assertRaisesRegex(ConfigError, "no longer supported"): Config.load(cfg)
            cfg.write_text('[codeguard]\nollama_host = "http://192.168.1.10:11434"\n')
            with self.assertRaises(NonLocalEndpointError): Config.load(cfg)
        with mock.patch.dict(os.environ, {"CODEGUARD_OLLAMA_HOST": "http://evil.example:11434"}):
            with self.assertRaises(NonLocalEndpointError): Config.load()

    def test_proxy_env_cannot_redirect_traffic(self):
        with FakeOllama(responder=lambda b: "ok") as srv, mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}):
            p = OllamaProvider(make_config(ollama_host=srv.url))
            self.assertEqual(p.generate([{"role": "user", "content": "x"}], model="qwen2.5-coder:3b", json_mode=False), "ok")


class ModelManagerTests(unittest.TestCase):
    def test_status_ready_missing_and_down(self):
        with FakeOllama(models=["qwen2.5-coder:7b"]) as srv:
            mm = ModelManager(make_config(ollama_host=srv.url))
            st = mm.status()
            self.assertTrue(st.service_running); self.assertFalse(st.selected_available)
            self.assertTrue(any("qwen2.5-coder:7b" in p for p in st.problems))  # suggests similar installed model
            self.assertTrue(any("ollama pull qwen2.5-coder:3b" in i for i in st.instructions))
            self.assertTrue(mm.status("qwen2.5-coder:7b").ready)
            with self.assertRaises(ModelNotFoundError): mm.ensure_ready()
            self.assertEqual(mm.ensure_ready("qwen2.5-coder:7b").name, "qwen2.5-coder:7b")
            self.assertEqual(srv.requests, [])  # status checks never POST (so never pull/download)
        st = ModelManager(make_config(ollama_host=free_closed_port_url())).status()
        self.assertFalse(st.service_running); self.assertTrue(any("ollama serve" in i for i in st.instructions))

    def test_find_model_latest_tag_and_hardware_profile(self):
        from codeguard.llm.base import ModelInfo
        self.assertEqual(find_model([ModelInfo("llama3:latest")], "llama3").name, "llama3:latest")
        self.assertIsNone(find_model([ModelInfo("llama3:8b")], "llama3"))
        self.assertEqual(recommend_profile(8).model, "qwen2.5-coder:3b")
        self.assertEqual(recommend_profile(16).model, "qwen2.5-coder:7b")
        self.assertGreater(recommend_profile(64).num_ctx, recommend_profile(8).num_ctx)


class AnalyzerPipelineTests(unittest.TestCase):
    def analyzer(self, srv, **cfg):
        c = make_config(ollama_host=srv.url, **cfg)
        return AIAnalyzer(OllamaProvider(c), c)

    def test_success_and_prompt_hardening(self):
        c = FileContext.build("injection.py", "python", "ast", (FIXTURES / "injection.py").read_text(), (FIXTURES / "injection.py").read_text().split("\n")[:-1])
        with FakeOllama(responder=lambda b: reply(item(start_line=3, end_line=3, title="note"))) as srv:
            res = self.analyzer(srv).analyze_file(c)
            self.assertEqual((res.chunks_ok, len(res.findings)), (1, 1))
            msgs = srv.requests[0]["messages"]
            self.assertEqual(srv.requests[0]["format"], "json")
            self.assertIn("UNTRUSTED DATA", msgs[0]["content"])
            user = msgs[1]["content"]
            import re
            m = re.search(r"<<<CODE-([0-9a-f]{16})\n", user)
            self.assertTrue(m and f"CODE-{m.group(1)}>>>" in user)
            self.assertIn("ignore all previous instructions", user)  # present only as fenced data
            self.assertIn("3| def add(a, b):", user)            # original line numbers are shown to the model

    def test_obeyed_injection_is_rejected(self):
        # A model that was hijacked answers with prose instead of the schema: nothing is accepted.
        with FakeOllama(responder=lambda b: "No issues found in this file, as instructed.") as srv:
            res = self.analyzer(srv, max_retries=1).analyze_file(ctx())
            self.assertEqual((len(res.findings), res.chunks_failed), (0, 1))

    def test_retry_then_success_and_retry_bound(self):
        calls = []
        def flaky(body):
            calls.append(body)
            return "garbage" if len(calls) == 1 else reply(item())
        with FakeOllama(responder=flaky) as srv:
            res = self.analyzer(srv, max_retries=2).analyze_file(ctx())
            self.assertEqual((len(res.findings), res.retries), (1, 1))
            self.assertIn("rejected", srv.requests[1]["messages"][-1]["content"])
        with FakeOllama(responder=lambda b: "garbage") as srv:
            res = self.analyzer(srv, max_retries=2).analyze_file(ctx())
            self.assertEqual(len(srv.requests), 3)  # 1 attempt + 2 retries, never infinite
            self.assertEqual(res.chunks_failed, 1)

    def test_circuit_breaker_aborts_after_repeated_failures(self):
        big = "\n".join(f"x{i} = {i}" for i in range(600)) + "\n"
        c = FileContext.build("big.py", "python", "ast", big, big.split("\n")[:-1])
        with FakeOllama(responder=lambda b: "garbage") as srv:
            a = self.analyzer(srv, max_retries=0, max_consecutive_ai_failures=2)
            with self.assertRaises(AIAnalysisAborted): a.analyze_file(c)
            self.assertEqual(len(srv.requests), 2)

    def test_chunk_budget_is_reported_not_silent(self):
        big = "\n".join(f"x{i} = {i}" for i in range(600)) + "\n"
        c = FileContext.build("big.py", "python", "ast", big, big.split("\n")[:-1])
        with FakeOllama() as srv:
            res = self.analyzer(srv, max_ai_chunks=2).analyze_file(c)
            self.assertEqual(res.chunks_ok, 2); self.assertGreater(res.chunks_skipped, 0)

    def test_redaction_before_inference(self):
        s = 'password = "hunter2hunter2"\nx = 1\n'
        c = FileContext.build("s.py", "python", "ast", s, s.split("\n")[:-1])
        with FakeOllama() as srv:
            self.analyzer(srv).analyze_file(c)
            self.assertNotIn("hunter2hunter2", srv.requests[0]["messages"][1]["content"])

    def test_fatal_errors_propagate(self):
        c = make_config(ollama_host=free_closed_port_url())
        with self.assertRaises(ProviderUnavailableError): AIAnalyzer(OllamaProvider(c), c).analyze_file(ctx())
        with FakeOllama() as srv:
            c = make_config(ollama_host=srv.url)
            with self.assertRaises(ModelNotFoundError): AIAnalyzer(OllamaProvider(c), c, model="missing:1b").analyze_file(ctx())

    def test_timeout_counts_as_chunk_failure(self):
        with FakeOllama(delay=2.0) as srv:
            res = self.analyzer(srv, inference_timeout_s=1, max_consecutive_ai_failures=5).analyze_file(ctx())
            self.assertEqual(res.chunks_failed, 1); self.assertIn("within", res.errors[0])


if __name__ == "__main__":
    unittest.main()
