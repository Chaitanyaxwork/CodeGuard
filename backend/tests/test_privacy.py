"""Evidence for the core promise: source code never leaves the machine."""
import ipaddress
import re
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.reporting import FORMATS, export

from .fake_ollama import FakeOllama
from .helpers import FIXTURES, make_config

SRC = Path(__file__).resolve().parents[1] / "src"


class LocalOnlyTests(unittest.TestCase):
    def test_full_scan_only_ever_connects_to_loopback(self):
        attempts: list[str] = []
        real_connect = socket.socket.connect

        def guard(self, address, *a, **kw):
            host = address[0] if isinstance(address, tuple) else str(address)
            attempts.append(str(host))
            if not ipaddress.ip_address(host).is_loopback:
                raise AssertionError(f"non-loopback connection attempted: {address}")
            return real_connect(self, address, *a, **kw)

        real_gai = socket.getaddrinfo
        lookups: list[str] = []

        def guarded_gai(host, *a, **kw):
            lookups.append(str(host))
            if host not in ("127.0.0.1", "localhost", "::1"):
                raise AssertionError(f"DNS lookup for a non-local name attempted: {host}")
            return real_gai(host, *a, **kw)

        responder = lambda b: '{"findings": []}'
        with FakeOllama(responder=responder) as srv, mock.patch.object(socket.socket, "connect", guard), \
                mock.patch.object(socket, "getaddrinfo", guarded_gai):
            res = Orchestrator(make_config(ollama_host=srv.url)).scan(ScanRequest([FIXTURES]))
            for fmt in FORMATS:
                export(res, fmt)
        self.assertTrue(res.ai.available); self.assertGreater(res.ai.chunks_ok, 0)
        self.assertTrue(lookups and all(h in ("127.0.0.1", "localhost", "::1") for h in lookups), lookups)
        self.assertTrue(attempts and all(ipaddress.ip_address(h).is_loopback for h in attempts), attempts)

    def test_no_cloud_sdks_or_endpoints_in_source(self):
        banned_imports = re.compile(r"^\s*(?:import|from)\s+(openai|anthropic|google\.generativeai|cohere|mistralai|requests|httpx|aiohttp)\b", re.M)
        banned_hosts = re.compile(r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis|api\.cohere|api\.mistral|"
                                  r"segment\.io|google-analytics|sentry\.io|mixpanel|posthog", re.I)
        for path in SRC.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(banned_imports.search(text), f"{path} imports a network/cloud client")
            self.assertIsNone(banned_hosts.search(text), f"{path} references a cloud/telemetry host")

    def test_provider_never_calls_pull_or_other_mutating_endpoints(self):
        text = (SRC / "codeguard" / "llm" / "ollama_provider.py").read_text()
        endpoints = set(re.findall(r'"(/api/[a-z]+)"', text))
        self.assertEqual(endpoints, {"/api/version", "/api/tags", "/api/chat"})  # no /api/pull, /api/create, /api/delete


if __name__ == "__main__":
    unittest.main()


class EnforcedLocalOnlyTests(unittest.TestCase):
    def test_http_redirects_are_refused_and_not_followed(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from codeguard.core.exceptions import ProviderUnavailableError
        from codeguard.llm.ollama_provider import OllamaProvider
        with FakeOllama(responder=lambda b: "should never be reached") as target:
            class Redirect(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_POST(self):
                    self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    self.send_response(307); self.send_header("Location", target.url + "/api/chat"); self.end_headers()
            srv = HTTPServer(("127.0.0.1", 0), Redirect)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                p = OllamaProvider(make_config(ollama_host=f"http://127.0.0.1:{srv.server_port}"))
                with self.assertRaisesRegex(ProviderUnavailableError, "redirect"):
                    p.generate([{"role": "user", "content": "SOURCE CODE"}], model="qwen2.5-coder:3b")
            finally:
                srv.shutdown(); srv.server_close()
            self.assertEqual(target.requests, [])  # the code was NOT forwarded to the redirect target

    def test_localhost_is_pinned_to_the_loopback_ip(self):
        from codeguard.llm.ollama_provider import OllamaProvider
        self.assertEqual(OllamaProvider(make_config(ollama_host="http://localhost:1234")).host, "http://127.0.0.1:1234")
        self.assertEqual(OllamaProvider(make_config(ollama_host="http://[::1]:1234")).host, "http://[::1]:1234")

    def test_documentation_and_dashboard_do_not_advertise_a_bypass(self):
        root = Path(__file__).resolve().parents[1]
        for rel in ("README.md", "docs/PRIVACY.md", "dashboard/app.py", "src/codeguard/llm/ollama_provider.py"):
            text = (root / rel).read_text()
            self.assertNotIn("allow_non_local_host = true", text, rel)
            self.assertNotIn("explicit opt-out", text, rel)

    def test_inference_timeout_is_still_enforced_for_ollama(self):
        from codeguard.llm.ollama_provider import OllamaProvider
        self.assertTrue(OllamaProvider(make_config()).enforces_timeout)


class LlamaCppProviderTests(unittest.TestCase):
    """The llama.cpp provider is exercised against a STUB of the llama_cpp module: this verifies CodeGuard's own
    behaviour (no sockets, honest timeout flag, warning, model release) — NOT llama-cpp-python itself."""

    def setUp(self):
        import importlib.machinery, tempfile, types
        self.closed = []; outer = self
        class Llama:
            def __init__(self, model_path, n_ctx, verbose): self.model_path = model_path
            def create_chat_completion(self, **kw): return {"choices": [{"message": {"content": '{"findings": []}'}}]}
            def close(self): outer.closed.append(self.model_path)
        mod = types.ModuleType("llama_cpp"); mod.Llama = Llama; mod.__spec__ = importlib.machinery.ModuleSpec("llama_cpp", None)
        patcher = mock.patch.dict(sys.modules, {"llama_cpp": mod}); patcher.start(); self.addCleanup(patcher.stop)
        self.tmpdir = tempfile.TemporaryDirectory(); self.addCleanup(self.tmpdir.cleanup)
        self.gguf = Path(self.tmpdir.name) / "model-q4.gguf"; self.gguf.write_bytes(b"GGUF")

    def cfg(self, **kw):
        return make_config(provider="llama_cpp", llama_cpp_model_path=str(self.gguf), **kw)

    def test_timeout_is_declared_not_enforced_and_scan_says_so(self):
        from codeguard.core.orchestrator import Orchestrator, ScanRequest
        from codeguard.llm.llama_cpp_provider import LlamaCppProvider
        self.assertFalse(LlamaCppProvider(self.cfg()).enforces_timeout)
        res = Orchestrator(self.cfg(inference_timeout_s=7)).scan(ScanRequest([FIXTURES / "safe.py"]))
        self.assertTrue(res.ai.available, res.ai.reason); self.assertEqual(res.ai.model, "model-q4.gguf")
        warn = [w for w in res.warnings if "NOT enforced" in w]
        self.assertTrue(warn and "7s" in warn[0] and "max_output_tokens" in warn[0], res.warnings)

    def test_model_is_released_after_scan_and_no_sockets_are_used(self):
        from codeguard.core.orchestrator import Orchestrator, ScanRequest
        def boom(*a, **k): raise AssertionError("llama.cpp provider opened a socket")
        with mock.patch.object(socket.socket, "connect", boom):
            Orchestrator(self.cfg()).scan(ScanRequest([FIXTURES / "safe.py"]))
        self.assertEqual(self.closed, [str(self.gguf)])

    def test_caller_supplied_provider_is_not_closed_by_the_orchestrator(self):
        from codeguard.core.orchestrator import Orchestrator, ScanRequest
        from codeguard.llm.llama_cpp_provider import LlamaCppProvider
        prov = LlamaCppProvider(self.cfg())
        Orchestrator(self.cfg(), provider=prov).scan(ScanRequest([FIXTURES / "safe.py"]))
        self.assertEqual(self.closed, []); prov.close(); prov.close()  # idempotent
        self.assertEqual(len(self.closed), 1)

    def test_missing_model_file_degrades_loudly(self):
        from codeguard.core.orchestrator import Orchestrator, ScanRequest
        res = Orchestrator(make_config(provider="llama_cpp", llama_cpp_model_path=str(self.gguf) + ".missing")).scan(ScanRequest([FIXTURES / "safe.py"]))
        self.assertFalse(res.ai.available); self.assertTrue(any("AI analysis skipped" in w for w in res.warnings))
