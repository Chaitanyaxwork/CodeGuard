import asyncio
import io
import json
import logging
import unittest
from pathlib import Path

from codeguard.api.contract import API_PREFIX
from codeguard.api.middleware import BOOTSTRAP_PATH, wrap_asgi
from codeguard.api.security import TokenStore
from codeguard.api.settings import (ApiSettings, normalize_dev_origin, resolve_allow_roots, validate_bind_host, validate_port)
from codeguard.core.exceptions import ConfigError

from .asgi_harness import Recorder, call
from .helpers import TmpDirTestCase

DEV = "http://localhost:5173"
SAME = "http://127.0.0.1:8765"
JSON = {"content-type": "application/json"}


class Base(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.clock = [1000.0]
        self.settings = ApiSettings(allow_roots=(Path(self.tmp).resolve(),), dev_origins=(DEV,), data_dir=self.tmp / "d", max_body_bytes=1000)
        self.tokens = TokenStore(ttl_seconds=60, clock=lambda: self.clock[0])
        self.inner = Recorder()
        self.app = wrap_asgi(self.inner, self.settings, self.tokens)
        self.token = self.tokens.issue().value

    def req(self, method="GET", path=f"{API_PREFIX}/health", headers=None, **kw):
        return call(self.app, method, path, headers, **kw)

    def authed(self, extra=None):
        return {**JSON, "x-codeguard-token": self.token, **(extra or {})}

    def blocked(self, res, status, code=None):
        self.assertEqual(res["status"], status, res["body"][:200]); self.assertEqual(self.inner.calls, [], "the request reached the application")
        if code: self.assertEqual(res["json"]["error"]["code"], code)
        self.assertEqual(res["json"]["error"]["request_id"], res["h"]["x-request-id"])         # one error format, correlated


class HostValidationTests(Base):
    def test_loopback_hosts_with_the_exact_port_are_served(self):
        for h in ("127.0.0.1:8765", "localhost:8765", "[::1]:8765", "LOCALHOST:8765", " 127.0.0.1:8765 "):
            self.inner.calls.clear(); self.assertEqual(self.req(host=h)["status"], 200, h); self.assertEqual(len(self.inner.calls), 1)

    def test_dns_rebinding_and_odd_hosts_are_rejected(self):
        for h in ("attacker.example:8765", "attacker.example", "127.0.0.1", "127.0.0.1:9999", "localhost.evil.com:8765",
                  "127.0.0.1.evil.com:8765", "0.0.0.0:8765", "[::]:8765", "192.168.1.5:8765", "127.0.0.1:8765@evil.com", "", "localhost:"):
            self.inner.calls.clear(); r = self.req(host=h, headers={"host": h} if h == "" else None)
            self.blocked(r, 421, "host_not_allowed")

    def test_missing_and_duplicate_host_headers_are_rejected(self):
        self.blocked(call(self.app, "GET", f"{API_PREFIX}/health", host=None), 421)
        out = {}
        async def run():
            async def receive(): return {"type": "http.request", "body": b"", "more_body": False}
            async def send(m):
                if m["type"] == "http.response.start": out["s"] = m["status"]
            await self.app({"type": "http", "method": "GET", "path": "/api/v1/health", "query_string": b"",
                            "headers": [(b"host", b"127.0.0.1:8765"), (b"host", b"evil.com")]}, receive, send)
        asyncio.run(run()); self.assertEqual(out["s"], 421)

    def test_rebinding_attack_with_matching_origin_is_still_rejected(self):
        r = self.req(host="attacker.example:8765", headers={"origin": "http://attacker.example:8765"})
        self.blocked(r, 421, "host_not_allowed")


class CorsTests(Base):
    def test_only_exact_origins_pass_and_are_echoed_never_wildcarded(self):
        for o in (SAME, DEV, "http://localhost:8765", "http://[::1]:8765"):
            r = self.req(headers={"origin": o}); self.assertEqual(r["status"], 200, o)
            self.assertEqual(r["h"]["access-control-allow-origin"], o); self.assertEqual(r["h"]["vary"], "Origin")
            self.assertNotIn("access-control-allow-credentials", r["h"]); self.assertNotEqual(r["h"]["access-control-allow-origin"], "*")

    def test_other_origins_are_refused_outright(self):
        for o in ("http://evil.com", "null", "http://localhost:5174", "http://localhost", "https://localhost:5173", "http://127.0.0.1:5173",
                  "http://localhost:5173.evil.com", "http://evil.com:5173", "file://", "*", "http://LOCALHOST:5173/x"):
            self.inner.calls.clear(); self.blocked(self.req(headers={"origin": o}), 403, "origin_not_allowed")

    def test_no_origin_header_means_a_non_browser_client_and_is_allowed_for_reads(self):
        self.assertEqual(self.req()["status"], 200); self.assertNotIn("access-control-allow-origin", self.req()["h"])

    def test_preflight_rules(self):
        pre = lambda **h: self.req("OPTIONS", f"{API_PREFIX}/scans", {"origin": DEV, "access-control-request-method": "POST",
                                                                   "access-control-request-headers": "content-type, x-codeguard-token", **h})
        r = pre(); self.assertEqual(r["status"], 204); self.assertEqual(self.inner.calls, [])
        self.assertEqual(r["h"]["access-control-allow-origin"], DEV); self.assertIn("x-codeguard-token", r["h"]["access-control-allow-headers"].lower())
        self.assertNotIn("*", r["h"]["access-control-allow-origin"]); self.assertLessEqual(int(r["h"]["access-control-max-age"]), 600)
        self.blocked(pre(origin="http://evil.com"), 403)
        self.blocked(pre(**{"access-control-request-method": "CONNECT"}), 403, "cors_preflight_rejected")
        self.blocked(pre(**{"access-control-request-headers": "content-type, x-evil"}), 403, "cors_preflight_rejected")
        self.blocked(pre(**{"access-control-request-headers": "authorization"}), 403, "cors_preflight_rejected")


class CsrfAndTokenTests(Base):
    def post(self, body=b"{}", headers=None, path=f"{API_PREFIX}/scans", **kw):
        return self.req("POST", path, headers if headers is not None else self.authed(), body=body, **kw)

    def test_mutating_requests_need_a_valid_token(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.inner.calls.clear()
            self.blocked(self.req(method, f"{API_PREFIX}/scans/x", JSON, body=b"{}"), 401, "invalid_token")
            self.blocked(self.req(method, f"{API_PREFIX}/scans/x", {**JSON, "x-codeguard-token": "forged"}, body=b"{}"), 401, "invalid_token")
        self.assertEqual(self.post()["status"], 200)

    def test_expired_tokens_stop_working_and_reads_never_need_one(self):
        self.assertEqual(self.post()["status"], 200); self.clock[0] += 61
        self.inner.calls.clear(); self.blocked(self.post(), 401, "invalid_token")
        self.assertEqual(self.req("GET", f"{API_PREFIX}/scans")["status"], 200)
        self.assertEqual(self.post(headers={**JSON, "x-codeguard-token": self.tokens.issue().value})["status"], 200)       # re-bootstrapped

    def test_classic_csrf_form_posts_are_rejected_by_content_type_before_anything_else(self):
        for ct in ("application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x", "application/xml", ""):
            self.inner.calls.clear()
            self.blocked(self.post(b"a=1", {"content-type": ct, "x-codeguard-token": self.token} if ct else {"x-codeguard-token": self.token}), 415, "unsupported_media_type")
        self.assertEqual(self.post(headers={**self.authed(), "content-type": "application/json; charset=utf-8"})["status"], 200)

    def test_bodyless_actions_such_as_cancel_work_with_a_token_only(self):
        self.assertEqual(self.req("POST", f"{API_PREFIX}/scans/sc_1/cancel", {"x-codeguard-token": self.token})["status"], 200)

    def test_cross_site_fetch_context_is_refused_even_with_a_valid_token_and_allowed_origin(self):
        self.blocked(self.post(headers=self.authed({"sec-fetch-site": "cross-site", "origin": DEV})), 403, "cross_site_request")
        for ok in ("same-origin", "same-site", "none"):
            self.assertEqual(self.post(headers=self.authed({"sec-fetch-site": ok, "origin": DEV}))["status"], 200, ok)

    def test_forged_cross_origin_post_is_refused_by_origin_even_with_a_token(self):
        self.blocked(self.post(headers=self.authed({"origin": "http://evil.com"})), 403, "origin_not_allowed")
        self.blocked(self.post(headers=self.authed({"origin": "null"})), 403, "origin_not_allowed")

    def test_bootstrap_requires_the_custom_client_header(self):
        self.blocked(self.post(b"", {}, path=BOOTSTRAP_PATH), 403, "client_header_required")
        self.blocked(self.post(b"", {"x-codeguard-client": "  "}, path=BOOTSTRAP_PATH), 403, "client_header_required")
        self.assertEqual(self.post(b"", {"x-codeguard-client": "frontend"}, path=BOOTSTRAP_PATH)["status"], 200)
        self.assertEqual(self.post(b"", {"x-codeguard-client": "frontend", "origin": DEV}, path=BOOTSTRAP_PATH)["status"], 200)
        self.inner.calls.clear()
        self.blocked(self.post(b"", {"x-codeguard-client": "x", "origin": "http://evil.com"}, path=BOOTSTRAP_PATH), 403, "origin_not_allowed")
        self.blocked(self.post(b"", {"x-codeguard-client": "x", "origin": DEV, "sec-fetch-site": "cross-site"}, path=BOOTSTRAP_PATH), 403, "cross_site_request")
        self.blocked(self.post(b"a=b", {"x-codeguard-client": "x", "content-type": "text/plain"}, path=BOOTSTRAP_PATH), 415)

    def test_a_cross_origin_page_cannot_even_preflight_the_bootstrap_call(self):
        r = self.req("OPTIONS", BOOTSTRAP_PATH, {"origin": "http://evil.com", "access-control-request-method": "POST",
                                                  "access-control-request-headers": "x-codeguard-client"})
        self.blocked(r, 403)                                  # the browser therefore never sends the POST that would mint a token

    def test_token_store_behaviour(self):
        ts = TokenStore(ttl_seconds=30, max_tokens=3, clock=lambda: self.clock[0])
        toks = [ts.issue() for _ in range(5)]
        self.assertEqual([ts.verify(t.value) for t in toks], [False, False, True, True, True])      # oldest evicted
        self.assertFalse(ts.verify(None)); self.assertFalse(ts.verify("")); self.assertFalse(ts.verify("x" * 1000))
        self.clock[0] += 31; self.assertFalse(any(ts.verify(t.value) for t in toks))
        self.assertNotEqual(toks[0].value, toks[1].value); self.assertGreaterEqual(len(toks[0].value), 40)


class BodyLimitAndHeadersTests(Base):
    def test_body_limits(self):
        h = {**JSON, "x-codeguard-token": self.token}
        self.assertEqual(self.req("POST", f"{API_PREFIX}/scans", h, body=b"x" * 1000)["status"], 200)
        self.assertEqual(self.inner.calls[-1][2], b"x" * 1000)                                  # body replayed intact
        self.inner.calls.clear()
        self.blocked(self.req("POST", f"{API_PREFIX}/scans", h, body=b"x" * 1001), 413, "payload_too_large")
        self.blocked(self.req("POST", f"{API_PREFIX}/scans", {**h, "content-length": "abc"}, body=b"{}"), 413)
        self.blocked(self.req("POST", f"{API_PREFIX}/scans", h, body=[b"x" * 600, b"x" * 600]), 413)   # chunked/undeclared length

    def test_security_headers_on_every_response_including_errors(self):
        for r in (self.req(), self.req(headers={"origin": "http://evil.com"}), self.req(host="evil.com:8765"),
                  self.req("POST", f"{API_PREFIX}/scans", JSON, body=b"{}")):
            h = r["h"]
            self.assertEqual((h["x-content-type-options"], h["referrer-policy"], h["x-frame-options"]), ("nosniff", "no-referrer", "DENY"))
            self.assertIn("frame-ancestors 'none'", h["content-security-policy"]); self.assertEqual(h["cache-control"], "no-store")
            self.assertTrue(h["x-request-id"])
        self.assertIn("default-src 'none'", self.req()["h"]["content-security-policy"])
        static = self.req(path="/index.html")["h"]["content-security-policy"]
        self.assertIn("default-src 'self'", static); self.assertIn("connect-src 'self' " + DEV, static); self.assertNotIn("'unsafe-eval'", static)
        self.assertNotIn("cache-control", self.req(path="/index.html")["h"])

    def test_request_ids_are_unique_and_access_logs_never_contain_bodies_or_queries(self):
        buf = io.StringIO(); h = logging.StreamHandler(buf); lg = logging.getLogger("codeguard.api.access"); lg.addHandler(h); lg.setLevel(logging.INFO)
        try:
            ids = {self.req(query=b"search=SuperSecret123")["h"]["x-request-id"] for _ in range(5)}
            self.req("POST", f"{API_PREFIX}/scans", {**JSON, "x-codeguard-token": self.token}, body=b'{"target_path": "/home/u/secret-project"}')
        finally:
            lg.removeHandler(h)
        self.assertEqual(len(ids), 5)
        self.assertNotIn("SuperSecret123", buf.getvalue()); self.assertNotIn("secret-project", buf.getvalue())

    def test_non_http_scopes_pass_through(self):
        async def run():
            async def receive(): return {"type": "lifespan.startup"}
            async def send(m): pass
            await self.app({"type": "lifespan"}, receive, send)
        asyncio.run(run())


class LaunchSettingsTests(TmpDirTestCase):
    def test_bind_host_and_port_validation(self):
        for ok, canon in (("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1"), ("::1", "::1"), ("[::1]", "::1")):
            self.assertEqual(validate_bind_host(ok), canon)
        for bad in ("0.0.0.0", "::", "192.168.1.9", "8.8.8.8", "example.com", "", "127.0.0.2", "localhost.evil.com"):
            with self.assertRaises(ConfigError, msg=bad): validate_bind_host(bad)
            with self.assertRaises(ConfigError, msg=bad): ApiSettings(host=bad, allow_roots=(Path(self.tmp),), data_dir=self.tmp)
        for bad in (0, -1, 65536, "8765", None, True):
            with self.assertRaises(ConfigError): validate_port(bad)
        self.assertEqual(ApiSettings(allow_roots=(Path(self.tmp),), data_dir=self.tmp).port, 8765)         # contract default

    def test_dev_origins_must_be_exact_loopback_origins(self):
        self.assertEqual(normalize_dev_origin("http://localhost:5173/"), "http://localhost:5173")
        self.assertEqual(normalize_dev_origin("HTTP://127.0.0.1:3000"), "http://127.0.0.1:3000")
        for bad in ("http://localhost", "http://evil.com:5173", "*", "http://*:5173", "http://localhost:5173/app", "http://localhost:5173?x=1",
                    "ftp://localhost:21", "http://user:pw@localhost:5173", "http://0.0.0.0:5173", "http://192.168.1.2:5173", "localhost:5173", ""):
            with self.assertRaises(ConfigError, msg=bad): normalize_dev_origin(bad)
        s = ApiSettings(allow_roots=(Path(self.tmp),), data_dir=self.tmp, dev_origins=("http://localhost:5173", "http://localhost:5173/"))
        self.assertEqual(s.dev_origins, ("http://localhost:5173",)); self.assertIn("http://localhost:5173", s.allowed_origins())

    def test_allowed_roots_are_real_directories_never_the_filesystem_root(self):
        tmp = Path(self.tmp).resolve(); (tmp / "real").mkdir(); (tmp / "ln").symlink_to(tmp / "real", target_is_directory=True); (tmp / "f").write_text("x")
        self.assertEqual(resolve_allow_roots([tmp / "real"]), (tmp / "real",))
        for bad in (tmp / "ln", tmp / "nope", tmp / "f", "/"):
            with self.assertRaises(ConfigError, msg=str(bad)): resolve_allow_roots([bad])
        with self.assertRaises(ConfigError): resolve_allow_roots([])
        s = ApiSettings(allow_roots=(tmp / "real",), data_dir=tmp)
        self.assertTrue(s.path_allowed(tmp / "real")); self.assertTrue(s.path_allowed(tmp / "real" / "a" / "b"))
        self.assertFalse(s.path_allowed(tmp)); self.assertFalse(s.path_allowed(tmp / "realistic")); self.assertFalse(s.path_allowed(Path("/etc")))


if __name__ == "__main__":
    unittest.main()
