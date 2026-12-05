"""HTTP-level tests of the FastAPI/Pydantic layer.

These need the optional web stack (fastapi, pydantic, httpx). They were written without being able to execute
them in the development sandbox (no network, packages not installable) — they skip with an explicit reason when
the stack is missing. All business logic and security behaviour they exercise is ALSO tested without any
framework (test_api_services.py, test_api_jobs_fixes.py, test_api_middleware.py).
"""
import importlib.util
import json
import os
import re
import time
import unittest

from codeguard.api.contract import CONTRACT_KEYS

from .api_helpers import ApiTestCase

HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None
HAS_HTTP = all(importlib.util.find_spec(m) is not None for m in ("fastapi", "pydantic", "httpx", "starlette"))
BASE = "http://127.0.0.1:8765"
DEV = "http://localhost:5173"


@unittest.skipUnless(HAS_PYDANTIC, "pydantic not installed — the Pydantic schemas could not be checked here")
class PydanticSchemaTests(ApiTestCase):
    """Schemas, services and the documented contract must agree on every field."""

    def models(self):
        from codeguard.api import schemas as S
        return {"health": S.HealthResponse, "session": S.SessionResponse, "system_status": S.SystemStatus, "model": S.ModelOut,
                "models": S.ModelsResponse, "scan_created": S.ScanCreated, "scan": S.ScanOut, "scan_list": S.ScanList,
                "finding": S.FindingOut, "finding_detail": S.FindingDetail, "finding_page": S.FindingPage,
                "fix_preview": S.FixPreview, "fix_applied": S.FixApplied, "settings": S.SettingsOut, "history_cleared": S.HistoryCleared}

    def test_every_response_model_has_exactly_the_documented_fields(self):
        for name, model in self.models().items():
            self.assertEqual(set(model.model_fields), set(CONTRACT_KEYS[name]), name)

    def test_real_service_output_validates_against_the_schemas(self):
        from codeguard.api import schemas as S
        from codeguard.api.services import ScanService
        m = self.models()
        sid, done = self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
        m["health"].model_validate(self.svc.health()); m["session"].model_validate(self.svc.bootstrap_session())
        m["system_status"].model_validate(self.svc.system.status()); m["models"].model_validate(self.svc.models.list())
        m["scan"].model_validate(done); m["scan_list"].model_validate(self.svc.scans.list()); m["settings"].model_validate(self.svc.app_settings.get())
        page = self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, 1, 200))
        m["finding_page"].model_validate(page)
        fixable = next(i for i in page["items"] if i["has_suggested_patch"])
        m["finding_detail"].model_validate(self.svc.scans.finding(fixable["id"]))
        prev = self.svc.fixes.preview(sid, fixable["id"]); m["fix_preview"].model_validate(prev)
        m["fix_applied"].model_validate(self.svc.fixes.apply(prev["plan_id"], True))

    def test_request_models_reject_unknown_fields_and_bad_types(self):
        from pydantic import ValidationError
        from codeguard.api.schemas import FixApplyRequest, ScanCreateRequest
        ScanCreateRequest(target_path="/x")
        for bad in ({"target_path": "/x", "surprise": 1}, {"target_path": ""}, {"target_path": "/x", "mode": "all"},
                    {"target_path": "/x", "exclude_patterns": ["a"] * 51}, {"mode": "full"}):
            with self.assertRaises(ValidationError, msg=bad): ScanCreateRequest(**bad)
        self.assertIsNone(FixApplyRequest(plan_id="p").confirm)                      # the service answers confirmation_required


@unittest.skipUnless(HAS_HTTP, "fastapi/pydantic/httpx not installed — the HTTP layer could not be executed here")
class HttpLayerTests(ApiTestCase):
    def setUp(self):
        super().setUp()
        from fastapi.testclient import TestClient
        from codeguard.api.app import create_app
        self.svc.stop()
        from codeguard.api.services import Services
        from codeguard.api.settings import ApiSettings
        from codeguard.core.config import Config
        cfg = Config(); cfg.use_bandit = False; cfg.ollama_host = self.srv.url; cfg.backup_dir = str(self.real / "backups")
        self.settings = ApiSettings(allow_roots=(self.projects,), data_dir=self.real / "data2", dev_origins=(DEV,))
        self.application = create_app(self.settings, services=Services(self.settings, base_config=cfg))
        self.client = TestClient(self.application, base_url=BASE); self.client.__enter__(); self.addCleanup(self.client.__exit__, None, None, None)
        boot = self.client.post("/api/v1/session/bootstrap", headers={"X-CodeGuard-Client": "tests"}); self.assertEqual(boot.status_code, 200, boot.text)
        self.auth = {"X-CodeGuard-Token": boot.json()["token"]}

    def wait(self, scan_id, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            s = self.client.get(f"/api/v1/scans/{scan_id}").json()
            if s["status"] in ("completed", "failed", "cancelled"): return s
            time.sleep(0.05)
        self.fail("scan did not finish")

    def create(self, **kw):
        r = self.client.post("/api/v1/scans", json={"target_path": str(self.app), "ai_enabled": False, **kw}, headers=self.auth)
        self.assertEqual(r.status_code, 202, r.text); return r

    def test_health_openapi_and_no_cdn_docs(self):
        h = self.client.get("/api/v1/health"); self.assertEqual(h.status_code, 200); self.assertEqual(set(h.json()), set(CONTRACT_KEYS["health"]))
        spec = self.client.get("/api/v1/openapi.json").json()
        for path in ("/api/v1/health", "/api/v1/system/status", "/api/v1/models", "/api/v1/scans", "/api/v1/scans/{scan_id}",
                     "/api/v1/scans/{scan_id}/events", "/api/v1/scans/{scan_id}/findings", "/api/v1/findings/{finding_id}",
                     "/api/v1/fixes/preview", "/api/v1/fixes/apply", "/api/v1/scans/{scan_id}/report", "/api/v1/settings"):
            self.assertIn(path, spec["paths"], path)
        for docs in ("/docs", "/redoc"):
            r = self.client.get(docs); self.assertNotIn("swagger", r.text.lower()); self.assertNotIn("cdn.jsdelivr", r.text.lower())

    def test_full_scan_flow_over_http(self):
        r = self.create(); self.assertEqual(r.json()["status"], "queued"); self.assertTrue(r.headers["location"].endswith(r.json()["scan_id"]))
        sid = r.json()["scan_id"]; done = self.wait(sid); self.assertEqual(done["status"], "completed")
        page = self.client.get(f"/api/v1/scans/{sid}/findings", params={"severity": ["HIGH", "CRITICAL"], "page_size": 5})
        self.assertEqual(page.status_code, 200); self.assertTrue(all(i["severity"] in ("HIGH", "CRITICAL") for i in page.json()["items"]))
        fid = page.json()["items"][0]["id"]; d = self.client.get(f"/api/v1/findings/{fid}"); self.assertEqual(d.status_code, 200); self.assertIn("context", d.json())
        for fmt, ctype in (("json", "application/json"), ("markdown", "text/markdown"), ("sarif", "application/sarif+json")):
            rep = self.client.get(f"/api/v1/scans/{sid}/report", params={"format": fmt}); self.assertEqual(rep.status_code, 200)
            self.assertTrue(rep.headers["content-type"].startswith(ctype)); self.assertIn("attachment", rep.headers["content-disposition"])
        self.assertEqual(self.client.get(f"/api/v1/scans/{sid}/report", params={"format": "pdf"}).status_code, 422)

    def test_sse_stream_over_http(self):
        sid = self.create().json()["scan_id"]; frames = []
        with self.client.stream("GET", f"/api/v1/scans/{sid}/events") as r:
            self.assertEqual(r.status_code, 200); self.assertTrue(r.headers["content-type"].startswith("text/event-stream"))
            for line in r.iter_lines():
                if line.startswith("event: "): frames.append(line[7:])
        self.assertEqual(frames[-1], "scan.completed"); self.assertIn("scan.started", frames)
        self.assertEqual(self.client.get("/api/v1/scans/sc_nope/events").status_code, 404)

    def test_fix_flow_over_http(self):
        sid = self.create(ai_enabled=True, model="qwen2.5-coder:3b").json()["scan_id"]; self.wait(sid)
        items = self.client.get(f"/api/v1/scans/{sid}/findings", params={"file": "vulnerable.py", "page_size": 200}).json()["items"]
        f = next(i for i in items if i["has_suggested_patch"])
        prev = self.client.post("/api/v1/fixes/preview", json={"scan_id": sid, "finding_id": f["id"]}, headers=self.auth); self.assertEqual(prev.status_code, 200, prev.text)
        plan = prev.json()["plan_id"]
        self.assertEqual(self.client.post("/api/v1/fixes/apply", json={"plan_id": plan}, headers=self.auth).json()["error"]["code"], "confirmation_required")
        ok = self.client.post("/api/v1/fixes/apply", json={"plan_id": plan, "confirm": True}, headers=self.auth)
        self.assertEqual((ok.status_code, ok.json()["applied"]), (200, True)); self.assertIn("literal_eval", (self.app / "vulnerable.py").read_text())

    def test_security_stack_is_active_in_front_of_the_real_app(self):
        body = {"target_path": str(self.app), "ai_enabled": False}
        self.assertEqual(self.client.post("/api/v1/scans", json=body).status_code, 401)                                   # no token
        self.assertEqual(self.client.post("/api/v1/scans", json=body, headers={"X-CodeGuard-Token": "forged"}).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/scans", content="a=1", headers={**self.auth, "content-type": "text/plain"}).status_code, 415)
        self.assertEqual(self.client.post("/api/v1/scans", json=body, headers={**self.auth, "Origin": "http://evil.com"}).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/health", headers={"Host": "attacker.example:8765"}).status_code, 421)
        pre = self.client.options("/api/v1/scans", headers={"Origin": DEV, "Access-Control-Request-Method": "POST",
                                                           "Access-Control-Request-Headers": "content-type,x-codeguard-token"})
        self.assertEqual((pre.status_code, pre.headers["access-control-allow-origin"]), (204, DEV))
        h = self.client.get("/api/v1/health").headers
        self.assertEqual((h["x-content-type-options"], h["x-frame-options"]), ("nosniff", "DENY")); self.assertTrue(h["x-request-id"])

    def test_errors_use_one_format_and_never_echo_input(self):
        secret = "SuperSecretPathOrCode123"
        r = self.client.post("/api/v1/scans", json={"target_path": secret, "mode": "bogus"}, headers=self.auth)
        self.assertEqual(r.status_code, 422); self.assertEqual(set(r.json()["error"]), {"code", "message", "details", "request_id"})
        self.assertNotIn(secret, r.text)
        for method, path, status, code in (("GET", "/api/v1/nope", 404, "route_not_found"), ("DELETE", "/api/v1/health", 405, "method_not_allowed"),
                                           ("GET", "/api/v1/scans/sc_missing", 404, "scan_not_found")):
            resp = self.client.request(method, path, headers=self.auth); self.assertEqual((resp.status_code, resp.json()["error"]["code"]), (status, code), path)
            self.assertEqual(resp.json()["error"]["request_id"], resp.headers["x-request-id"])

    def test_history_and_settings_endpoints(self):
        sid = self.create().json()["scan_id"]; self.wait(sid)
        self.assertEqual(self.client.get("/api/v1/scans").json()["total"], 1)
        s = self.client.patch("/api/v1/settings", json={"num_ctx": 8192}, headers=self.auth); self.assertEqual((s.status_code, s.json()["num_ctx"]), (200, 8192))
        self.assertEqual(self.client.patch("/api/v1/settings", json={"ollama_host": "http://evil:1"}, headers=self.auth).json()["error"]["code"], "unsupported_setting")
        self.assertEqual(self.client.delete(f"/api/v1/scans/{sid}", headers=self.auth).status_code, 204)
        self.assertEqual(self.client.delete("/api/v1/scans", headers=self.auth).json(), {"deleted": 0})
        self.assertEqual(self.client.delete(f"/api/v1/scans/{sid}").status_code, 401)                                    # token required

    def test_landing_page_without_a_frontend_and_json_404_for_api_paths(self):
        r = self.client.get("/"); self.assertEqual(r.status_code, 200); self.assertIn("CodeGuard local API", r.text)
        missing = self.client.get("/api/v1/definitely-not-here")
        self.assertEqual(missing.status_code, 404); self.assertEqual(missing.headers["content-type"].split(";")[0], "application/json")

    def test_static_frontend_spa_fallback_traversal_and_symlinks(self):
        from fastapi.testclient import TestClient
        from codeguard.api.app import create_app
        from codeguard.api.services import Services
        from codeguard.api.settings import ApiSettings
        dist = self.real / "dist"; (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text("<html>APP-SHELL</html>"); (dist / "assets" / "a-1.js").write_text("console.log(1)")
        secret = self.real / "secret.txt"; secret.write_text("TOP SECRET"); (dist / "leak").symlink_to(secret)
        settings = ApiSettings(allow_roots=(self.projects,), data_dir=self.real / "data3", dev_origins=(DEV,))
        application = create_app(settings, services=Services(settings, base_config=self.svc.base_config), frontend_dir=dist)
        with TestClient(application, base_url=BASE) as c:
            shell = c.get("/"); self.assertEqual(shell.status_code, 200); self.assertIn("APP-SHELL", shell.text)
            self.assertEqual(shell.headers["cache-control"], "no-cache")
            asset = c.get("/assets/a-1.js"); self.assertEqual(asset.text, "console.log(1)"); self.assertIn("immutable", asset.headers["cache-control"])
            self.assertIn("APP-SHELL", c.get("/dashboard/scans/123").text)                      # SPA client-side routes fall back to index.html
            for evil in ("/leak", "/%2e%2e/secret.txt", "/assets/%2e%2e/%2e%2e/secret.txt", "/..%2fsecret.txt"):
                body = c.get(evil).text
                self.assertNotIn("TOP SECRET", body, evil)                                      # never the file outside / behind a symlink
            api_404 = c.get("/api/v1/nope"); self.assertEqual(api_404.status_code, 404); self.assertNotIn("APP-SHELL", api_404.text)
            self.assertIn("default-src 'self'", shell.headers["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
