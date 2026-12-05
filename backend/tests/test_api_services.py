import json
import os
import time
import unittest
from pathlib import Path

from codeguard.api.contract import CONTRACT_KEYS, SCAN_STATES
from codeguard.api.errors import ApiError
from codeguard.api.services import ScanService

from .api_helpers import ApiTestCase, wait_terminal
from .fake_ollama import free_closed_port_url


def keys(d):
    return set(d)


class LifecycleTests(ApiTestCase):
    def test_full_static_scan_lifecycle_and_contract_shapes(self):
        created = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": False})
        self.assertEqual(keys(created), CONTRACT_KEYS["scan_created"])
        self.assertEqual((created["status"], created["message"]), ("queued", "Scan successfully queued"))
        self.assertTrue(created["scan_id"].startswith("sc_"))
        done = wait_terminal(self.svc, created["scan_id"])
        self.assertEqual(keys(done), CONTRACT_KEYS["scan"])
        self.assertEqual(done["status"], "completed"); self.assertIn(done["status"], SCAN_STATES)
        self.assertEqual(done["progress"], {"percent": 100.0, "completed_units": 6, "total_units": 6, "unit": "files"})
        self.assertEqual((done["files_discovered"], done["files_scanned"]), (6, 6))
        self.assertGreater(done["findings_count"], 15)
        self.assertEqual(sum(done["severity_counts"].values()), done["findings_count"])
        self.assertTrue(done["started_at"] and done["completed_at"] and done["errors"] == [])
        self.assertFalse(done["ai_enabled"])

    def test_findings_filters_pagination_and_schema(self):
        sid, done = self.scan()
        page = self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, 1, 5))
        self.assertEqual(keys(page), CONTRACT_KEYS["finding_page"])
        self.assertEqual((len(page["items"]), page["page"], page["page_size"]), (5, 1, 5))
        self.assertEqual(page["total"], done["findings_count"]); self.assertEqual(page["pages"], -(-page["total"] // 5))
        f = page["items"][0]
        self.assertEqual(keys(f), CONTRACT_KEYS["finding"])
        self.assertEqual((f["source"], f["confidence_kind"], f["suggested_patch"]), ("static", "rule_estimate", None))
        self.assertIn(f["evidence_type"], ("static_pattern", "static_dataflow")); self.assertEqual(f["category"], "Security")
        self.assertTrue(f["id"].startswith(sid + "~")); self.assertNotIn("SuperSecret123", json.dumps(page))
        q = lambda **kw: self.svc.scans.findings(sid, ScanService.parse_filters(**{**dict(severity=[], category=[], source=[], file=None,
            min_confidence=None, max_confidence=None, search=None, page=1, page_size=200), **kw}))
        hi = q(severity=["high", "CRITICAL"]); self.assertTrue(hi["total"] and all(i["severity"] in ("HIGH", "CRITICAL") for i in hi["items"]))
        sec = q(category=["Security"]); self.assertTrue(all(i["category_id"] == "security" for i in sec["items"]))
        self.assertEqual(q(category=["edge case"])["total"], q(category=["edge_case"])["total"])
        only_c = q(file="vulnerable.c"); self.assertTrue(only_c["total"] and all(i["file_path"] == "vulnerable.c" for i in only_c["items"]))
        self.assertTrue(all(i["language"] == "c" for i in only_c["items"]))
        self.assertEqual(q(source=["ai"])["total"], 0)
        conf = q(min_confidence=0.8); self.assertTrue(all(i["confidence"] >= 0.8 for i in conf["items"]))
        s = q(search="gets"); self.assertTrue(s["total"] >= 1 and all("gets" in (i["title"] + i["explanation"] + i["file_path"] + str(i["rule_id"])).lower() for i in s["items"]))
        pct = q(search="%")                               # LIKE wildcards are literal: only text that really contains '%'
        self.assertTrue(all("%" in (i["title"] + i["explanation"] + i["file_path"] + str(i["rule_id"])) for i in pct["items"]))
        self.assertLess(pct["total"], q()["total"])
        self.assertEqual(q(search="PY-SEC-E_AL")["total"], 0)      # '_' must not match 'V' in PY-SEC-EVAL
        self.assertGreater(q(search="PY-SEC-EVAL")["total"], 0)
        pages = [q(page_size=7, page=p) for p in range(1, 6)]
        self.assertEqual([i["id"] for p in pages for i in p["items"]], [i["id"] for i in q(page_size=200)["items"]][:35])

    def test_filter_validation_errors(self):
        bad = [dict(severity=["LOUD"]), dict(category=["vibes"]), dict(source=["cloud"]), dict(min_confidence=2.0), dict(page=0),
               dict(page_size=0), dict(page_size=201), dict(search="x" * 201)]
        for kw in bad:
            with self.assertRaises(ApiError, msg=kw) as cm:
                ScanService.parse_filters(**{**dict(severity=[], category=[], source=[], file=None, min_confidence=None,
                                                    max_confidence=None, search=None, page=1, page_size=50), **kw})
            self.assertEqual((cm.exception.status, cm.exception.code), (422, "validation_error"))

    def test_finding_detail_with_live_context_and_staleness(self):
        sid, _ = self.scan()
        page = self.svc.scans.findings(sid, ScanService.parse_filters(["CRITICAL", "HIGH"], [], [], "vulnerable.py", None, None, None, 1, 50))
        item = next(i for i in page["items"] if i["rule_id"] == "PY-SEC-EVAL")
        d = self.svc.scans.finding(item["id"])
        self.assertEqual(keys(d), CONTRACT_KEYS["finding_detail"])
        ctx = d["context"]; self.assertEqual(ctx["source"], "live_file"); self.assertFalse(ctx["stale"])
        self.assertIn("return eval(expr)", [l["text"].strip() for l in ctx["lines"]])
        self.assertEqual([l["number"] for l in ctx["lines"]][0], ctx["start_line"])
        self.assertNotIn("SuperSecret123", json.dumps(ctx))                      # live context is redacted too
        (self.app / "vulnerable.py").write_text((self.app / "vulnerable.py").read_text() + "# changed\n")
        stale = self.svc.scans.finding(item["id"])["context"]
        self.assertEqual((stale["source"], stale["stale"]), ("stored_excerpt", True)); self.assertIn("changed since", stale["note"])

    def test_unknown_and_malformed_ids(self):
        for bad in ("nope", "sc_x~", "~CG-1", "x" * 300):
            with self.assertRaises(ApiError) as cm: self.svc.scans.finding(bad)
            self.assertEqual(cm.exception.status, 422)
        with self.assertRaises(ApiError) as cm: self.svc.scans.finding("sc_missing~CG-1")
        self.assertEqual((cm.exception.status, cm.exception.code), (404, "finding_not_found"))
        with self.assertRaises(ApiError) as cm: self.svc.scans.get("sc_missing")
        self.assertEqual(cm.exception.code, "scan_not_found")

    def test_reports_in_all_formats_are_redacted_downloadable_and_match(self):
        sid, done = self.scan()
        j, ct, name = self.svc.reports.render(sid, "json"); self.assertEqual((ct, name), ("application/json", f"codeguard-{sid}.json"))
        self.assertEqual(json.loads(j)["summary"]["total_findings"], done["findings_count"])
        m, ct, name = self.svc.reports.render(sid, "markdown"); self.assertTrue(ct.startswith("text/markdown") and name.endswith(".md"))
        s, ct, name = self.svc.reports.render(sid, "sarif"); self.assertEqual(ct, "application/sarif+json")
        self.assertEqual(json.loads(s)["version"], "2.1.0")
        for body in (j, m, s):
            self.assertNotIn(b"SuperSecret123", body); self.assertNotIn(str(self.app).encode(), body)
        with self.assertRaises(ApiError) as cm: self.svc.reports.render(sid, "pdf")
        self.assertEqual(cm.exception.status, 422)

    def test_history_survives_restart_and_reports_rebuild_from_storage(self):
        sid, done = self.scan()
        before = json.loads(self.svc.reports.render(sid, "json")[0])
        self.svc.stop()
        svc2 = self.make_services(); self.addCleanup(svc2.stop)
        again = svc2.scans.get(sid); self.assertEqual((again["status"], again["findings_count"]), ("completed", done["findings_count"]))
        after = json.loads(svc2.reports.render(sid, "json")[0])
        self.assertEqual(after["summary"], before["summary"]); self.assertEqual(len(after["findings"]), len(before["findings"]))
        self.assertEqual([f["id"] for f in after["findings"]], [f["id"] for f in before["findings"]])
        self.assertEqual(svc2.scans.list()["total"], 1)
        det = svc2.scans.finding(svc2.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, 1, 1))["items"][0]["id"])
        self.assertEqual(det["context"]["source"], "live_file")                 # live context still works after a restart

    def test_interrupted_scans_are_marked_failed_on_startup(self):
        self.svc.repo.create_scan({"id": "sc_ghost", "status": "scanning", "mode": "full", "target_path": "/x",
                                   "created_at": "2026-01-01T00:00:00Z"})
        self.svc.stop(); svc2 = self.make_services(); self.addCleanup(svc2.stop)
        g = svc2.scans.get("sc_ghost"); self.assertEqual(g["status"], "failed"); self.assertIn("Interrupted", g["errors"][0])

    def test_delete_and_clear_history(self):
        a, _ = self.scan(); b, _ = self.scan(exclude_patterns=["*.c"])
        self.assertEqual(self.svc.scans.list()["total"], 2)
        self.svc.scans.delete(a)
        with self.assertRaises(ApiError) as cm: self.svc.scans.get(a)
        self.assertEqual(cm.exception.status, 404)
        with self.assertRaises(ApiError): self.svc.scans.finding(f"{a}~anything")
        self.assertEqual(self.svc.scans.clear_history(), {"deleted": 1}); self.assertEqual(self.svc.scans.list()["total"], 0)
        with self.assertRaises(ApiError) as cm: self.svc.scans.delete("sc_missing")
        self.assertEqual(cm.exception.status, 404)

    def test_exclude_patterns_and_scan_listing_order(self):
        a, da = self.scan(); b, db_ = self.scan(exclude_patterns=["*.c", "*.java"])
        self.assertLess(db_["files_discovered"], da["files_discovered"]); self.assertEqual(db_["exclude_patterns"], ["*.c", "*.java"])
        lst = self.svc.scans.list(limit=1)
        self.assertEqual((lst["total"], len(lst["items"]), lst["items"][0]["scan_id"]), (2, 1, b))
        self.assertEqual(keys(lst), CONTRACT_KEYS["scan_list"])
        self.assertEqual(self.svc.scans.list(limit=1, offset=1)["items"][0]["scan_id"], a)


class ValidationAndAuthorizationTests(ApiTestCase):
    def err(self, payload, status, code=None):
        with self.assertRaises(ApiError) as cm: self.svc.scans.create(payload)
        self.assertEqual(cm.exception.status, status, (cm.exception.code, cm.exception.message))
        if code: self.assertEqual(cm.exception.code, code)
        return cm.exception

    def test_request_validation(self):
        t = str(self.app)
        for p in ("not a dict", {}, {"target_path": ""}, {"target_path": 5}, {"target_path": "a\x00b"}, {"target_path": "x" * 5000},
                  {"target_path": t, "mode": "everything"}, {"target_path": t, "ai_enabled": "yes"}, {"target_path": t, "model": "../../etc"},
                  {"target_path": t, "model": "a b"}, {"target_path": t, "exclude_patterns": "*.py"}, {"target_path": t, "exclude_patterns": [1]},
                  {"target_path": t, "exclude_patterns": [""]}, {"target_path": t, "exclude_patterns": ["x"] * 51},
                  {"target_path": t, "surprise": 1}, {"target_path": "relative/path"}):
            e = self.err(p, 422, "validation_error"); self.assertIn("error", e.body("r1"))
        self.assertEqual(self.err({"target_path": t, "mode": "x"}, 422).body("rid")["error"]["request_id"], "rid")

    def test_path_authorization_and_symlinks(self):
        self.err({"target_path": str(self.real / "elsewhere")}, 404, "target_not_found")
        outside = self.real / "outside"; outside.mkdir(); (outside / "a.py").write_text("x = 1\n")
        self.err({"target_path": str(outside)}, 403, "target_not_authorized")
        self.err({"target_path": "/"}, 403, "target_not_authorized"); self.err({"target_path": str(Path("/etc").resolve())}, 403, "target_not_authorized")
        (self.projects / "lnk").symlink_to(outside, target_is_directory=True)
        self.err({"target_path": str(self.projects / "lnk")}, 422, "symlink_not_allowed")
        self.err({"target_path": str(self.projects / "lnk" / "a.py")}, 422, "symlink_not_allowed")   # the reported parent-symlink attack
        self.err({"target_path": str(self.projects / ".." / "outside")}, 403, "target_not_authorized")  # '..' cannot escape the roots
        sid = self.svc.scans.create({"target_path": str(self.app / "safe.py"), "ai_enabled": False})["scan_id"]   # single file is fine
        self.assertEqual(wait_terminal(self.svc, sid)["files_discovered"], 1)

    def test_git_modes_require_a_repository_inside_the_roots(self):
        self.err({"target_path": str(self.app), "mode": "git_diff", "ai_enabled": False}, 422, "not_a_git_repository")
        self.err({"target_path": str(self.app), "mode": "git_staged", "ai_enabled": False}, 422, "not_a_git_repository")

    def test_ai_requests_fail_early_and_loudly_never_silently_degrade(self):
        e = self.err({"target_path": str(self.app), "ai_enabled": True, "model": "ghost:1b"}, 422, "model_not_installed")
        self.assertIn("never downloads", e.message); self.assertTrue(e.details["setup_instructions"])
        self.srv.__exit__(None, None, None)
        e = self.err({"target_path": str(self.app), "ai_enabled": True}, 422, "ai_unavailable")
        self.assertIn("never switches to a cloud", e.message)
        self.assertEqual(self.svc.scans.list()["total"], 0)           # nothing was queued

    def test_duplicate_active_scans_conflict_and_queue_limit(self):
        j = self.svc.jobs
        j._stop.set()                                                  # freeze workers so scans stay queued
        for t in j._threads: t.join(2)
        j._stop.clear()
        first = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": False})
        e = self.err({"target_path": str(self.app), "ai_enabled": False}, 409, "scan_already_running")
        self.assertEqual(e.details["scan_id"], first["scan_id"])
        other = self.projects / "other"; other.mkdir(); (other / "a.py").write_text("x = 1\n")
        j._queue = __import__("queue").Queue(maxsize=1); j._queue.put(object())
        self.err({"target_path": str(other), "ai_enabled": False}, 429, "queue_full")
        self.assertEqual(self.svc.scans.list()["total"], 1)           # the rejected scan left no history row behind


class AiScanTests(ApiTestCase):
    def test_scan_with_local_model_merges_static_and_ai_and_labels_sources(self):
        sid, done = self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
        self.assertTrue(done["ai_enabled"] and done["model"] == "qwen2.5-coder:3b" and done["provider"] == "ollama")
        items = self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, 1, 200))["items"]
        ai = [i for i in items if i["source"] == "ai"]
        self.assertTrue(ai); self.assertTrue(all(i["confidence_kind"] == "model_self_report" and i["evidence_type"] == "ai_assessment" for i in ai))
        self.assertTrue(all("unverified" in i["assessment"] for i in ai))
        eval_f = [i for i in items if i["file_path"] == "vulnerable.py" and i["start_line"] == 31 and i["category_id"] == "security"]
        self.assertEqual(len(eval_f), 1); self.assertTrue(eval_f[0]["has_suggested_patch"])     # merged; AI patch carried over
        self.assertIsNone(eval_f[0]["suggested_patch"])                                         # list view never includes patch bodies

    def test_models_and_system_status_and_health_and_session(self):
        m = self.svc.models.list()
        self.assertEqual(keys(m), CONTRACT_KEYS["models"]); self.assertTrue(m["provider_available"])
        self.assertEqual(keys(m["models"][0]), CONTRACT_KEYS["model"])
        sel = [x for x in m["models"] if x["selected"]]; self.assertEqual((len(sel), sel[0]["id"], sel[0]["available"]), (1, "qwen2.5-coder:3b", True))
        s = self.svc.system.status()
        self.assertEqual(keys(s), CONTRACT_KEYS["system_status"]); self.assertTrue(s["ollama"]["service_running"])
        self.assertEqual(s["runtime"]["provider"], "ollama"); self.assertIn("descriptor-anchored", s["filesystem_safety"])
        hw = s["hardware"]; self.assertEqual(hw["cpu_count"], os.cpu_count()); self.assertIn(hw["gpu_detection"], ("nvidia-smi", "not_detected"))
        if hw["gpu_detection"] == "not_detected": self.assertEqual(hw["gpus"], [])     # nothing invented
        h = self.svc.health(); self.assertEqual(keys(h), CONTRACT_KEYS["health"]); self.assertEqual((h["status"], h["ready"], h["api"]), ("ok", True, "v1"))
        t = self.svc.bootstrap_session(); self.assertEqual(keys(t), CONTRACT_KEYS["session"]); self.assertTrue(self.svc.tokens.verify(t["token"]))
        self.srv.__exit__(None, None, None)
        m2 = self.svc.models.list(); self.assertFalse(m2["provider_available"]); self.assertTrue(m2["setup_instructions"])
        self.assertEqual([(x["id"], x["available"]) for x in m2["models"]], [("qwen2.5-coder:3b", False)])   # never pretends it exists
        self.assertFalse(self.svc.system.status()["ollama"]["service_running"])


class SettingsTests(ApiTestCase):
    def test_get_update_and_supported_keys_only(self):
        s = self.svc.app_settings.get(); self.assertEqual(keys(s), CONTRACT_KEYS["settings"])
        self.assertFalse(s["telemetry"]); self.assertEqual(s["allowed_roots"], [str(self.projects)])
        u = self.svc.app_settings.update({"num_ctx": 8192, "exclude_patterns": ["*.md"], "ai_enabled_default": False, "history_limit": 5})
        self.assertEqual((u["num_ctx"], u["exclude_patterns"], u["ai_enabled_default"], u["history_limit"]), (8192, ["*.md"], False, 5))
        self.svc.stop(); svc2 = self.make_services(); self.addCleanup(svc2.stop)
        self.assertEqual(svc2.app_settings.get()["num_ctx"], 8192)                       # persisted
        cid = svc2.scans.create({"target_path": str(self.app)})                           # ai default now False
        self.assertFalse(wait_terminal(svc2, cid["scan_id"])["ai_enabled"])
        for bad in ({"ollama_host": "http://evil:1"}, {"allow_roots": ["/"]}, {"host": "0.0.0.0"}, {"backup_dir": "/tmp"}, {"cors_origins": ["*"]}):
            with self.assertRaises(ApiError) as cm: svc2.app_settings.update(bad)
            self.assertEqual((cm.exception.status, cm.exception.code), (422, "unsupported_setting"))
        for bad in ({"num_ctx": 5}, {"num_ctx": "big"}, {"num_ctx": True}, {"model": "x y"}, {"exclude_patterns": "no"}, {"history_limit": 0}, {}, []):
            with self.assertRaises(ApiError) as cm: svc2.app_settings.update(bad)
            self.assertEqual(cm.exception.status, 422)
        self.assertEqual(svc2.app_settings.get()["num_ctx"], 8192)                       # failed updates changed nothing

    def test_history_limit_prunes_old_scans(self):
        for _ in range(3): self.scan()
        self.svc.app_settings.update({"history_limit": 1}); self.assertEqual(self.svc.scans.list()["total"], 1)


if __name__ == "__main__":
    unittest.main()
