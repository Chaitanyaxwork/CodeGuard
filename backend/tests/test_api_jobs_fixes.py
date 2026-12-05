import hashlib
import io
import json
import logging
import os
import sqlite3
import stat
import threading
import time
import unittest
from pathlib import Path

from codeguard.api.contract import CONTRACT_KEYS
from codeguard.api.errors import ApiError
from codeguard.api.services import ScanService
from codeguard.api.sse import EventLog, format_comment, format_sse

from .api_helpers import ApiTestCase, wait_terminal


def parse_frames(raw: bytes):
    frames = []
    for block in raw.decode().split("\n\n"):
        if not block.strip():
            continue
        if block.startswith(":"):
            frames.append(("comment", None, block)); continue
        f = dict(line.split(": ", 1) for line in block.split("\n"))
        frames.append((int(f["id"]), f["event"], json.loads(f["data"])))
    return frames


class SseFormatTests(unittest.TestCase):
    def test_wire_format_and_comments(self):
        e = {"seq": 7, "type": "scan.completed", "scan_id": "sc_1", "timestamp": "t", "stage": "completed", "data": {"a": "line\nbreak ✓"}}
        raw = format_sse(e)
        self.assertTrue(raw.endswith(b"\n\n")); self.assertEqual(raw.count(b"\n"), 4)           # newlines inside data are JSON-escaped
        self.assertEqual(parse_frames(raw)[0], (7, "scan.completed", e)); self.assertEqual(format_comment("hi\nthere"), b": hi there\n\n")

    def test_event_log_bounds_replay_and_drops_progress_first(self):
        log = EventLog("sc_1", capacity=5)
        log.append("scan.started", "initializing")
        for i in range(30): log.append("scan.static_progress", "scanning", {"i": i})
        log.append("scan.completed", "completed")
        events, missed = log.after(0)
        self.assertTrue(missed); self.assertLessEqual(len(events), 5)
        self.assertEqual(events[-1]["type"], "scan.completed"); self.assertTrue(log.closed)
        self.assertEqual(log.after(log.last_seq), ([], False))
        self.assertIn("scan.started", [e["type"] for e in log.after(0)[0]])                       # lifecycle events are never dropped first
        self.assertEqual(log.wait_after(log.last_seq, 0.01), ([], False))                         # closed log never blocks


class ProgressAndEventsTests(ApiTestCase):
    delay = 0.25

    def test_progress_is_real_completed_work_never_invented(self):
        created = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})
        sid, seen = created["scan_id"], []
        while True:
            s = self.svc.scans.get(sid); seen.append(s)
            if s["status"] in ("completed", "failed", "cancelled"): break
            time.sleep(0.03)
        self.assertEqual(seen[-1]["status"], "completed", seen[-1]["errors"])
        for s in seen:
            p = s["progress"]
            if p["total_units"] == 0: self.assertIsNone(p["percent"])                      # unknown stays unknown
            elif s["status"] not in ("completed", "failed", "cancelled") and p["completed_units"] >= p["total_units"]:
                self.assertIsNone(p["percent"], "finalization must be indeterminate, not premature completion")
                self.assertEqual(p["completed_units"], s["files_scanned"])
                self.assertEqual(p["total_units"], s["files_discovered"])
            elif s["status"] != "completed":
                self.assertEqual(p["percent"], round(p["completed_units"] / p["total_units"] * 100, 1)); self.assertLessEqual(p["completed_units"], p["total_units"])
        pct = [s["progress"]["percent"] for s in seen if s["progress"]["percent"] is not None]
        self.assertEqual(pct, sorted(pct)); self.assertEqual(pct[-1], 100.0)
        mid = [s for s in seen if s["status"] != "completed" and s["progress"]["percent"] == 100.0]
        self.assertEqual(mid, [], "progress reached 100% before the scan completed")
        statuses = [s["status"] for s in seen]; order = ["queued", "initializing", "scanning", "analyzing", "generating_findings", "completed"]
        self.assertEqual(sorted(set(statuses), key=order.index), [x for x in order if x in statuses])   # states only move forward
        self.assertIn("analyzing", statuses)

    def test_sse_stream_replay_order_resume_and_termination(self):
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})["scan_id"]
        frames = parse_frames(b"".join(self.svc.scans.stream_events(sid, heartbeat=0.5)))
        events = [f for f in frames if f[0] != "comment"]
        ids = [e[0] for e in events]; self.assertEqual(ids, sorted(ids)); self.assertEqual(len(ids), len(set(ids)))
        types = [e[1] for e in events]
        self.assertEqual(types[-1], "scan.completed")
        for must in ("scan.stage", "scan.started", "scan.files_discovered", "scan.static_progress", "scan.ai_progress", "scan.findings_generated"):
            self.assertIn(must, types)
        self.assertLess(types.index("scan.started"), types.index("scan.files_discovered")); self.assertLess(types.index("scan.findings_generated"), len(types) - 1)
        self.assertTrue(all(e[1] == e[2]["type"] and e[2]["scan_id"] == sid for e in events))
        done = [e for e in events if e[1] == "scan.static_progress"]
        self.assertEqual([e[2]["data"]["files_completed"] for e in done], sorted(e[2]["data"]["files_completed"] for e in done))
        self.assertTrue(all(e[2]["data"]["files_completed"] <= e[2]["data"]["files_total"] for e in done))
        resumed = parse_frames(b"".join(self.svc.scans.stream_events(sid, last_event_id=ids[2])))
        self.assertEqual([f[0] for f in resumed], [i for i in ids if i > ids[2]])            # Last-Event-ID resumes exactly
        self.assertEqual(parse_frames(b"".join(self.svc.scans.stream_events(sid, last_event_id=ids[-1]))), [])

    def test_live_stream_with_heartbeats_while_the_scan_runs(self):
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})["scan_id"]
        t0 = time.time(); frames = parse_frames(b"".join(self.svc.scans.stream_events(sid, heartbeat=0.05)))
        self.assertEqual([f for f in frames if f[0] != "comment"][-1][1], "scan.completed")
        self.assertTrue(any(f[0] == "comment" for f in frames) or time.time() - t0 < 0.1, "no heartbeat during a long wait")

    def test_polling_fallback(self):
        sid, _ = self.scan(ai_enabled=False)
        p = self.svc.scans.poll_events(sid, 0)
        self.assertEqual(set(p), {"events", "last_seq", "status", "missed_events"}); self.assertEqual(p["status"], "completed")
        self.assertEqual(p["events"][-1]["type"], "scan.completed"); self.assertFalse(p["missed_events"])
        self.assertEqual(self.svc.scans.poll_events(sid, p["last_seq"])["events"], [])
        later = self.svc.scans.poll_events(sid, p["events"][2]["seq"])["events"]; self.assertEqual([e["seq"] for e in later], [e["seq"] for e in p["events"] if e["seq"] > p["events"][2]["seq"]])

    def test_history_scans_replay_a_terminal_event_after_restart(self):
        sid, _ = self.scan(); self.svc.stop(); svc2 = self.make_services(); self.addCleanup(svc2.stop)
        f = parse_frames(b"".join(svc2.scans.stream_events(sid)))
        self.assertEqual((len(f), f[0][1], f[0][2]["data"]["replayed_from_history"]), (1, "scan.completed", True))
        with self.assertRaises(ApiError) as cm: list(svc2.scans.stream_events("sc_nope"))
        self.assertEqual(cm.exception.status, 404)

    def test_cancellation_stops_at_a_safe_boundary(self):
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})["scan_id"]
        end = time.time() + 10
        while time.time() < end and not any(e["type"] == "scan.ai_progress" for e in self.svc.scans.poll_events(sid)["events"]): time.sleep(0.02)
        self.svc.scans.cancel(sid); s = wait_terminal(self.svc, sid)
        self.assertEqual(s["status"], "cancelled"); self.assertLess(s["files_scanned"], s["files_discovered"])
        self.assertEqual(self.svc.scans.poll_events(sid)["events"][-1]["type"], "scan.cancelled")
        with self.assertRaises(ApiError) as cm: self.svc.scans.cancel(sid)
        self.assertEqual((cm.exception.status, cm.exception.code), (409, "scan_already_finished"))
        self.assertEqual(self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, 1, 50))["total"], 0)

    def test_queued_scan_can_be_cancelled_and_running_scan_cannot_be_deleted(self):
        j = self.svc.jobs; j._stop.set(); [t.join(2) for t in j._threads]; j._stop.clear()
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": False})["scan_id"]
        with self.assertRaises(ApiError) as cm: self.svc.scans.delete(sid)
        self.assertEqual(cm.exception.code, "scan_running")
        self.assertEqual(self.svc.scans.cancel(sid)["status"], "cancelled")

    def test_shutdown_is_clean_and_bounded_with_a_scan_in_flight(self):
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})["scan_id"]
        time.sleep(0.4); t0 = time.time(); self.svc.stop()
        self.assertLess(time.time() - t0, 8.0)
        self.assertIn(self.svc.repo.get_scan(sid)["status"], ("cancelled", "completed"))
        self.assertEqual([t for t in self.svc.jobs._threads if t.is_alive()], [])

    def test_concurrent_requests_are_safe_while_a_scan_runs(self):
        sid = self.svc.scans.create({"target_path": str(self.app), "ai_enabled": True})["scan_id"]
        errors, results = [], []

        def hammer(n):
            try:
                for _ in range(15):
                    results.append(self.svc.scans.get(sid)["status"]); self.svc.scans.list(); self.svc.models.list(); self.svc.health()
                    self.svc.scans.poll_events(sid, 0); self.svc.app_settings.get()
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

        threads = [threading.Thread(target=hammer, args=(i,)) for i in range(8)]
        [t.start() for t in threads]; [t.join(60) for t in threads]
        self.assertEqual(errors, []); self.assertEqual(wait_terminal(self.svc, sid)["status"], "completed"); self.assertTrue(results)


class FixFlowTests(ApiTestCase):
    def ai_scan(self):
        sid, done = self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
        items = self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], "vulnerable.py", None, None, None, 1, 200))["items"]
        return sid, next(i for i in items if i["has_suggested_patch"])

    def test_preview_never_modifies_files_and_matches_the_contract(self):
        sid, f = self.ai_scan(); path = self.app / "vulnerable.py"; before = path.read_bytes()
        p = self.svc.fixes.preview(sid, f["id"])
        self.assertEqual(set(p), CONTRACT_KEYS["fix_preview"])
        self.assertEqual(p["validation"]["status"], "valid"); self.assertTrue(p["plan_id"].startswith("plan_")); self.assertTrue(p["expires_at"])
        self.assertEqual((p["original_code"], p["replacement_code"]), ("return eval(expr)", "return ast.literal_eval(expr)"))
        self.assertIn("-    return eval(expr)", p["unified_diff"]); self.assertIn("+    return ast.literal_eval(expr)", p["unified_diff"])
        self.assertEqual((p["expected_impact"]["lines_added"], p["expected_impact"]["lines_removed"]), (1, 1))
        self.assertEqual(path.read_bytes(), before); self.assertFalse((self.real / "backups").exists())       # nothing written
        self.assertEqual(self.svc.fixes.preview(sid, f["id"].split("~", 1)[1])["validation"]["status"], "valid")  # bare local id also accepted
        with self.assertRaises(ApiError) as cm: self.svc.fixes.preview("sc_other", f["id"])
        self.assertEqual(cm.exception.status, 422)

    def test_apply_requires_explicit_confirmation_then_applies_once_with_a_private_backup(self):
        sid, f = self.ai_scan(); path = self.app / "vulnerable.py"; before = path.read_bytes()
        plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]
        for bad in (None, False, "true", 1, "yes", {}, []):
            with self.assertRaises(ApiError, msg=repr(bad)) as cm: self.svc.fixes.apply(plan, bad)
            self.assertEqual((cm.exception.status, cm.exception.code), (422, "confirmation_required"))
        self.assertEqual(path.read_bytes(), before)                                  # unconfirmed requests changed nothing …
        r = self.svc.fixes.apply(plan, True)                                         # … and did not consume the plan
        self.assertEqual(set(r), CONTRACT_KEYS["fix_applied"]); self.assertTrue(r["applied"] and r["backup_created"] and not r["rolled_back"])
        self.assertIn("ast.literal_eval(expr)", path.read_text())
        bk = [p for p in (self.real / "backups").rglob("vulnerable.py")]; self.assertEqual(len(bk), 1)
        self.assertEqual(bk[0].read_bytes(), before); self.assertEqual(oct(stat.S_IMODE(bk[0].stat().st_mode)), "0o600")
        self.assertEqual(oct(stat.S_IMODE(bk[0].parent.stat().st_mode)), "0o700")
        with self.assertRaises(ApiError) as cm: self.svc.fixes.apply(plan, True)    # single use
        self.assertEqual((cm.exception.status, cm.exception.code), (404, "plan_not_found"))

    def test_stale_plans_are_rejected_and_the_newer_content_survives(self):
        sid, f = self.ai_scan(); path = self.app / "vulnerable.py"
        plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]
        edited = path.read_text() + "# edited after preview\n"; path.write_text(edited)
        with self.assertRaises(ApiError) as cm: self.svc.fixes.apply(plan, True)
        self.assertEqual((cm.exception.status, cm.exception.code), (409, "stale_plan")); self.assertEqual(path.read_text(), edited)
        self.assertFalse((self.real / "backups").exists())
        path.write_text(path.read_text().replace("return eval(expr)", "return int(expr)"))        # code the patch targets is gone
        p = self.svc.fixes.preview(sid, f["id"])
        self.assertEqual((p["validation"]["status"], p["plan_id"], p["unified_diff"]), ("stale", None, "")); self.assertIn("not found exactly once", p["validation"]["reason"])

    def test_plan_identity_and_expiry_and_concurrent_double_apply(self):
        sid, f = self.ai_scan()
        with self.assertRaises(ApiError) as cm: self.svc.fixes.apply("plan_nonexistent", True)
        self.assertEqual(cm.exception.status, 404)
        plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]; self.svc.fixes._plans[plan].expires = time.time() - 1      # noqa: SLF001
        with self.assertRaises(ApiError) as cm: self.svc.fixes.apply(plan, True)
        self.assertEqual(cm.exception.code, "plan_not_found")
        plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]; outcomes = []
        def go():
            try: outcomes.append(("ok", self.svc.fixes.apply(plan, True)["applied"]))
            except ApiError as e: outcomes.append(("err", e.code))
        ts = [threading.Thread(target=go) for _ in range(6)]; [t.start() for t in ts]; [t.join(20) for t in ts]
        self.assertEqual(sorted(o[0] for o in outcomes), ["err"] * 5 + ["ok"])                      # exactly one apply wins

    def test_non_fixable_findings_and_history_only_scans(self):
        sid, f = self.ai_scan()
        other = next(i for i in self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], "vulnerable.c", None, None, None, 1, 5))["items"])
        with self.assertRaises(ApiError) as cm: self.svc.fixes.preview(sid, other["id"])
        self.assertEqual((cm.exception.status, cm.exception.code), (422, "no_suggested_patch"))
        with self.assertRaises(ApiError) as cm: self.svc.fixes.preview(sid, f"{sid}~CG-NOPE")
        self.assertEqual(cm.exception.status, 404)
        self.svc.stop(); svc2 = self.make_services(); self.addCleanup(svc2.stop)
        with self.assertRaises(ApiError) as cm: svc2.fixes.preview(sid, f["id"])
        self.assertEqual((cm.exception.status, cm.exception.code), (409, "scan_not_in_memory"))     # patch bodies were never persisted

    def test_authorization_is_rechecked_at_preview_and_apply(self):
        sid, f = self.ai_scan(); plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]
        elsewhere = self.real / "elsewhere"; elsewhere.mkdir(); self.svc.settings.allow_roots = (elsewhere,)
        for call in (lambda: self.svc.fixes.preview(sid, f["id"]), lambda: self.svc.fixes.apply(plan, True)):
            with self.assertRaises(ApiError) as cm: call()
            self.assertEqual((cm.exception.status, cm.exception.code), (403, "target_not_authorized"))
        self.assertIn("return eval(expr)", (self.app / "vulnerable.py").read_text())

    def test_swapped_directory_between_preview_and_apply_is_rejected(self):
        sid, f = self.ai_scan(); plan = self.svc.fixes.preview(sid, f["id"])["plan_id"]
        import shutil
        moved = self.projects / "app_moved"; self.app.rename(moved); shutil.copytree(moved, self.app)        # identical content, new directory
        with self.assertRaises(ApiError) as cm: self.svc.fixes.apply(plan, True)
        self.assertEqual(cm.exception.status, 409); self.assertIn("return eval(expr)", (self.app / "vulnerable.py").read_text())


class PrivacyOfStoredDataTests(ApiTestCase):
    def test_database_holds_no_source_files_no_patch_bodies_and_no_secrets_and_is_private(self):
        self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
        raw = (self.real / "data" / "codeguard.db").read_bytes()
        self.assertNotIn(b"SuperSecret123", raw)                                      # secrets are redacted before storage
        self.assertNotIn(b"return ast.literal_eval(expr)", raw)                       # suggested-patch bodies are never persisted
        self.assertNotIn(b"only parses literals", raw)                                # … nor their explanations
        con = sqlite3.connect(str(self.real / "data" / "codeguard.db"))
        stored = [json.loads(v)["fix"] for (v,) in con.execute("SELECT data FROM findings")]
        self.assertTrue(stored and all(f is None for f in stored))                    # no finding keeps a fix object
        self.assertTrue(any(h for (h,) in con.execute("SELECT has_patch FROM findings")))   # only the boolean flag is kept
        con.close()
        self.assertNotIn(b"return sum(v for v in values if v is not None)", raw)      # unflagged source lines are never stored
        self.assertNotIn(b"def checksum(blob)", raw)
        self.assertEqual(oct(stat.S_IMODE((self.real / "data").stat().st_mode)), "0o700")
        self.assertEqual(oct(stat.S_IMODE((self.real / "data" / "codeguard.db").stat().st_mode)), "0o600")
        self.assertTrue(raw.count(b"return eval(expr)") <= 3)                          # only the small flagged excerpt (redacted, <=12 lines)

    def test_application_logs_never_contain_source_or_secrets(self):
        buf = io.StringIO(); h = logging.StreamHandler(buf); h.setLevel(logging.DEBUG)
        lg = logging.getLogger("codeguard"); old = lg.level; lg.addHandler(h); lg.setLevel(logging.DEBUG)
        try:
            self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
            with self.assertRaises(ApiError): self.svc.scans.create({"target_path": str(self.app), "ai_enabled": "maybe"})
        finally:
            lg.removeHandler(h); lg.setLevel(old)
        text = buf.getvalue()
        self.assertIn("scan queued", text); self.assertIn("scan finished", text)
        for forbidden in ("SuperSecret123", "return eval", "os.system", str(self.app)):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
