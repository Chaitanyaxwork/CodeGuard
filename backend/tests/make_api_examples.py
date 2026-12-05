"""Regenerate docs/api-examples/*.json from REAL service output:  python -m tests.make_api_examples

Values that depend on the machine running the generator (paths, CPU, memory, tokens, timestamps) are replaced by
fixed illustrative values so the examples are stable and leak nothing about the machine.
"""
import json
import re
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

from codeguard.api.errors import ApiError
from codeguard.api.services import ScanService

from .api_helpers import ApiTestCase, wait_terminal

OUT = Path(__file__).resolve().parents[1] / "docs" / "api-examples"
FAKE_ROOT = "/Users/user/projects"


class _Gen(ApiTestCase):
    def runTest(self):
        pass

    def generate(self):
        out = {}
        sid, done = self.scan(ai_enabled=True, model="qwen2.5-coder:3b")
        page = self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], "vulnerable.py", None, None, None, 1, 200))
        fix_item = next(i for i in page["items"] if i["has_suggested_patch"])
        other = next(i for i in page["items"] if i["rule_id"] == "PY-SEC-HARDCODED-CREDENTIAL")
        prev = self.svc.fixes.preview(sid, fix_item["id"])
        detail = self.svc.scans.finding(other["id"])
        out["health"] = self.svc.health()
        out["session_bootstrap"] = {**self.svc.bootstrap_session(), "token": "<per-launch token, ~43 URL-safe characters>", "expires_at": "2026-01-01T12:30:00Z"}
        st = self.svc.system.status()
        st["hardware"] = {"cpu_count": 8, "cpu_model": "Example CPU @ 3.00GHz", "memory_total_bytes": 17179869184,
                          "memory_available_bytes": 9663676416, "gpus": [], "gpu_detection": "not_detected"}
        st["os"] = {"system": "Darwin", "release": "23.0.0", "machine": "arm64"}; st["python_version"] = "3.12.3"
        out["system_status"] = st
        out["models"] = self.svc.models.list()
        out["scan_created"] = {"scan_id": "sc_0123456789abcdef", "status": "queued", "message": "Scan successfully queued"}
        out["scan_completed"] = done
        out["scan_list"] = self.svc.scans.list(limit=10)
        out["findings_page"] = {**page, "items": page["items"][:2], "total": page["total"], "page_size": 2, "pages": -(-page["total"] // 2)}
        out["finding_detail"] = detail
        out["fix_preview"] = prev
        out["fix_applied"] = self.svc.fixes.apply(prev["plan_id"], True)
        out["settings"] = self.svc.app_settings.get()
        out["history_cleared"] = {"deleted": 1}
        out["events_poll"] = self.svc.scans.poll_events(sid, 0)
        out["events_poll"]["events"] = [e for e in out["events_poll"]["events"] if e["type"] in ("scan.started", "scan.files_discovered", "scan.static_progress", "scan.ai_progress", "scan.findings_generated", "scan.completed")][:6]
        for name, call in (("error_validation", lambda: self.svc.scans.create({"target_path": "/x", "mode": "everything"})),
                           ("error_not_authorized", lambda: self.svc.scans.create({"target_path": "/etc"})),
                           ("error_model_not_installed", lambda: self.svc.scans.create({"target_path": str(self.app), "model": "ghost:1b"})),
                           ("error_confirmation_required", lambda: self.svc.fixes.apply("plan_x", None))):
            try:
                call()
            except ApiError as e:
                out[name] = e.body("3f9c2a7e1b4d5a60")
        out["error_invalid_token"] = ApiError(401, "invalid_token", "A valid API token is required for this request. Obtain one with POST /api/v1/session/bootstrap and send it in the X-CodeGuard-Token header.").body("3f9c2a7e1b4d5a60")
        out["error_host_not_allowed"] = ApiError(421, "host_not_allowed", "The Host header is not allowed. This API only answers requests addressed to its own loopback address.").body("3f9c2a7e1b4d5a60")
        out["error_origin_not_allowed"] = ApiError(403, "origin_not_allowed", "This origin is not allowed to use the API.").body("3f9c2a7e1b4d5a60")
        text = json.dumps(out)
        for real in {str(self.app), str(self.projects), str(self.real)}:
            text = text.replace(real, FAKE_ROOT + "/example" if real == str(self.app) else FAKE_ROOT if real == str(self.projects) else "/Users/user")
        text = re.sub(r"\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ\b", "2026-01-01T12:00:00Z", text)
        text = re.sub(r"sc_[0-9a-f]{16}", "sc_0123456789abcdef", text)
        text = re.sub(r"plan_[A-Za-z0-9_-]{20,}", "plan_Xk3Qm9TnR2vL8wYb", text)
        text = re.sub(r"[0-9a-f]{64}", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", text)
        return json.loads(text)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    gen = _Gen(); gen.setUp()
    try:
        examples = gen.generate()
    finally:
        gen.doCleanups()
    for name, data in examples.items():
        (OUT / f"{name}.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sse = "".join(f"id: {e['seq']}\nevent: {e['type']}\ndata: {json.dumps(e, separators=(',', ':'))}\n\n" for e in examples["events_poll"]["events"])
    (OUT / "sse_stream.txt").write_text(sse + ": keep-alive\n\n", encoding="utf-8")
    print(f"wrote {len(examples)} JSON examples + sse_stream.txt to {OUT}")


if __name__ == "__main__":
    main()
