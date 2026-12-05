"""The documented example responses are generated from real service output and must match the contract."""
import json
import unittest
from pathlib import Path

from codeguard.api.contract import CONTRACT_KEYS, SSE_EVENT_TYPES, TERMINAL_STATES

EX = Path(__file__).resolve().parents[1] / "docs" / "api-examples"
MAP = {"health": "health", "session_bootstrap": "session", "system_status": "system_status", "models": "models",
       "scan_created": "scan_created", "scan_completed": "scan", "scan_list": "scan_list", "findings_page": "finding_page",
       "finding_detail": "finding_detail", "fix_preview": "fix_preview", "fix_applied": "fix_applied", "settings": "settings",
       "history_cleared": "history_cleared"}


class ExamplesMatchContractTests(unittest.TestCase):
    def load(self, name):
        return json.loads((EX / f"{name}.json").read_text(encoding="utf-8"))

    def test_every_example_has_exactly_the_contract_keys(self):
        for name, contract in MAP.items():
            self.assertEqual(set(self.load(name)), set(CONTRACT_KEYS[contract]), name)

    def test_nested_objects_match_too(self):
        self.assertEqual(set(self.load("findings_page")["items"][0]), set(CONTRACT_KEYS["finding"]))
        self.assertEqual(set(self.load("scan_list")["items"][0]), set(CONTRACT_KEYS["scan"]))
        self.assertEqual(set(self.load("models")["models"][0]), set(CONTRACT_KEYS["model"]))

    def test_error_examples_share_the_single_error_format(self):
        errors = sorted(EX.glob("error_*.json"))
        self.assertGreaterEqual(len(errors), 7)
        for p in errors:
            body = json.loads(p.read_text()); self.assertEqual(set(body), {"error"}, p.name)
            self.assertEqual(set(body["error"]), {"code", "message", "details", "request_id"}, p.name)

    def test_sse_example_uses_documented_event_types_and_frames(self):
        text = (EX / "sse_stream.txt").read_text(); frames = [b for b in text.split("\n\n") if b.startswith("id:")]
        self.assertTrue(frames)
        for f in frames:
            lines = dict(l.split(": ", 1) for l in f.split("\n")); data = json.loads(lines["data"])
            self.assertEqual((lines["event"], int(lines["id"])), (data["type"], data["seq"])); self.assertIn(data["type"], SSE_EVENT_TYPES)
        self.assertIn(": keep-alive", text)

    def test_examples_are_machine_independent_and_secret_free(self):
        blob = "".join(p.read_text() for p in EX.iterdir())
        for bad in ("/tmp/", "/home/", "SuperSecret123", "hunter2", "Traceback"):
            self.assertNotIn(bad, blob)
        self.assertEqual(self.load("scan_completed")["status"], "completed"); self.assertIn("completed", TERMINAL_STATES)
        self.assertEqual(self.load("fix_preview")["validation"]["status"], "valid"); self.assertTrue(self.load("fix_applied")["applied"])
        self.assertFalse(self.load("settings")["telemetry"])


if __name__ == "__main__":
    unittest.main()
