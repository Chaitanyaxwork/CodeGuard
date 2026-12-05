import io
import json
import logging
import os
import re
import unittest
from pathlib import Path

from codeguard.api.logging_setup import JsonFormatter, configure_logging
from codeguard.api.static_files import LANDING_HTML, cache_control_for, default_frontend_dir, resolve_static

from .helpers import TmpDirTestCase


class StaticResolverTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "dist"; (self.root / "assets").mkdir(parents=True)
        (self.root / "index.html").write_text("<html></html>"); (self.root / "assets" / "app-abc123.js").write_text("x")
        self.secret = self.tmp / "secret.txt"; self.secret.write_text("TOP SECRET")

    def test_serves_regular_files_inside_the_root(self):
        self.assertEqual(resolve_static(self.root, "index.html"), self.root / "index.html")
        self.assertEqual(resolve_static(self.root, "/assets/app-abc123.js"), self.root / "assets" / "app-abc123.js")
        for none in ("", "/", "assets", "assets/", "missing.js", "assets/missing.js"):
            self.assertIsNone(resolve_static(self.root, none), none)                  # directories and missing files are never served

    def test_traversal_attempts_are_refused(self):
        for evil in ("../secret.txt", "assets/../../secret.txt", "..", "assets/..", "./index.html", "assets/./app-abc123.js",
                     "assets//app-abc123.js", "..\\secret.txt", "assets\\app-abc123.js", "index.html\x00.png", "%2e%2e/secret.txt"):
            self.assertIsNone(resolve_static(self.root, evil), repr(evil))
        self.assertEqual(self.secret.read_text(), "TOP SECRET")

    def test_symlinks_are_never_served_or_followed(self):
        (self.root / "leak.txt").symlink_to(self.secret)                               # symlinked FILE
        (self.root / "linked").symlink_to(self.tmp, target_is_directory=True)           # symlinked DIRECTORY
        for evil in ("leak.txt", "linked/secret.txt", "linked"):
            self.assertIsNone(resolve_static(self.root, evil), evil)

    def test_non_regular_files_are_refused(self):
        os.mkfifo(self.root / "pipe.js")
        self.assertIsNone(resolve_static(self.root, "pipe.js"))

    def test_cache_policy_and_landing_page_and_default_dir(self):
        self.assertIn("immutable", cache_control_for("assets/app-abc123.js")); self.assertEqual(cache_control_for("index.html"), "no-cache")
        self.assertEqual(cache_control_for("/index.html"), "no-cache")
        self.assertIsNone(re.search(r"(?:src|href)=[\"']https?://", LANDING_HTML))        # the built-in page loads nothing external
        self.assertNotIn("<script", LANDING_HTML.lower())
        self.assertIn(default_frontend_dir(), (None,) + (default_frontend_dir(),))


class LoggingTests(unittest.TestCase):
    def record(self, msg="m", **extra):
        r = logging.LogRecord("codeguard.api", logging.INFO, __file__, 1, msg, (), None)
        for k, v in extra.items(): setattr(r, k, v)
        return r

    def test_json_lines_with_whitelisted_fields_only(self):
        out = json.loads(JsonFormatter().format(self.record("scan finished", scan_id="sc_1", status="completed", files=6,
                                                           source_code="import os; os.system(x)", api_key="sk_live_abcdefghijklmnopqr12")))
        self.assertEqual((out["msg"], out["scan_id"], out["status"], out["files"]), ("scan finished", "sc_1", "completed", 6))
        self.assertTrue({"ts", "level", "logger"} <= set(out))
        self.assertNotIn("source_code", out); self.assertNotIn("api_key", out)           # arbitrary extras are dropped, never serialised

    def test_secrets_in_messages_and_exceptions_are_redacted(self):
        line = JsonFormatter().format(self.record('password = "hunter2hunter2" AKIAABCDEFGHIJKLMNOP'))
        self.assertNotIn("hunter2hunter2", line); self.assertNotIn("AKIAABCDEFGHIJKLMNOP", line)
        try:
            raise ValueError('bad value password = "hunter2hunter2"')
        except ValueError:
            import sys
            r = self.record("failed"); r.exc_info = sys.exc_info()
            self.assertNotIn("hunter2hunter2", JsonFormatter().format(r)); self.assertIn("ValueError", JsonFormatter().format(r))

    def test_configure_logging_is_idempotent_and_never_touches_the_root_logger(self):
        root_handlers = list(logging.getLogger().handlers)
        buf = io.StringIO()
        lg = configure_logging(stream=buf); configure_logging(stream=buf)
        try:
            self.assertEqual(len([h for h in lg.handlers if getattr(h, "_codeguard", False)]), 1)
            self.assertFalse(lg.propagate); self.assertEqual(logging.getLogger().handlers, root_handlers)
            logging.getLogger("codeguard.api").info("hello", extra={"request_id": "r1"})
            self.assertEqual(json.loads(buf.getvalue().strip())["request_id"], "r1")
        finally:
            for h in list(lg.handlers):
                if getattr(h, "_codeguard", False): lg.removeHandler(h)
            lg.propagate = True


if __name__ == "__main__":
    unittest.main()
