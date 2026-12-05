import importlib.util
import unittest
from pathlib import Path

from codeguard.core.models import Severity
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.reporting import FORMATS, export
from codeguard.reporting.formatter import filter_findings

from .helpers import FIXTURES, make_config

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src" / "codeguard" / "dashboard" / "app.py"  # the packaged app (what the wheel ships)
HAS_STREAMLIT = importlib.util.find_spec("streamlit") is not None


class DashboardBackendTests(unittest.TestCase):
    """The dashboard calls exactly these shared functions (same engine as the CLI)."""

    @classmethod
    def setUpClass(cls):
        cls.result = Orchestrator(make_config()).scan(ScanRequest([FIXTURES], use_ai=False))

    def test_filters_sorting_and_combination(self):
        f = filter_findings(self.result.findings, severities={"HIGH", "CRITICAL"}, categories={"security"}, files={"vulnerable.c"})
        self.assertTrue(f and all(x.file_path == "vulnerable.c" and x.severity in (Severity.HIGH, Severity.CRITICAL) for x in f))
        self.assertEqual(filter_findings(self.result.findings, severities={"LOW"}, files={"safe.py"}), [])
        conf = [x.confidence for x in filter_findings(self.result.findings, sort="confidence")]
        self.assertEqual(conf, sorted(conf, reverse=True))

    def test_overview_numbers_match_findings(self):
        c = self.result.counts()
        self.assertEqual(sum(c.values()), len(self.result.findings))
        self.assertEqual(len(self.result.files), 6)

    def test_every_download_format_renders(self):
        for fmt in FORMATS:
            self.assertTrue(export(self.result, fmt).strip())

    def test_dashboard_defaults_are_private(self):
        cfg = (Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml").read_text()
        self.assertIn('address = "127.0.0.1"', cfg); self.assertIn("gatherUsageStats = false", cfg)
        src = APP.read_text()
        self.assertGreater(len(src), 5000)  # guards against accidentally testing the tiny launcher shim
        self.assertNotIn("unsafe_allow_html=True", src)
        self.assertIn("enforce_local_binding()", src)


@unittest.skipUnless(HAS_STREAMLIT, "streamlit not installed (dashboard UI could not be exercised in the dev sandbox)")
class DashboardUITests(unittest.TestCase):
    def test_app_renders_without_exception(self):
        from streamlit.testing.v1 import AppTest
        import os
        os.environ["CODEGUARD_DASHBOARD"] = "1"  # as set by the validated `codeguard dashboard` launcher
        try:
            at = AppTest.from_file(str(APP), default_timeout=30).run()
        finally:
            os.environ.pop("CODEGUARD_DASHBOARD", None)
        self.assertFalse(at.exception, at.exception)
        self.assertEqual(len(at.tabs), 6)


if __name__ == "__main__":
    unittest.main()
