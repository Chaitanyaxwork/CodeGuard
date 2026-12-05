"""Shared harness: real Services + real engine + a fake local Ollama over real sockets."""
import contextlib
import shutil
import time
import unittest
from pathlib import Path

from codeguard.api.contract import TERMINAL_STATES
from codeguard.api.services import Services
from codeguard.api.settings import ApiSettings
from codeguard.core.config import Config

from .fake_ollama import FakeOllama
from .helpers import FIXTURES, TmpDirTestCase
from .test_orchestrator import ai_responder


def wait_terminal(svc, scan_id, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        s = svc.scans.get(scan_id)
        if s["status"] in TERMINAL_STATES:
            return s
        time.sleep(0.02)
    raise AssertionError(f"scan {scan_id} did not finish: {svc.scans.get(scan_id)}")


class ApiTestCase(TmpDirTestCase):
    """tmp/projects/app (copy of the fixtures), tmp/data (private data dir), fake Ollama with the standard AI responder."""

    responder = staticmethod(ai_responder)
    delay = 0.0

    def setUp(self):
        super().setUp()
        self.real = Path(__import__("os").path.realpath(self.tmp))
        self.projects = self.real / "projects"
        self.app = self.projects / "app"
        shutil.copytree(FIXTURES, self.app)
        self.srv = FakeOllama(responder=self.responder, delay=self.delay)
        self.srv.__enter__(); self.addCleanup(self.srv.__exit__, None, None, None)
        self.svc = self.make_services()
        self.addCleanup(self.svc.stop)

    def make_services(self, start=True, **settings_kw):
        cfg = Config(); cfg.use_bandit = False; cfg.ollama_host = self.srv.url; cfg.backup_dir = str(self.real / "backups")
        settings = ApiSettings(allow_roots=(self.projects,), data_dir=self.real / "data", **settings_kw)
        svc = Services(settings, base_config=cfg)
        if start:
            svc.start()
        return svc

    def scan(self, **payload):
        body = {"target_path": str(self.app), "mode": "full", "ai_enabled": False, **payload}
        created = self.svc.scans.create(body)
        return created["scan_id"], wait_terminal(self.svc, created["scan_id"])
