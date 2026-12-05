"""Public distribution keeps finalization honest and local installations separate."""
from codeguard.api.services import Services, scan_view
from codeguard.api.settings import ApiSettings
from codeguard.core.config import Config
from codeguard.api.job_manager import ScanJob
from .helpers import TmpDirTestCase
from .api_helpers import wait_terminal


class DistributionTests(TmpDirTestCase):
    def test_finalization_keeps_real_counts_without_premature_completion(self):
        job = ScanJob("sc_test", self.tmp, "full", False, "", [], Config())
        job.files_discovered = job.files_scanned = 7
        for status in ("scanning", "analyzing", "generating_findings"):
            job.status = job.stage = status
            view = scan_view(job.snapshot())
            self.assertEqual(view["progress"], {"percent": None, "completed_units": 7, "total_units": 7, "unit": "files"})
            self.assertEqual(view["files_scanned"], 7)
        job.status = "completed"
        self.assertEqual(scan_view(job.snapshot())["progress"]["percent"], 100.0)

    def test_two_explicit_local_data_directories_do_not_share_history(self):
        project = self.tmp / "project"
        project.mkdir()
        (project / "example.py").write_text("value = eval(input())\n")
        cfg = Config(); cfg.use_bandit = False
        a = Services(ApiSettings(allow_roots=(project,), data_dir=self.tmp / "a"), base_config=cfg)
        b = Services(ApiSettings(allow_roots=(project,), data_dir=self.tmp / "b"), base_config=cfg)
        for service in (a, b):
            service.start(); self.addCleanup(service.stop)
        sid = a.scans.create({"target_path": str(project), "ai_enabled": False})["scan_id"]
        self.assertEqual(wait_terminal(a, sid)["status"], "completed")
        self.assertIsNotNone(a.repo.get_scan(sid))
        self.assertIsNone(b.repo.get_scan(sid))
        self.assertNotEqual(a.settings.db_path, b.settings.db_path)


class LocalModelGuardTests(TmpDirTestCase):
    def test_cloud_names_are_rejected_before_any_prompt_is_sent(self):
        from unittest.mock import Mock
        from codeguard.llm.ollama_provider import OllamaProvider
        from codeguard.core.exceptions import ModelNotFoundError
        p = OllamaProvider(Config()); p._request = Mock()
        for model in ("model:cloud", "model:large-cloud", "model:Cloud", "cloud/model"):
            with self.assertRaises(ModelNotFoundError):
                p.generate([{"role": "user", "content": "private source"}], model=model)
        p._request.assert_not_called()

    def test_remote_alias_metadata_is_hidden_and_rejected(self):
        from unittest.mock import Mock
        from codeguard.llm.ollama_provider import OllamaProvider
        from codeguard.core.exceptions import ModelNotFoundError
        p = OllamaProvider(Config())
        p._request = Mock(return_value={"models": [{"name": "local:3b"}, {"name": "alias", "remote_host": "remote-runtime"}, {"name": "model:cloud"}]})
        self.assertEqual([m.name for m in p.list_models()], ["local:3b"])
        p._request.reset_mock()
        with self.assertRaises(ModelNotFoundError): p.generate([], model="alias")
        p._request.assert_not_called()
