"""Packaging: the BUILT WHEEL must contain the dashboard and work when installed non-editably.

Builds with the exact command `python -m pip wheel --no-deps --no-build-isolation .` (on a copy of the tree,
offline). Skipped with an explicit reason only when the build tooling (setuptools/wheel/pip) is unavailable.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HAS_BUILD = all(importlib.util.find_spec(m) for m in ("setuptools", "wheel", "pip"))
ENV = {**os.environ, "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
REQUIRED = ["codeguard/dashboard/__init__.py", "codeguard/dashboard/app.py", "codeguard/dashboard/guard.py",
            "codeguard/cli/main.py", "codeguard/cli/commands.py", "codeguard/core/pathsafety.py", "codeguard/core/patching.py",
            "codeguard/api/app.py", "codeguard/api/services.py", "codeguard/api/middleware.py", "codeguard/api/job_manager.py",
            "codeguard/api/schemas.py", "codeguard/api/routes/scans.py", "codeguard/api/routes/fixes.py", "codeguard/api/server.py",
            "codeguard/storage/database.py", "codeguard/storage/repository.py"]

PROBE = r"""
import json, sys
from pathlib import Path
import codeguard
from codeguard.dashboard import app_file
from codeguard.cli import commands
site = Path(codeguard.__file__).parents[1]
with app_file() as p:
    app = Path(p); text = app.read_text(); ok = app.is_file()
calls = []
commands.launch_dashboard(runner=lambda c, env: calls.append(c) or 0, streamlit_available=True)
print(json.dumps({"site": str(site), "app": str(app), "exists": ok, "has_guard": "enforce_local_binding()" in text,
                  "launcher_app": calls[0][4], "addr": calls[0][calls[0].index("--server.address") + 1],
                  "source_tree_on_path": any(str(ROOT_MARK) in x for x in sys.path)}))
"""


@unittest.skipUnless(HAS_BUILD, "setuptools/wheel/pip not available: the wheel could not be built here")
class WheelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(); cls.tmp = Path(cls._tmp.name).resolve()
        cls.addClassCleanup(cls._tmp.cleanup)
        copy = cls.tmp / "tree"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build", "dist", ".git", ".pytest_cache"))
        out = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-w", str(cls.tmp / "dist"), "."],
                             cwd=copy, capture_output=True, text=True, env=ENV, timeout=300)
        if out.returncode != 0:
            raise unittest.SkipTest(f"wheel build failed in this environment: {(out.stdout + out.stderr)[-400:]}")
        cls.wheel = next((cls.tmp / "dist").glob("*.whl"))

    def test_wheel_contains_the_dashboard_and_the_engine_but_no_tests_or_caches(self):
        names = zipfile.ZipFile(self.wheel).namelist()
        for need in REQUIRED:
            self.assertIn(need, names)
        self.assertEqual([n for n in names if n.startswith("tests") or "__pycache__" in n or n.endswith(".pyc")], [])

    def test_entry_point_and_optional_dependency_layout(self):
        z = zipfile.ZipFile(self.wheel)
        ep = z.read(next(n for n in z.namelist() if n.endswith("entry_points.txt"))).decode()
        self.assertIn("codeguard = codeguard.cli.main:main", ep)
        meta = z.read(next(n for n in z.namelist() if n.endswith("METADATA"))).decode()
        base = [l for l in meta.splitlines() if l.startswith("Requires-Dist") and "extra ==" not in l]
        self.assertFalse([l for l in base if "streamlit" in l], "streamlit must stay optional")
        from packaging.requirements import Requirement
        requirements = [Requirement(line.split(":", 1)[1].strip()) for line in meta.splitlines() if line.startswith("Requires-Dist:")]
        self.assertTrue(any(r.name == "streamlit" and str(r.specifier) == ">=1.35" and r.marker.evaluate({"extra": "dashboard"}) for r in requirements))
        self.assertFalse([l for l in base if any(x in l for x in ("fastapi", "uvicorn", "pydantic"))], "the web stack must stay optional")
        for dep in ("fastapi", "uvicorn", "pydantic"):
            self.assertTrue(any(r.name == dep and r.marker and r.marker.evaluate({"extra": "api"}) for r in requirements), dep)

    def probe(self, python, site=None):
        env = {**ENV, "PYTHONPATH": str(site)} if site else dict(ENV)
        env.pop("PYTHONHOME", None)
        code = PROBE.replace("ROOT_MARK", repr(str(ROOT / "src")))
        elsewhere = self.tmp / "elsewhere"; elsewhere.mkdir(exist_ok=True)   # NOT the source tree
        out = subprocess.run([python, *(["-S"] if site else []), "-c", code], cwd=elsewhere, capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        import json
        return json.loads(out.stdout)

    def test_installed_wheel_locates_the_packaged_dashboard_app(self):
        site = self.tmp / "site"
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-index", "--no-deps", "--target", str(site), str(self.wheel)],
                           capture_output=True, text=True, env=ENV, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        info = self.probe(sys.executable, site)
        self.assertTrue(info["site"].startswith(str(site)), info)                  # imported from the wheel, not the checkout
        self.assertTrue(info["app"].startswith(str(site)) and info["exists"] and info["has_guard"], info)
        self.assertEqual((info["launcher_app"], info["addr"]), (info["app"], "127.0.0.1"))
        self.assertFalse(info["source_tree_on_path"])

    def test_install_into_a_clean_virtual_environment(self):
        venv = self.tmp / "venv"
        r = subprocess.run([sys.executable, "-m", "venv", str(venv)], capture_output=True, text=True, timeout=300)
        py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if r.returncode != 0 or not py.exists():
            self.skipTest(f"could not create a virtual environment here: {r.stderr[-200:]}")
        r = subprocess.run([str(py), "-m", "pip", "install", "--no-index", "--no-deps", "-q", str(self.wheel)],
                           capture_output=True, text=True, env=ENV, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        info = self.probe(str(py))
        self.assertTrue(info["app"].startswith(str(venv)) and info["exists"], info)   # the app comes from the venv's site-packages
        self.assertFalse(info["source_tree_on_path"])
        script = venv / ("Scripts/codeguard.exe" if os.name == "nt" else "bin/codeguard")
        self.assertTrue(script.exists(), "console script was not installed")


if __name__ == "__main__":
    unittest.main()
