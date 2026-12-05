"""Source-checkout launcher: ``streamlit run dashboard/app.py`` runs the PACKAGED app.

The real implementation is ``src/codeguard/dashboard/app.py`` (it is what the wheel contains and what
``codeguard dashboard`` starts). Prefer ``codeguard dashboard``: it enforces loopback-only binding.
"""
import runpy
import sys
from pathlib import Path

try:
    import codeguard  # noqa: F401
except ImportError:  # running from a source checkout without installing
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

runpy.run_module("codeguard.dashboard.app", run_name="__main__")  # re-executed on every Streamlit rerun
