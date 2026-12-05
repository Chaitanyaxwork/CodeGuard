import tempfile
import unittest
from pathlib import Path

from codeguard.analyzers.base import FileContext
from codeguard.core.config import Config

FIXTURES = Path(__file__).parent / "fixtures"


def make_config(**overrides) -> Config:
    cfg = Config()
    cfg.use_bandit = False
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg.validate()


def ctx_for(path: Path, language: str = "python", support: str = "ast") -> FileContext:
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return FileContext.build(path.name, language, support, text, lines)


class TmpDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name).resolve()  # canonical macOS /var → /private/var for descriptor-relative tests
        self.addCleanup(self._tmp.cleanup)

    def write(self, rel: str, content: str = "x = 1\n") -> Path:
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p
