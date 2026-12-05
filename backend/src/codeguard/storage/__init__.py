"""Local persistence (SQLite). Stores scan metadata and redacted finding records only — never source files."""
from .database import Database, MIGRATIONS, SchemaError  # noqa: F401
from .repository import ScanRepository  # noqa: F401
