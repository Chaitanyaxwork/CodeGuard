from __future__ import annotations

import json

from ..core.models import ScanResult
from .formatter import redacted_dict

SCHEMA_VERSION = "1.0"


def to_json(result: ScanResult) -> str:
    data = redacted_dict(result)
    data["schema_version"] = SCHEMA_VERSION
    data["privacy"] = {"processed_locally": True, "secrets_redacted": True, "paths": "relative to scan root"}
    return json.dumps(data, indent=2, ensure_ascii=False)
