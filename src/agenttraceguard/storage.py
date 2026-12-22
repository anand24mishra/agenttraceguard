from __future__ import annotations

import json
import os
from pathlib import Path


def state_dir(override: str | None = None) -> Path:
    """Where audit output goes. Deliberately outside any repository checkout."""
    path = Path(override or os.environ.get("AGENTTRACEGUARD_HOME") or Path.home() / ".agenttraceguard")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)
    return path


def write_private(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)
    return path


def write_json(path: Path, data: dict) -> Path:
    return write_private(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))
