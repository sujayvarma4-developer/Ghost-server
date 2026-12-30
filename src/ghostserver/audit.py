"""A log of who did what. Each line locks the one before it, so edits show up.

It cannot show that lines were cut off the end, or that someone rebuilt the
whole file. For that, copy the log to another system.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime
from pathlib import Path

START = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.verify():
            raise ValueError(f"The audit log {self.path} was changed or damaged. Move it away and keep it as evidence.")
        entries = self.entries()
        self._last = entries[-1]["hash"] if entries else START
        self._count = len(entries)

    def add(self, actor: str, action: str, detail: str = "") -> None:
        with self._lock:
            entry = {"n": self._count + 1, "time": datetime.now().astimezone().isoformat(timespec="seconds"),
                     "actor": actor, "action": action, "detail": detail, "previous": self._last}
            entry["hash"] = _digest(entry)
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._last, self._count = entry["hash"], entry["n"]

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").split("\n") if line]

    def verify(self) -> bool:
        previous = START
        try:
            for n, entry in enumerate(self.entries(), 1):
                if entry["n"] != n or entry["previous"] != previous or entry["hash"] != _digest(entry):
                    return False
                previous = entry["hash"]
        except (ValueError, KeyError, TypeError):
            return False
        return True
