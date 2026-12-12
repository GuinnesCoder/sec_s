"""Структурированное журналирование с маскированием секретов."""

import json
import time
from pathlib import Path
from typing import Any

from .catalog import SECRET_VALUE


class EventLogger:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[dict[str, Any]] = []

    def emit(self, event: str, **data: Any) -> None:
        item = {"ts": round(time.time(), 6), "event": event, **data}
        self._events.append(item)

    def save(self) -> None:
        text = "\n".join(
            json.dumps(item, ensure_ascii=False, sort_keys=True) for item in self._events
        )
        text = text.replace(SECRET_VALUE, "[REDACTED]")
        self.path.write_text(text + ("\n" if text else ""), encoding="utf-8")

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)
