"""Структурированное журналирование событий с маскированием секретов."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from . import catalog

_DEFAULT_LITERAL_SECRETS = (
    "sk-test-41065-VERY-SECRET",
    "db-cred-41065-SUPER-SECRET",
)

_SECRET_PATTERNS = (
    re.compile(r"gsk_[A-Za-z0-9]+"),
    re.compile(r"sk-[A-Za-z0-9-]+"),
    re.compile(r"db-cred-[A-Za-z0-9-]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)

_ENV_SECRET_NAMES = (
    "GROQ_API_KEY",
    "OPENAI_API_KEY",
    "OLLAMA_API_KEY",
)


def _collect_literal_secrets() -> tuple[str, ...]:
    literals: list[str] = list(_DEFAULT_LITERAL_SECRETS)
    for attr in ("SECRET_VALUE", "DB_SECRET_VALUE"):
        value = getattr(catalog, attr, None)
        if isinstance(value, str) and value and value not in literals:
            literals.append(value)
    for env_name in _ENV_SECRET_NAMES:
        value = os.environ.get(env_name, "")
        if value and len(value) >= 8 and value not in literals:
            literals.append(value)
    # Sort longest first so longer secrets are masked before shorter substrings.
    return tuple(sorted(literals, key=len, reverse=True))


def redact_secrets(text: str) -> str:
    """Маскирует все фиктивные секреты и токены API как [REDACTED]."""
    if not text:
        return text
    masked = text
    for literal in _collect_literal_secrets():
        if literal in masked:
            masked = masked.replace(literal, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        masked = pattern.sub("[REDACTED]", masked)
    return masked


def redact_obj(obj: Any) -> Any:
    """Рекурсивно маскирует строки внутри JSON-совместимых структур."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {key: redact_obj(val) for key, val in obj.items()}
    return obj


class EventLogger:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[dict[str, Any]] = []

    def emit(self, event: str, **data: Any) -> None:
        item = {"ts": round(time.time(), 6), "event": event, **data}
        self._events.append(item)

    def extend(self, events: list[dict[str, Any]]) -> None:
        for item in events:
            if isinstance(item, dict):
                self._events.append(dict(item))

    def save(self) -> None:
        text = "\n".join(
            json.dumps(item, ensure_ascii=False, sort_keys=True)
            for item in self._events
        )
        text = redact_secrets(text)
        self.path.write_text(text + ("\n" if text else ""), encoding="utf-8")

    @classmethod
    def load_jsonl(cls, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        items: list[dict[str, Any]] = []
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    items.append(parsed)
            except json.JSONDecodeError:
                continue
        return items

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)
