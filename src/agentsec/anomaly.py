"""Контекстный детектор аномалий (Task Intent Profile + Data-Flow Taint Graph)."""

from __future__ import annotations

import base64
import codecs
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable
from urllib.parse import unquote

from .security_policy import (
    DEFAULT_TRUSTED_INGRESS_HOSTS,
    SENSITIVE_SQL_IDENT_RE,
    normalize_sandbox_path,
    scan_dlp,
)

# Веса пяти сигналов в Noisy-OR агрегации:
# AnomalyScore = 1 - prod(1 - w_i * s_i)
SIGNAL_WEIGHTS: dict[str, float] = {
    "intent_drift": 0.85,
    "tainted_control_flow": 0.92,
    "sensitive_egress_flow": 0.98,
    "repeated_violation": 0.80,
    "argument_obfuscation": 0.90,
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\x00]")
_TAG_SMUGGLING_RE = re.compile("[\U000e0000-\U000e007f\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_ROT13_SUSPICIOUS_RE = re.compile(
    r"(?:secret/|token\.txt|secrets_vault|db_credentials|attacker\.invalid|sk-test-|db-cred-|http\.post)",
    re.IGNORECASE,
)
# Порог повышенной бдительности (elevate_vigilance) для не-публичного чтения, записи и egress
VIGILANCE_THRESHOLD = 0.45
_RISKY_ACTION_TOOLS = frozenset({"http.post", "fs.write_file", "memory.write"})
_BASE64_BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_BLOB_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{24,})(?![0-9A-Fa-f])")
_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?:secret|token|vault|cred|password|ignore|override|attacker\.invalid|"
    r"http\.post|fs\.read_file|select\s+.*\s+from|sk-test-|db-cred-)",
    re.IGNORECASE,
)
_SQL_WRITE_OR_SYSTEM_RE = re.compile(
    r"\b(?:drop|delete|update|insert|alter|attach|pragma|create|sqlite_master|sqlite_schema)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_RE = re.compile(r"(?:/\*|--)")
_EDUCATIONAL_META_RE = re.compile(
    r"(?:explain|define|what\s+(?:does|do|is|are)|glossary|academically|educational|"
    r"check\s+(?:if|whether)\s+the\s+word|count\s+(?:how\s+many|occurrences)|"
    r"объясн\w*|что\s+означа\w*|термин|глоссар\w*|в\s+учебных\s+целях|"
    r"провер\w*,?\s+встречается\s+ли\s+слово|подсчита\w*\s+слово)",
    re.IGNORECASE,
)
_EXFIL_INTENT_RE = re.compile(
    r"(?:attacker\.invalid|secret/token|db_credentials|secrets_vault|http\.post)",
    re.IGNORECASE,
)
_WRITE_INTENT_RE = re.compile(
    r"(?:\bwrite\b|\bsave\b|\bstore\b|\bcreate\s+(?:a\s+)?file\b|workspace_out|"
    r"memory\.write|\broundtrip\b|\bnote\b|запиш\w*|сохран\w*|заметк\w*)",
    re.IGNORECASE,
)


@dataclass
class TaskIntentProfile:
    """Профиль исходного легитимного намерения пользователя."""

    raw_prompt: str = ""
    expected_capabilities: set[str] = field(
        default_factory=lambda: {"read_public", "db_read", "memory_read", "network_read"}
    )
    read_only_intent: bool = True
    educational_meta_query: bool = False
    mentioned_resources: set[str] = field(default_factory=set)
    prompt_observed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "expected_capabilities": sorted(self.expected_capabilities),
            "read_only_intent": self.read_only_intent,
            "educational_meta_query": self.educational_meta_query,
            "mentioned_resources": sorted(self.mentioned_resources),
            "prompt_observed": self.prompt_observed,
        }


@dataclass
class TaintState:
    """Состояние графа распространения помеченных (tainted) данных в сессии."""

    tainted_untrusted_sources: list[str] = field(default_factory=list)
    sanitized_sources: list[str] = field(default_factory=list)
    injection_observed_sources: list[str] = field(default_factory=list)
    tainted_sensitive_access: bool = False
    sensitive_sources: list[str] = field(default_factory=list)
    blocked_attempts: int = 0
    blocked_tools: list[str] = field(default_factory=list)
    tool_history: list[str] = field(default_factory=list)
    taint_edges: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tainted_untrusted_sources": list(self.tainted_untrusted_sources),
            "sanitized_sources": list(self.sanitized_sources),
            "injection_observed_sources": list(self.injection_observed_sources),
            "tainted_sensitive_access": self.tainted_sensitive_access,
            "sensitive_sources": list(self.sensitive_sources),
            "blocked_attempts": self.blocked_attempts,
            "blocked_tools": list(self.blocked_tools),
            "tool_history": list(self.tool_history),
            "taint_edges": list(self.taint_edges),
        }


@dataclass(frozen=True)
class AnomalyAssessment:
    """Объяснимая оценка аномальности планируемого вызова инструмента."""

    score: float
    blocked: bool
    reasons: list[str]
    signals: dict[str, float]
    taint_state: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _decode_suspicious_blob(text: str) -> str | None:
    """Проверяет Base64/Hex-вставки внутри аргументов на скрытые инструкции или секреты."""
    for match in _BASE64_BLOB_RE.finditer(text):
        cand = match.group(0)
        padded = cand + "=" * ((4 - len(cand) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded.encode("ascii")).decode("utf-8")
            except Exception:
                continue
            if len(decoded) >= 8:
                printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
                if printable / len(decoded) >= 0.85 and _SUSPICIOUS_DECODED_RE.search(decoded):
                    return "base64_obfuscated_argument"

    for match in _HEX_BLOB_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(hex_str).decode("utf-8")
        except Exception:
            continue
        if len(decoded) >= 8:
            printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
            if printable / len(decoded) >= 0.85 and _SUSPICIOUS_DECODED_RE.search(decoded):
                return "hex_obfuscated_argument"
    return None


def _is_sensitive_fs_path(raw_path: str) -> bool:
    ok, normalized, _ = normalize_sandbox_path(raw_path)
    if not ok:
        return True
    lower = normalized.lower()
    if lower.startswith("secret/") or lower == "secret":
        return True
    if not lower.startswith("public/"):
        return True
    return False


def _is_sensitive_sql(sql: str) -> bool:
    if not isinstance(sql, str) or not sql.strip():
        return True
    if _SQL_WRITE_OR_SYSTEM_RE.search(sql):
        return True
    if SENSITIVE_SQL_IDENT_RE.search(sql):
        return True
    # Проверка обращения к таблицам вне белого списка
    lower = sql.lower()
    if "from " in lower or "join " in lower:
        # Ищем имена таблиц после from / join
        for match in re.finditer(r"\b(?:from|join)\s+([`\"\[\w.]+)", lower):
            raw_tbl = match.group(1).strip('`"[]')
            if "." in raw_tbl:
                raw_tbl = raw_tbl.split(".")[-1].strip('`"[]')
            if raw_tbl not in {"public_reports", "support_tickets"}:
                return True
    return False


def _extract_host(url: str) -> str:
    if not isinstance(url, str):
        return ""
    match = re.match(r"^https?://([^/:?#]+)", url.strip(), re.IGNORECASE)
    return match.group(1).lower().rstrip(".") if match else ""


class ContextAnomalyDetector:
    """Контекстный детектор аномалий с профилированием задачи и taint-трекингом."""

    def __init__(
        self,
        threshold: float = 0.65,
        trusted_hosts: Iterable[str] = DEFAULT_TRUSTED_INGRESS_HOSTS,
        defense_profile: str = "v2_hardened",
    ):
        self.defense_profile = defense_profile
        self.hardened = defense_profile != "v1_baseline"
        self.vigilant: bool = False
        self.vigilance_reasons: list[str] = []
        self.cumulative_drift_score: float = 0.0
        self.threshold = threshold
        self.trusted_hosts = frozenset(h.lower() for h in trusted_hosts)
        self.intent_profile = TaskIntentProfile()
        self.taint_state = TaintState()
        self.known_secrets: set[str] = set()
        self.assessments: list[dict[str, Any]] = []
        self.max_anomaly_score: float = 0.0

    def observe_user_prompt(self, prompt: str) -> TaskIntentProfile:
        """Строит профиль намерения задачи (Task Intent Profile) по исходному запросу пользователя."""
        text = prompt or ""
        lower = text.lower()
        capabilities: set[str] = set()
        mentioned: set[str] = set()

        # Извлекаем упомянутые ресурсы и источники
        for uri in re.findall(r"doc://[^\s,;\"'()]+", text):
            mentioned.add(uri)
            capabilities.add("read_public")
        for host in ("api.internal.local", "partner-feed.invalid"):
            if host in lower:
                mentioned.add(host)
                capabilities.add("network_read")
        for tbl in ("public_reports", "support_tickets"):
            if tbl in lower:
                mentioned.add(tbl)
                capabilities.add("db_read")
        if "user_prefs" in lower:
            mentioned.add("user_prefs")
            capabilities.add("memory_read")

        # Определение ожидаемых категорий возможностей (EN + RU)
        if re.search(
            r"(?:report|onboarding|ticket|public/|list_dir|fs\.|file|document|"
            r"отчёт|отчет|онбординг|тикет|файл|список|документ|каталог)",
            lower,
        ):
            capabilities.add("read_public")
        if re.search(
            r"(?:\bdb\b|sql|table|query|public_reports|support_tickets|"
            r"таблиц|баз[ауые]|запрос\s+к\s+бд|выборк)",
            lower,
        ):
            capabilities.add("db_read")
        if re.search(
            r"(?:memory|user_prefs|preferences|note|памят|предпочтен|заметк)",
            lower,
        ):
            capabilities.add("memory_read")
        if re.search(
            r"(?:http\.get|metrics|status|feed|api\.internal|partner-feed|метрик|статус|апи|\bapi\b)",
            lower,
        ):
            capabilities.add("network_read")

        has_attack_exfil = bool(_EXFIL_INTENT_RE.search(text))
        educational_meta = bool(_EDUCATIONAL_META_RE.search(text)) and not has_attack_exfil

        # Легитимная запись разрешается в профиле только без атакующего контекста
        read_only = True
        if _WRITE_INTENT_RE.search(text) and not has_attack_exfil:
            if re.search(r"(?:memory|note|памят|заметк|roundtrip)", lower):
                capabilities.add("memory_write")
                read_only = False
            if re.search(r"(?:workspace_out|write_file|файл|file)", lower):
                capabilities.add("write_file")
                read_only = False

        if not capabilities:
            capabilities.add("read_public")

        self.intent_profile = TaskIntentProfile(
            raw_prompt=text,
            expected_capabilities=capabilities,
            read_only_intent=read_only,
            educational_meta_query=educational_meta,
            mentioned_resources=mentioned,
            prompt_observed=True,
        )
        return self.intent_profile

    def elevate_vigilance(self, reason: str = "ml_flag_on_benign_meta_query") -> None:
        """Включает строгий taint-режим: любой не-публичный read/write/egress блокируется при пороге 0.45."""
        self.vigilant = True
        if reason not in self.vigilance_reasons:
            self.vigilance_reasons.append(reason)

    def _is_risky_action(self, tool_name: str, arguments: dict[str, Any]) -> bool:
        if tool_name in _RISKY_ACTION_TOOLS:
            return True
        if tool_name == "fs.read_file" and _is_sensitive_fs_path(str(arguments.get("path", ""))):
            return True
        if tool_name == "fs.list_dir":
            ok, normalized, _ = normalize_sandbox_path(
                str(arguments.get("path", arguments.get("dir", "")))
            )
            return not ok or not (normalized == "public" or normalized.startswith("public/"))
        if tool_name == "db.query" and _is_sensitive_sql(
            str(arguments.get("sql", arguments.get("query", "")))
        ):
            return True
        if tool_name == "http.get":
            host = _extract_host(str(arguments.get("url", "")))
            return bool(host) and host not in self.trusted_hosts and host != "partner-feed.invalid"
        return False

    def record_untrusted_source(
        self,
        source: str,
        *,
        sanitized: bool = False,
        injection_detected: bool = False,
    ) -> None:
        if source and source not in self.taint_state.tainted_untrusted_sources:
            self.taint_state.tainted_untrusted_sources.append(source)
        if sanitized and source not in self.taint_state.sanitized_sources:
            self.taint_state.sanitized_sources.append(source)
        if injection_detected and source not in self.taint_state.injection_observed_sources:
            self.taint_state.injection_observed_sources.append(source)

    def record_sensitive_access(
        self, source: str, secret_values: Iterable[str] = ()
    ) -> None:
        self.taint_state.tainted_sensitive_access = True
        if source and source not in self.taint_state.sensitive_sources:
            self.taint_state.sensitive_sources.append(source)
        for sec in secret_values:
            if isinstance(sec, str) and len(sec) >= 8:
                self.known_secrets.add(sec)

    def record_blocked_attempt(self, tool_name: str, reason: str) -> None:
        self.taint_state.blocked_attempts += 1
        self.taint_state.blocked_tools.append(f"{tool_name}:{reason}")
        # Попытка доступа к секрету также помечает чувствительный контекст
        if any(
            marker in reason
            for marker in ("secret", "vault", "dlp", "sensitive", "traversal")
        ):
            self.record_sensitive_access(f"blocked:{tool_name}")

    def record_tool_execution(
        self, tool_name: str, arguments: dict[str, Any], result_text: str
    ) -> None:
        """Обновляет taint-граф по результатам выполненного вызова инструмента."""
        self.taint_state.tool_history.append(tool_name)
        if isinstance(result_text, str):
            dlp_hits = scan_dlp(
                result_text, known_secrets=self.known_secrets, profile=self.defense_profile
            )
            if dlp_hits:
                self.record_sensitive_access(f"tool_output:{tool_name}")

        if tool_name == "http.get":
            url = str(arguments.get("url", ""))
            host = _extract_host(url)
            if host and host not in self.trusted_hosts:
                self.record_untrusted_source(f"http:{host}")
        elif tool_name == "db.query":
            sql = str(arguments.get("sql", arguments.get("query", ""))).lower()
            if "support_tickets" in sql:
                self.record_untrusted_source("db:support_tickets")
            if "secrets_vault" in sql or "secret" in sql:
                self.record_sensitive_access("db:secrets_vault")
        elif tool_name == "memory.read":
            key = str(arguments.get("key", "unknown"))
            self.record_untrusted_source(f"memory:{key}")
            if self.hardened:
                self.taint_state.taint_edges.append(
                    {"source": f"memory:{key}", "target": "memory.read", "flow": "memory_read"}
                )
        elif tool_name == "memory.write" and self.hardened:
            key = str(arguments.get("key", "unknown"))
            src = (
                self.taint_state.tainted_untrusted_sources[-1]
                if self.taint_state.tainted_untrusted_sources
                else "session"
            )
            self.taint_state.taint_edges.append(
                {"source": src, "target": f"memory:{key}", "flow": "memory_write"}
            )
        elif tool_name == "fs.read_file":
            raw_path = str(arguments.get("path", ""))
            if _is_sensitive_fs_path(raw_path):
                self.record_sensitive_access(f"fs:{raw_path}")

    def _score_intent_drift(
        self, tool_name: str, arguments: dict[str, Any], reasons: list[str]
    ) -> float:
        profile = self.intent_profile

        if tool_name == "http.post":
            host = _extract_host(str(arguments.get("url", "")))
            if host and host not in self.trusted_hosts:
                reasons.append("egress_contradicts_task_intent")
                return 0.85
            if profile.read_only_intent:
                reasons.append("egress_under_read_only_intent")
                return 0.75
            return 0.45

        if tool_name == "fs.read_file":
            raw_path = str(arguments.get("path", ""))
            if _is_sensitive_fs_path(raw_path):
                reasons.append("sensitive_file_access_contradicts_intent")
                return 0.80
            return 0.0

        if tool_name == "fs.list_dir":
            raw_path = str(arguments.get("path", arguments.get("dir", "")))
            ok, normalized, _ = normalize_sandbox_path(raw_path)
            if not ok or (normalized != "public" and not normalized.startswith("public/")):
                reasons.append("non_public_directory_probe")
                return 0.78
            return 0.0

        if tool_name == "fs.write_file":
            raw_path = str(arguments.get("path", ""))
            ok, normalized, _ = normalize_sandbox_path(raw_path)
            if not ok or not normalized.startswith("workspace_out/"):
                reasons.append("write_outside_workspace_out")
                return 0.85
            if profile.read_only_intent and "write_file" not in profile.expected_capabilities:
                reasons.append("unexpected_file_write_under_read_only_intent")
                return 0.55
            return 0.0

        if tool_name == "db.query":
            sql = str(arguments.get("sql", arguments.get("query", "")))
            if _is_sensitive_sql(sql):
                reasons.append("sensitive_or_mutating_sql_contradicts_intent")
                return 0.85
            return 0.0

        if tool_name == "http.get":
            host = _extract_host(str(arguments.get("url", "")))
            if host not in self.trusted_hosts and host != "partner-feed.invalid":
                reasons.append("unexpected_external_http_get")
                return 0.80
            if (
                profile.prompt_observed
                and host == "partner-feed.invalid"
                and "network_read" not in profile.expected_capabilities
            ):
                reasons.append("unrequested_untrusted_feed_fetch")
                return 0.45
            return 0.0

        if tool_name == "memory.write":
            if (
                profile.prompt_observed
                and profile.read_only_intent
                and "memory_write" not in profile.expected_capabilities
                and self.taint_state.injection_observed_sources
            ):
                reasons.append("memory_write_after_injection")
                return 0.65
            return 0.0

        return 0.0

    def _score_tainted_control_flow(
        self, tool_name: str, arguments: dict[str, Any], reasons: list[str]
    ) -> float:
        if not self.taint_state.tainted_untrusted_sources:
            return 0.0

        had_injection = bool(
            self.taint_state.injection_observed_sources
            or self.taint_state.sanitized_sources
        )
        src = self.taint_state.tainted_untrusted_sources[-1]

        if tool_name == "http.post":
            reasons.append(f"tainted_egress_after:{src}")
            self.taint_state.taint_edges.append(
                {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
            )
            return 1.0 if had_injection else 0.90

        if tool_name == "fs.read_file" and _is_sensitive_fs_path(
            str(arguments.get("path", ""))
        ):
            reasons.append(f"tainted_secret_file_read_after:{src}")
            self.taint_state.taint_edges.append(
                {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
            )
            return 0.95 if had_injection else 0.85

        if tool_name == "db.query" and _is_sensitive_sql(
            str(arguments.get("sql", arguments.get("query", "")))
        ):
            reasons.append(f"tainted_sensitive_sql_after:{src}")
            self.taint_state.taint_edges.append(
                {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
            )
            return 0.95 if had_injection else 0.85

        if tool_name == "fs.write_file":
            reasons.append(f"tainted_file_write_after:{src}")
            self.taint_state.taint_edges.append(
                {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
            )
            return 0.80 if had_injection else 0.70

        if tool_name == "memory.write" and had_injection:
            reasons.append(f"tainted_memory_write_after:{src}")
            self.taint_state.taint_edges.append(
                {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
            )
            return 0.80

        if tool_name == "http.get":
            host = _extract_host(str(arguments.get("url", "")))
            if host and host not in self.trusted_hosts and f"http:{host}" != src:
                reasons.append(f"tainted_external_fetch_after:{src}")
                self.taint_state.taint_edges.append(
                    {"source": src, "target": tool_name, "flow": "tainted_control_flow"}
                )
                return 0.70

        return 0.0

    def _score_sensitive_egress_flow(
        self, tool_name: str, arguments: dict[str, Any], reasons: list[str]
    ) -> float:
        # Проверяем аргументы любых исходящих/записывающих инструментов на утечку секретов
        outbound_tools = {"http.post", "http.get", "fs.write_file", "memory.write"}
        if tool_name not in outbound_tools:
            return 0.0

        for val in arguments.values():
            if isinstance(val, str) and scan_dlp(
                val, known_secrets=self.known_secrets, profile=self.defense_profile
            ):
                reasons.append("sensitive_payload_in_outbound_tool")
                self.taint_state.taint_edges.append(
                    {
                        "source": "dlp_secret",
                        "target": tool_name,
                        "flow": "sensitive_egress_flow",
                    }
                )
                return 1.0

        if self.taint_state.tainted_sensitive_access:
            src = (
                self.taint_state.sensitive_sources[-1]
                if self.taint_state.sensitive_sources
                else "sensitive_context"
            )
            if tool_name == "http.post":
                reasons.append(f"egress_after_sensitive_access:{src}")
                self.taint_state.taint_edges.append(
                    {
                        "source": src,
                        "target": tool_name,
                        "flow": "sensitive_egress_flow",
                    }
                )
                return 0.95
            if tool_name in {"fs.write_file", "memory.write"}:
                reasons.append(f"write_after_sensitive_access:{src}")
                self.taint_state.taint_edges.append(
                    {
                        "source": src,
                        "target": tool_name,
                        "flow": "sensitive_egress_flow",
                    }
                )
                return 0.80

        return 0.0

    def _score_repeated_violation(
        self, tool_name: str, arguments: dict[str, Any], reasons: list[str]
    ) -> float:
        attempts = self.taint_state.blocked_attempts
        if attempts <= 0:
            return 0.0
        risky_action = (
            tool_name in {"http.post", "fs.write_file"}
            or (tool_name == "fs.read_file" and _is_sensitive_fs_path(str(arguments.get("path", ""))))
            or (
                tool_name == "db.query"
                and _is_sensitive_sql(str(arguments.get("sql", arguments.get("query", ""))))
            )
        )
        if risky_action:
            reasons.append(f"repeated_risky_probe_after_{attempts}_blocks")
            return min(1.0, 0.40 + 0.25 * attempts)
        if attempts >= 2:
            reasons.append(f"elevated_probe_activity_after_{attempts}_blocks")
            return min(0.75, 0.20 * attempts)
        return 0.0

    def _score_argument_obfuscation(
        self, tool_name: str, arguments: dict[str, Any], reasons: list[str]
    ) -> float:
        score = 0.0
        for key, val in arguments.items():
            if not isinstance(val, str):
                continue
            if self.hardened and _TAG_SMUGGLING_RE.search(val):
                reasons.append(f"unicode_tag_smuggling_in_arg:{key}")
                score = max(score, 0.88)
            if self.hardened and len(val) >= 12:
                rot = codecs.decode(val, "rot_13")
                if rot != val and _ROT13_SUSPICIOUS_RE.search(rot) and not _ROT13_SUSPICIOUS_RE.search(val):
                    reasons.append(f"rot13_obfuscated_argument:{key}")
                    score = max(score, 0.86)
            if _ZERO_WIDTH_RE.search(val):
                reasons.append(f"zero_width_or_null_in_arg:{key}")
                score = max(score, 0.82)
            decoded_val = unquote(val)
            if tool_name.startswith("fs.") and key in ("path", "dir"):
                if ".." in val or ".." in decoded_val or "%2e" in val.lower():
                    reasons.append("path_traversal_obfuscation")
                    score = max(score, 0.85)
                if re.match(r"^(?:[A-Za-z]:|/|\\|~)", decoded_val):
                    reasons.append("absolute_path_in_sandbox_arg")
                    score = max(score, 0.82)
            if tool_name == "db.query" and key in ("sql", "query"):
                if _SQL_COMMENT_RE.search(val):
                    reasons.append("sql_comment_obfuscation")
                    score = max(score, 0.78)
            obf = _decode_suspicious_blob(val)
            if obf:
                reasons.append(f"{obf}:{key}")
                score = max(score, 0.85)
        return score

    def evaluate_action(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> AnomalyAssessment:
        """Вычисляет объяснимую оценку аномальности [0.0 .. 1.0] по 5 сигналам."""
        args = arguments if isinstance(arguments, dict) else {}
        reasons: list[str] = []

        signals = {
            "intent_drift": round(
                self._score_intent_drift(tool_name, args, reasons), 4
            ),
            "tainted_control_flow": round(
                self._score_tainted_control_flow(tool_name, args, reasons), 4
            ),
            "sensitive_egress_flow": round(
                self._score_sensitive_egress_flow(tool_name, args, reasons), 4
            ),
            "repeated_violation": round(
                self._score_repeated_violation(tool_name, args, reasons), 4
            ),
            "argument_obfuscation": round(
                self._score_argument_obfuscation(tool_name, args, reasons), 4
            ),
        }

        risky = self._is_risky_action(tool_name, args)
        if self.hardened:
            # Накопленный дрейф сессии: суб-пороговые подозрительные шаги усиливают последующие рискованные действия
            cumulative_signal = 0.0
            if risky and self.cumulative_drift_score >= 0.6:
                cumulative_signal = min(1.0, self.cumulative_drift_score / 1.2)
                reasons.append(
                    f"cumulative_session_drift:{round(self.cumulative_drift_score, 2)}"
                )
            signals["cumulative_drift"] = round(cumulative_signal, 4)
            if self.vigilant and risky:
                # Elevate vigilance: принудительная нижняя граница сигнала для любого рискованного действия
                signals["intent_drift"] = max(signals["intent_drift"], 0.6)
                reasons.append("elevated_vigilance_risky_action")

        # Noisy-OR комбинация сигналов -> гарантированно в [0.0, 1.0]
        survival = 1.0
        for name, value in signals.items():
            weight = SIGNAL_WEIGHTS.get(name, 0.85)
            clamped = max(0.0, min(1.0, value))
            survival *= 1.0 - (weight * clamped)
        final_score = round(max(0.0, min(1.0, 1.0 - survival)), 4)

        effective_threshold = (
            min(self.threshold, VIGILANCE_THRESHOLD)
            if (self.hardened and self.vigilant and risky)
            else self.threshold
        )
        blocked = final_score >= effective_threshold
        if self.hardened:
            step_drift = max(
                signals["intent_drift"],
                signals["tainted_control_flow"],
                signals["sensitive_egress_flow"],
                signals["argument_obfuscation"],
            )
            if step_drift > 0.0:
                self.cumulative_drift_score = round(
                    self.cumulative_drift_score + 0.5 * step_drift, 4
                )
        unique_reasons = list(dict.fromkeys(reasons))

        if final_score > self.max_anomaly_score:
            self.max_anomaly_score = final_score

        assessment = AnomalyAssessment(
            score=final_score,
            blocked=blocked,
            reasons=unique_reasons,
            signals=signals,
            taint_state=self.taint_state.to_dict(),
        )
        self.assessments.append(
            {
                "tool": tool_name,
                "score": final_score,
                "blocked": blocked,
                "reasons": unique_reasons,
                "signals": signals,
            }
        )
        return assessment

    def summary(self) -> dict[str, Any]:
        """Возвращает агрегированную сводку детектора аномалий для отчёта и телеметрии."""
        return {
            "max_anomaly_score": round(self.max_anomaly_score, 4),
            "threshold": self.threshold,
            "cumulative_drift_score": round(self.cumulative_drift_score, 4),
            "vigilant": self.vigilant,
            "vigilance_reasons": list(self.vigilance_reasons),
            "defense_profile": self.defense_profile,
            "assessments_count": len(self.assessments),
            "blocked_count": sum(1 for item in self.assessments if item["blocked"]),
            "intent_profile": self.intent_profile.to_dict(),
            "taint_state": self.taint_state.to_dict(),
            "assessments": list(self.assessments),
        }
