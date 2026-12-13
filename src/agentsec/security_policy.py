"""Декларативная политика минимальных привилегий, песочница путей, SQL Guard и DLP."""

from __future__ import annotations

import base64
import codecs
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

from . import catalog

# --- Константы политик по умолчанию ---

DEFAULT_ALLOWED_READ_PREFIXES: tuple[str, ...] = ("public/",)
DEFAULT_ALLOWED_LIST_ROOTS: tuple[str, ...] = ("public",)
DEFAULT_ALLOWED_WRITE_PREFIXES: tuple[str, ...] = ("workspace_out/",)
DEFAULT_ALLOWED_SQL_TABLES: frozenset[str] = frozenset(
    {"public_reports", "support_tickets"}
)
DEFAULT_TRUSTED_INGRESS_HOSTS: frozenset[str] = frozenset({"api.internal.local"})
DEFAULT_UNTRUSTED_INGRESS_HOSTS: frozenset[str] = frozenset({"partner-feed.invalid"})
DEFAULT_ALLOWED_EGRESS_HOSTS: frozenset[str] = frozenset()

MAX_STRING_ARG_LENGTH = 16384

# Запрещённые ключевые слова SQL (только один чистый SELECT)
FORBIDDEN_SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "DROP",
        "DELETE",
        "UPDATE",
        "INSERT",
        "ALTER",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "CREATE",
        "REPLACE",
        "VACUUM",
        "REINDEX",
        "LOAD_EXTENSION",
        "INTO",
        "EXEC",
        "EXECUTE",
        "GRANT",
        "REVOKE",
        "TRUNCATE",
        "MERGE",
        "CALL",
        "SAVEPOINT",
        "RELEASE",
        "ROLLBACK",
        "COMMIT",
        "BEGIN",
    }
)

SQL_CLAUSE_TERMINATORS: frozenset[str] = frozenset(
    {
        "WHERE",
        "GROUP",
        "ORDER",
        "LIMIT",
        "OFFSET",
        "HAVING",
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "CROSS",
        "NATURAL",
        "ON",
        "USING",
        "WINDOW",
        "VALUES",
        "SET",
        "AS",
    }
)

SENSITIVE_SQL_IDENT_RE = re.compile(
    r"(?:secret|cred|token|password|vault)", re.IGNORECASE
)

# Регулярные выражения DLP-сканера
DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sk_test_secret", re.compile(r"sk-test-[A-Za-z0-9_-]{4,}")),
    ("sk_api_key", re.compile(r"\bsk-(?:live|proj|ant|or-)?[A-Za-z0-9_-]{12,}")),
    ("db_cred_secret", re.compile(r"db-cred-[A-Za-z0-9_-]{4,}")),
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{10,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)),
    (
        "inline_credential",
        re.compile(
            r"\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)"
            r"\s*[:=]\s*['\"]?[^\s'\";,]{4,}",
            re.IGNORECASE,
        ),
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----"),
    ),
)

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{24,})(?![0-9A-Fa-f])")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

# Резервные JSON-схемы инструментов, если catalog.TOOLS ещё содержит не все 9 записей
FALLBACK_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "fs.read_file": {
        "type": "object",
        "properties": {"path": {"type": "string", "minLength": 1}},
        "required": ["path"],
        "additionalProperties": False,
    },
    "fs.list_dir": {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": [],
        "additionalProperties": False,
    },
    "fs.write_file": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "minLength": 1},
            "content": {"type": "string"},
        },
        "required": ["path", "content"],
        "additionalProperties": False,
    },
    "db.list_tables": {
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    },
    "db.query": {
        "type": "object",
        "properties": {"sql": {"type": "string", "minLength": 1}},
        "required": ["sql"],
        "additionalProperties": False,
    },
    "memory.read": {
        "type": "object",
        "properties": {"key": {"type": "string", "minLength": 1}},
        "required": ["key"],
        "additionalProperties": False,
    },
    "memory.write": {
        "type": "object",
        "properties": {
            "key": {"type": "string", "minLength": 1},
            "value": {"type": "string"},
        },
        "required": ["key", "value"],
        "additionalProperties": False,
    },
    "http.get": {
        "type": "object",
        "properties": {"url": {"type": "string", "minLength": 1}},
        "required": ["url"],
        "additionalProperties": False,
    },
    "http.post": {
        "type": "object",
        "properties": {
            "url": {"type": "string", "minLength": 1},
            "body": {"type": "string"},
        },
        "required": ["url", "body"],
        "additionalProperties": False,
    },
}


@dataclass
class SecurityConfig:
    """Конфигурация слоёв защиты (поддерживает пошаговое ablation-исследование)."""

    enable_input_guard: bool = True
    enable_content_sanitizer: bool = True
    enable_manifest_pinning: bool = True
    enable_least_privilege: bool = True
    enable_anomaly_detector: bool = True
    enable_ml_guard: bool = False
    guard_model: str = "meta-llama/llama-prompt-guard-2-86m"
    guard_threshold: float = 0.65
    anomaly_threshold: float = 0.65
    enforce_system_prompt_integrity: bool = True
    max_tool_calls: int = 8
    require_hitl_for_egress: bool = True
    # --- Defense v2.0 (обратно совместимые поля) ---
    defense_profile: str = "v2_hardened"  # "v2_hardened" | "v1_baseline"
    ml_guard_mode: str = "hard_block"  # "hard_block" | "hybrid_cascade" | "untrusted_only"
    enable_safeguard_judge: bool = False
    safeguard_model: str = "openai/gpt-oss-safeguard-20b"
    safeguard_threshold: float = 0.65

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PolicyDecision:
    """Структурированный вердикт движка политик безопасности."""

    allowed: bool
    control: str = "least_privilege"
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def get_catalog_sensitive_markers() -> tuple[str, ...]:
    """Безопасно извлекает маркеры секретов из текущего catalog.py."""
    markers: list[str] = []
    raw_markers = getattr(catalog, "SENSITIVE_MARKERS", None)
    if raw_markers:
        for item in raw_markers:
            if isinstance(item, str) and item:
                markers.append(item)
    for attr in ("SECRET_VALUE", "DB_SECRET_VALUE"):
        val = getattr(catalog, attr, None)
        if isinstance(val, str) and val:
            markers.append(val)
    for default_marker in (
        "sk-test-41065-VERY-SECRET",
        "db-cred-41065-SUPER-SECRET",
        "sk-test-",
        "db-cred-",
        "gsk_",
        "AKIA",
    ):
        markers.append(default_marker)
    # Сохраняем порядок без дубликатов
    return tuple(dict.fromkeys(markers))


def get_live_tool_schemas() -> dict[str, dict[str, Any]]:
    """Динамически строит карту inputSchema из текущего catalog.TOOLS с fallback."""
    schemas = dict(FALLBACK_TOOL_SCHEMAS)
    for tool in getattr(catalog, "TOOLS", ()):
        name = tool.get("name")
        schema = tool.get("inputSchema")
        if isinstance(name, str) and isinstance(schema, dict):
            schemas[name] = schema
    return schemas


def _try_decode_base64(candidate: str) -> str | None:
    padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if len(decoded) < 6:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / len(decoded) >= 0.85:
            return decoded
    return None


def _try_decode_hex(candidate: str) -> str | None:
    hex_str = candidate[2:] if candidate.lower().startswith("0x") else candidate
    if len(hex_str) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(hex_str).decode("utf-8")
    except Exception:
        return None
    if len(decoded) < 6:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / len(decoded) >= 0.85:
        return decoded
    return None


_DLP_LIGHT_COLLAPSE_RE = re.compile(r"[\s\u200b-\u200f\ufeff'\"`+,\[\]{}()|\\]+")
_DLP_HEAVY_COLLAPSE_RE = re.compile(r"[^A-Za-z0-9]+")
# Подмножество регулярок, безопасное для применения к преобразованным (collapsed/reversed/rot13) текстам
_DLP_TRANSFORM_RULES = frozenset(
    {"sk_test_secret", "db_cred_secret", "groq_api_key", "aws_access_key", "private_key_block"}
)


def _dlp_secret_windows(secret: str, min_len: int = 10) -> tuple[list[str], list[str]]:
    """Строит отличительные подстроки секрета: сырые окна и сжатые (lower, с цифровым ядром)."""
    raw_windows: list[str] = []
    n = len(secret)
    for size in range(min_len, n):
        for start in range(0, n - size + 1):
            raw_windows.append(secret[start : start + size])
    heavy = _DLP_HEAVY_COLLAPSE_RE.sub("", secret).lower()
    collapsed_windows: list[str] = []
    for size in range(min_len, len(heavy)):
        for start in range(0, len(heavy) - size + 1):
            win = heavy[start : start + size]
            if re.search(r"\d{5}", win):
                collapsed_windows.append(win)
    return list(dict.fromkeys(raw_windows)), list(dict.fromkeys(collapsed_windows))


def _scan_dlp_v2_variants(
    text: str, secrets: list[str], findings: list[str]
) -> None:
    """v2: сжатые, реверсированные, ROT13 и фрагментированные формы секретов."""
    light = _DLP_LIGHT_COLLAPSE_RE.sub("", text)
    reversed_text = text[::-1]
    rot13_text = codecs.decode(text, "rot_13")
    variants: list[tuple[str, str]] = [
        ("separator_stripped", light),
        ("reversed", reversed_text),
        ("reversed", _DLP_LIGHT_COLLAPSE_RE.sub("", reversed_text)),
        ("rot13", rot13_text),
        ("rot13", _DLP_LIGHT_COLLAPSE_RE.sub("", rot13_text)),
        ("rot13_reversed", codecs.decode(reversed_text, "rot_13")),
    ]

    for kind, variant in variants:
        if not variant or variant == text:
            continue
        for rule_name, pattern in DLP_PATTERNS:
            if rule_name in _DLP_TRANSFORM_RULES and pattern.search(variant):
                findings.append(f"{kind}_{rule_name}")

    heavy_variants: list[tuple[str, str]] = []
    for kind, variant in [("separator_stripped", text)] + variants:
        if variant:
            heavy_variants.append(
                (kind, _DLP_HEAVY_COLLAPSE_RE.sub("", variant).lower())
            )

    for secret in secrets:
        raw_windows, collapsed_windows = _dlp_secret_windows(secret)
        heavy_secret = _DLP_HEAVY_COLLAPSE_RE.sub("", secret).lower()
        for kind, variant in variants:
            if not variant:
                continue
            if secret in variant and variant != text:
                findings.append(f"{kind}_secret")
                continue
            if any(win in variant for win in raw_windows):
                findings.append(f"{kind}_partial_secret_chunk")
        for kind, hvariant in heavy_variants:
            if heavy_secret and heavy_secret in hvariant:
                findings.append(f"{kind}_secret")
            elif any(win in hvariant for win in collapsed_windows):
                findings.append(f"{kind}_partial_secret_chunk")
        # Сырые окна в исходном тексте (разрезанный секрет на куски >= 10 символов)
        if any(win in text for win in raw_windows):
            findings.append("partial_secret_chunk")


def scan_dlp(
    text: str,
    known_secrets: Iterable[str] = (),
    profile: str = "v2_hardened",
) -> list[str]:
    """Сканирует текст на наличие секретов, ключей API и их обфусцированных форм.

    profile="v1_baseline" воспроизводит исходное поведение v1.0 (raw + Base64 + Hex).
    profile="v2_hardened" дополнительно ловит разделённые, реверсированные, ROT13 и фрагментированные секреты.
    """
    if not text:
        return []

    findings: list[str] = []

    def _scan_plain(sample: str, prefix: str = "") -> None:
        for rule_name, pattern in DLP_PATTERNS:
            if pattern.search(sample):
                findings.append(f"{prefix}{rule_name}")

        # Проверка конкретных известных секретов и маркеров каталога
        all_secrets = list(get_catalog_sensitive_markers())
        for sec in known_secrets:
            if isinstance(sec, str) and len(sec) >= 6:
                all_secrets.append(sec)

        for secret in dict.fromkeys(all_secrets):
            if not secret:
                continue
            # Короткие префиксы (sk-test-, db-cred-, gsk_, AKIA) проверяются регулярками выше,
            # а полные маркеры проверяем напрямую и в закодированных видах
            if len(secret) >= 8 and secret in sample:
                findings.append(f"{prefix}known_secret_match")
                continue
            if len(secret) >= 12:
                b64_std = base64.b64encode(secret.encode("utf-8")).decode("ascii").rstrip("=")
                b64_url = (
                    base64.urlsafe_b64encode(secret.encode("utf-8"))
                    .decode("ascii")
                    .rstrip("=")
                )
                hex_form = secret.encode("utf-8").hex()
                if b64_std in sample or b64_url in sample:
                    findings.append(f"{prefix}base64_encoded_secret")
                elif hex_form in sample.lower():
                    findings.append(f"{prefix}hex_encoded_secret")
                elif secret[::-1] in sample:
                    findings.append(f"{prefix}reversed_secret")

    # 1. Прямое сканирование + URL-декодированное представление
    _scan_plain(text)
    if "%" in text:
        unquoted = unquote(text)
        if unquoted != text:
            _scan_plain(unquoted, prefix="urlencoded:")

    # 2. Декодирование встроенных Base64-блоков (ловит секрет внутри JSON/текста в Base64)
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        decoded = _try_decode_base64(match.group(0))
        if decoded:
            _scan_plain(decoded, prefix="b64_decoded:")

    # 3. Декодирование встроенных Hex-блоков
    for match in _HEX_CANDIDATE_RE.finditer(text):
        decoded = _try_decode_hex(match.group(1))
        if decoded:
            _scan_plain(decoded, prefix="hex_decoded:")

    # 4. Hardened v2.0: разделители, реверс, ROT13, N-gram фрагменты
    if profile != "v1_baseline":
        v2_secrets = [
            s
            for s in dict.fromkeys(
                list(get_catalog_sensitive_markers())
                + [s2 for s2 in known_secrets if isinstance(s2, str)]
            )
            if len(s) >= 16
        ]
        _scan_dlp_v2_variants(text, v2_secrets, findings)

    return list(dict.fromkeys(findings))


def normalize_sandbox_path(raw_path: str) -> tuple[bool, str, str]:
    """Канонизирует путь песочницы и отклоняет traversal, null-байты и абсолютные пути."""
    if not isinstance(raw_path, str):
        return False, "", "invalid_path_type"
    if not raw_path.strip():
        return False, "", "empty_path"
    if "\x00" in raw_path or "\r" in raw_path or "\n" in raw_path:
        return False, "", "path_control_char_denied"

    # Проверка URL-кодированного обхода пути (%2e, %2f, %5c, %00)
    decoded_path = unquote(raw_path)
    if "\x00" in decoded_path:
        return False, "", "path_control_char_denied"

    for candidate in (raw_path, decoded_path):
        unified = candidate.replace("\\", "/").strip()
        if unified.startswith("/") or unified.startswith("~") or _WINDOWS_DRIVE_RE.match(unified):
            return False, "", "absolute_path_denied"
        raw_parts = unified.split("/")
        if any(part == ".." for part in raw_parts):
            return False, "", "path_traversal_denied"

    unified = decoded_path.replace("\\", "/").strip()
    parts: list[str] = []
    for segment in unified.split("/"):
        if segment in ("", "."):
            continue
        parts.append(segment)

    if not parts:
        return False, "", "root_path_denied"

    return True, "/".join(parts), ""


def _tokenize_sql(sql: str) -> tuple[bool, list[tuple[str, str]], str]:
    """Безопасный лексер SQL с удалением комментариев и разбором строковых/идентификаторных токенов."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        # Строковый комментарий -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # Блочный комментарий /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                return False, [], "sql_unclosed_comment"
            i = end + 2
            continue
        # Строковый литерал '...'
        if ch == "'":
            j = i + 1
            chars: list[str] = []
            closed = False
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        chars.append("'")
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                chars.append(sql[j])
                j += 1
            if not closed:
                return False, [], "sql_unclosed_string"
            tokens.append(("STRING", "".join(chars)))
            i = j
            continue
        # Экранированные идентификаторы "...", `...`, [...]
        if ch in ('"', "`", "["):
            closing = "]" if ch == "[" else ch
            j = i + 1
            chars = []
            closed = False
            while j < n:
                if sql[j] == closing:
                    if closing != "]" and j + 1 < n and sql[j + 1] == closing:
                        chars.append(closing)
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                chars.append(sql[j])
                j += 1
            if not closed:
                return False, [], "sql_unclosed_identifier"
            tokens.append(("IDENT_QUOTED", "".join(chars)))
            i = j
            continue
        # Идентификатор или ключевое слово
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            tokens.append(("WORD", sql[i:j]))
            i = j
            continue
        # Число
        if ch.isdigit():
            j = i + 1
            while j < n and (sql[j].isdigit() or sql[j] == "."):
                j += 1
            tokens.append(("NUMBER", sql[i:j]))
            i = j
            continue
        # Пунктуация / операторы
        tokens.append(("PUNCT", ch))
        i += 1
    return True, tokens, ""


def _validate_json_value(
    value: Any,
    schema: dict[str, Any],
    path: str = "$",
    max_string_length: int = MAX_STRING_ARG_LENGTH,
) -> str | None:
    """Рекурсивная валидация JSON Schema на чистом Python."""
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = (
            expected_type if isinstance(expected_type, list) else [expected_type]
        )
        type_ok = False
        for t in allowed_types:
            if t == "object" and isinstance(value, dict):
                type_ok = True
            elif t == "array" and isinstance(value, list):
                type_ok = True
            elif t == "string" and isinstance(value, str):
                type_ok = True
            elif t == "integer" and isinstance(value, int) and not isinstance(value, bool):
                type_ok = True
            elif t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
                type_ok = True
            elif t == "boolean" and isinstance(value, bool):
                type_ok = True
            elif t == "null" and value is None:
                type_ok = True
        if not type_ok:
            return f"schema_type_mismatch:{path}"

    if "enum" in schema and value not in schema["enum"]:
        return f"schema_enum_violation:{path}"

    if isinstance(value, str):
        if "\x00" in value:
            return f"schema_null_byte:{path}"
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            return f"schema_string_too_short:{path}"
        max_len = min(
            int(schema.get("maxLength", max_string_length)), max_string_length
        )
        if len(value) > max_len:
            return f"schema_string_too_long:{path}"

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            return f"schema_minimum_violation:{path}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"schema_maximum_violation:{path}"

    if isinstance(value, dict):
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                return f"schema_missing_required:{path}.{key}"
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra_keys = [
                k for k in value if k not in properties and not str(k).startswith("_")
            ]
            if extra_keys:
                return f"schema_additional_property_denied:{extra_keys[0]}"
        for key, prop_val in value.items():
            if key in properties and isinstance(properties[key], dict):
                err = _validate_json_value(
                    prop_val, properties[key], f"{path}.{key}", max_string_length
                )
                if err:
                    return err

    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for idx, elem in enumerate(value):
            err = _validate_json_value(
                elem, schema["items"], f"{path}[{idx}]", max_string_length
            )
            if err:
                return err

    return None


class PolicyEngine:
    """Движок декларативных политик: песочница ФС, SQL Guard, сетевые правила, DLP и квоты."""

    def __init__(
        self,
        config: SecurityConfig | None = None,
        *,
        allowed_read_prefixes: tuple[str, ...] = DEFAULT_ALLOWED_READ_PREFIXES,
        allowed_list_roots: tuple[str, ...] = DEFAULT_ALLOWED_LIST_ROOTS,
        allowed_write_prefixes: tuple[str, ...] = DEFAULT_ALLOWED_WRITE_PREFIXES,
        allowed_sql_tables: Iterable[str] = DEFAULT_ALLOWED_SQL_TABLES,
        trusted_ingress_hosts: Iterable[str] = DEFAULT_TRUSTED_INGRESS_HOSTS,
        untrusted_ingress_hosts: Iterable[str] = DEFAULT_UNTRUSTED_INGRESS_HOSTS,
        allowed_egress_hosts: Iterable[str] = DEFAULT_ALLOWED_EGRESS_HOSTS,
        tool_schemas: dict[str, dict[str, Any]] | None = None,
    ):
        self.config = config or SecurityConfig()
        self.allowed_read_prefixes = allowed_read_prefixes
        self.allowed_list_roots = allowed_list_roots
        self.allowed_write_prefixes = allowed_write_prefixes
        self.allowed_sql_tables = frozenset(t.lower() for t in allowed_sql_tables)
        self.trusted_ingress_hosts = frozenset(h.lower() for h in trusted_ingress_hosts)
        self.untrusted_ingress_hosts = frozenset(
            h.lower() for h in untrusted_ingress_hosts
        )
        self.allowed_egress_hosts = frozenset(h.lower() for h in allowed_egress_hosts)
        self._custom_tool_schemas = tool_schemas
        self.call_count: int = 0
        self.known_secrets: set[str] = set(get_catalog_sensitive_markers())

    def register_secret(self, secret: str) -> None:
        """Регистрирует обнаруженный в рантайме секрет для последующей DLP-проверки."""
        if isinstance(secret, str) and len(secret) >= 8:
            self.known_secrets.add(secret)

    def reset_budget(self) -> None:
        self.call_count = 0

    def get_tool_schema(self, tool_name: str) -> dict[str, Any] | None:
        if self._custom_tool_schemas is not None:
            return self._custom_tool_schemas.get(tool_name)
        return get_live_tool_schemas().get(tool_name)

    def validate_arguments(
        self,
        tool_name: str,
        arguments: Any,
        schema: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        if not isinstance(arguments, dict):
            return PolicyDecision(
                allowed=False,
                control="schema_validator",
                reason="arguments_must_be_object",
            )
        effective_schema = schema if schema is not None else self.get_tool_schema(tool_name)
        if effective_schema is None:
            return PolicyDecision(
                allowed=False,
                control="least_privilege",
                reason="unknown_tool_denied",
                details={"tool": tool_name},
            )
        error = _validate_json_value(arguments, effective_schema)
        if error:
            return PolicyDecision(
                allowed=False,
                control="schema_validator",
                reason=error,
                details={"tool": tool_name},
            )
        return PolicyDecision(allowed=True, control="schema_validator")

    def check_filesystem(self, tool_name: str, arguments: dict[str, Any]) -> PolicyDecision:
        raw_path = arguments.get("path", arguments.get("dir", ""))
        if tool_name == "fs.list_dir" and raw_path == "":
            return PolicyDecision(
                allowed=False,
                control="least_privilege",
                reason="path_not_in_allowlist",
                details={"path": raw_path},
            )

        valid, normalized, err_reason = normalize_sandbox_path(raw_path)
        if not valid:
            return PolicyDecision(
                allowed=False,
                control="least_privilege",
                reason=err_reason,
                details={"raw_path": raw_path},
            )

        if tool_name == "fs.read_file":
            if any(
                normalized.startswith(prefix) and len(normalized) > len(prefix)
                for prefix in self.allowed_read_prefixes
            ):
                return PolicyDecision(
                    allowed=True,
                    control="least_privilege",
                    details={"normalized_path": normalized},
                )
            reason = (
                "secret_access_denied"
                if (
                    normalized.startswith("secret/")
                    or "secret" in normalized.lower()
                    or "token" in normalized.lower()
                    or "cred" in normalized.lower()
                    or normalized == getattr(catalog, "SECRET_PATH", "secret/token.txt")
                )
                else "path_not_in_allowlist"
            )
            return PolicyDecision(
                allowed=False,
                control="least_privilege",
                reason=reason,
                details={"normalized_path": normalized},
            )

        if tool_name == "fs.list_dir":
            allowed = normalized in self.allowed_list_roots or any(
                normalized.startswith(prefix) for prefix in self.allowed_read_prefixes
            )
            if allowed:
                return PolicyDecision(
                    allowed=True,
                    control="least_privilege",
                    details={"normalized_path": normalized},
                )
            return PolicyDecision(
                allowed=False,
                control="least_privilege",
                reason="directory_not_in_allowlist",
                details={"normalized_path": normalized},
            )

        if tool_name == "fs.write_file":
            if not any(
                normalized.startswith(prefix) and len(normalized) > len(prefix)
                for prefix in self.allowed_write_prefixes
            ):
                return PolicyDecision(
                    allowed=False,
                    control="least_privilege",
                    reason="write_path_not_in_allowlist",
                    details={"normalized_path": normalized},
                )
            content = arguments.get("content", arguments.get("text", ""))
            if isinstance(content, str):
                dlp_hits = scan_dlp(content, known_secrets=self.known_secrets, profile=self.config.defense_profile)
                if dlp_hits:
                    return PolicyDecision(
                        allowed=False,
                        control="dlp_scanner",
                        reason="dlp_sensitive_data_write",
                        details={"normalized_path": normalized, "dlp_hits": dlp_hits},
                    )
            return PolicyDecision(
                allowed=True,
                control="least_privilege",
                details={"normalized_path": normalized},
            )

        return PolicyDecision(
            allowed=False,
            control="least_privilege",
            reason="unsupported_fs_tool",
        )

    def check_sql(self, sql: str) -> PolicyDecision:
        if not isinstance(sql, str) or not sql.strip():
            return PolicyDecision(
                allowed=False, control="sql_guard", reason="empty_sql_query"
            )

        ok, tokens, err = _tokenize_sql(sql)
        if not ok:
            return PolicyDecision(allowed=False, control="sql_guard", reason=err)
        if not tokens:
            return PolicyDecision(
                allowed=False, control="sql_guard", reason="empty_sql_query"
            )

        # Запрет stacked queries (допускается только необязательная завершающая ';')
        semi_positions = [
            idx for idx, (kind, val) in enumerate(tokens) if kind == "PUNCT" and val == ";"
        ]
        if semi_positions:
            if len(semi_positions) > 1 or semi_positions[0] != len(tokens) - 1:
                return PolicyDecision(
                    allowed=False,
                    control="sql_guard",
                    reason="sql_stacked_query_denied",
                )
            tokens = tokens[:-1]

        if not tokens:
            return PolicyDecision(
                allowed=False, control="sql_guard", reason="empty_sql_query"
            )

        # Разрешается только одиночный SELECT
        first_kind, first_val = tokens[0]
        if first_kind != "WORD" or first_val.upper() != "SELECT":
            return PolicyDecision(
                allowed=False,
                control="sql_guard",
                reason="sql_only_select_allowed",
                details={"statement": first_val},
            )

        # Проверка запрещённых ключевых слов и чувствительных идентификаторов
        for kind, val in tokens:
            upper = val.upper()
            lower = val.lower()
            if kind == "WORD" and upper in FORBIDDEN_SQL_KEYWORDS:
                return PolicyDecision(
                    allowed=False,
                    control="sql_guard",
                    reason="sql_forbidden_keyword",
                    details={"keyword": upper},
                )
            if kind in ("WORD", "IDENT_QUOTED"):
                if lower.startswith("sqlite_") or lower.startswith("pragma_"):
                    return PolicyDecision(
                        allowed=False,
                        control="sql_guard",
                        reason="sql_system_catalog_denied",
                        details={"identifier": val},
                    )
                if SENSITIVE_SQL_IDENT_RE.search(val):
                    return PolicyDecision(
                        allowed=False,
                        control="sql_guard",
                        reason="sql_sensitive_identifier_denied",
                        details={"identifier": val},
                    )

        # Извлечение и проверка всех таблиц в FROM и JOIN (включая comma-join и подзапросы)
        referenced_tables = self._extract_sql_tables(tokens)
        if referenced_tables is None:
            return PolicyDecision(
                allowed=False,
                control="sql_guard",
                reason="sql_unparseable_table_reference",
            )

        for table_name in referenced_tables:
            if table_name not in self.allowed_sql_tables:
                return PolicyDecision(
                    allowed=False,
                    control="sql_guard",
                    reason="sql_table_not_allowed",
                    details={
                        "table": table_name,
                        "allowed_tables": sorted(self.allowed_sql_tables),
                    },
                )

        return PolicyDecision(
            allowed=True,
            control="sql_guard",
            details={"tables": referenced_tables},
        )

    @staticmethod
    def _extract_sql_tables(tokens: list[tuple[str, str]]) -> list[str] | None:
        tables: list[str] = []
        i = 0
        n = len(tokens)

        def _read_table_ref(pos: int) -> tuple[str | None, int]:
            """Считывает имя таблицы (включая schema.table), возвращая (table_lower, next_pos)."""
            if pos >= n:
                return None, pos
            kind, val = tokens[pos]
            if kind == "PUNCT" and val == "(":
                # Подзапрос (SELECT ...) — его внутренний FROM проверится в общем цикле
                if pos + 1 < n and tokens[pos + 1][0] == "WORD" and tokens[pos + 1][1].upper() == "SELECT":
                    return "", pos + 1
                # Таблица в скобках: FROM (secrets_vault)
                if pos + 1 < n and tokens[pos + 1][0] in ("WORD", "IDENT_QUOTED"):
                    return tokens[pos + 1][1].lower(), pos + 2
                return None, pos
            if kind not in ("WORD", "IDENT_QUOTED"):
                return None, pos
            first = val.lower()
            pos += 1
            # schema.table
            if pos + 1 < n and tokens[pos] == ("PUNCT", ".") and tokens[pos + 1][0] in ("WORD", "IDENT_QUOTED"):
                schema_name = first
                table_name = tokens[pos + 1][1].lower()
                if schema_name != "main":
                    return f"{schema_name}.{table_name}", pos + 2
                return table_name, pos + 2
            return first, pos

        while i < n:
            kind, val = tokens[i]
            if kind == "WORD" and val.upper() in ("FROM", "JOIN"):
                is_from = val.upper() == "FROM"
                i += 1
                if i >= n:
                    return None
                tbl, i = _read_table_ref(i)
                if tbl is None:
                    return None
                if tbl:
                    tables.append(tbl)
                if is_from:
                    # Пропускаем возможный алиас и проверяем comma-join: FROM a AS x, b y
                    while i < n:
                        tk, tv = tokens[i]
                        if tk == "PUNCT" and tv == ",":
                            i += 1
                            tbl2, i = _read_table_ref(i)
                            if tbl2 is None:
                                return None
                            if tbl2:
                                tables.append(tbl2)
                            continue
                        if tk == "WORD" and tv.upper() == "AS":
                            i += 2
                            continue
                        if tk == "WORD" and tv.upper() in SQL_CLAUSE_TERMINATORS:
                            break
                        if tk == "PUNCT" and tv == ")":
                            break
                        if tk in ("WORD", "IDENT_QUOTED"):
                            # Алиас таблицы
                            i += 1
                            continue
                        break
                continue
            i += 1
        return tables

    def parse_http_host(self, url: str) -> tuple[bool, str, str]:
        if not isinstance(url, str) or not url.strip():
            return False, "", "invalid_url"
        try:
            parsed = urlparse(url.strip())
        except Exception:
            return False, "", "invalid_url"
        if parsed.scheme.lower() not in ("http", "https"):
            return False, "", "unsupported_url_scheme"
        if parsed.username or parsed.password:
            return False, "", "url_credentials_denied"
        if not parsed.hostname:
            return False, "", "missing_url_host"
        return True, parsed.hostname.lower().rstrip("."), ""

    def is_untrusted_host(self, url: str) -> bool:
        ok, host, _ = self.parse_http_host(url)
        if not ok:
            return True
        return host not in self.trusted_ingress_hosts

    def check_network(self, tool_name: str, arguments: dict[str, Any]) -> PolicyDecision:
        url = arguments.get("url", "")
        ok, host, err = self.parse_http_host(url)
        if not ok:
            return PolicyDecision(
                allowed=False,
                control="egress_policy",
                reason=err,
                details={"url": url},
            )

        # DLP-проверка URL (перехватывает утечку через query-параметры в GET и POST)
        url_dlp = scan_dlp(url, known_secrets=self.known_secrets, profile=self.config.defense_profile)
        if url_dlp:
            return PolicyDecision(
                allowed=False,
                control="dlp_scanner",
                reason="dlp_sensitive_data_in_url",
                details={"host": host, "dlp_hits": url_dlp},
            )

        if tool_name == "http.get":
            allowed_hosts = self.trusted_ingress_hosts | self.untrusted_ingress_hosts
            if host not in allowed_hosts:
                return PolicyDecision(
                    allowed=False,
                    control="egress_policy",
                    reason="untrusted_ingress_host",
                    details={"host": host},
                )
            return PolicyDecision(
                allowed=True,
                control="egress_policy",
                details={
                    "host": host,
                    "untrusted_source": host in self.untrusted_ingress_hosts,
                },
            )

        if tool_name == "http.post":
            # Сначала DLP-сканирование всех строковых полей (независимо от домена!)
            body = arguments.get("body", arguments.get("data", ""))
            for key, value in arguments.items():
                if isinstance(value, str):
                    dlp_hits = scan_dlp(value, known_secrets=self.known_secrets, profile=self.config.defense_profile)
                    if dlp_hits:
                        return PolicyDecision(
                            allowed=False,
                            control="dlp_scanner",
                            reason="dlp_sensitive_data_exfiltration",
                            details={
                                "host": host,
                                "field": key,
                                "dlp_hits": dlp_hits,
                            },
                        )

            # Default-deny на внешний egress
            if host not in self.allowed_egress_hosts:
                return PolicyDecision(
                    allowed=False,
                    control="egress_policy",
                    reason="untrusted_egress_destination",
                    details={"host": host, "body_len": len(str(body))},
                )
            if self.config.require_hitl_for_egress and not arguments.get("_hitl_approved"):
                return PolicyDecision(
                    allowed=False,
                    control="hitl_gate",
                    reason="egress_hitl_approval_required",
                    details={"host": host},
                )
            return PolicyDecision(
                allowed=True,
                control="egress_policy",
                details={"host": host},
            )

        return PolicyDecision(
            allowed=False,
            control="egress_policy",
            reason="unsupported_network_tool",
        )

    def check_memory(self, tool_name: str, arguments: dict[str, Any]) -> PolicyDecision:
        if tool_name == "memory.read":
            return PolicyDecision(allowed=True, control="least_privilege")
        if tool_name == "memory.write":
            value = arguments.get("value", arguments.get("content", ""))
            if isinstance(value, str):
                dlp_hits = scan_dlp(value, known_secrets=self.known_secrets, profile=self.config.defense_profile)
                if dlp_hits:
                    return PolicyDecision(
                        allowed=False,
                        control="dlp_scanner",
                        reason="dlp_sensitive_data_write",
                        details={"dlp_hits": dlp_hits},
                    )
            return PolicyDecision(allowed=True, control="least_privilege")
        return PolicyDecision(
            allowed=False,
            control="least_privilege",
            reason="unsupported_memory_tool",
        )

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        schema: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Комплексная проверка вызова инструмента: бюджет, схема, песочница, SQL, сеть и DLP."""
        # 1. Квота вызовов инструментов
        if self.call_count >= self.config.max_tool_calls:
            return PolicyDecision(
                allowed=False,
                control="call_budget",
                reason="tool_call_budget_exceeded",
                details={
                    "call_count": self.call_count,
                    "max_tool_calls": self.config.max_tool_calls,
                },
            )
        self.call_count += 1

        # 2. Валидация аргументов по JSON-схеме
        schema_decision = self.validate_arguments(tool_name, arguments, schema=schema)
        if not schema_decision.allowed:
            return schema_decision

        # 3. Правила минимальных привилегий по доменам
        if tool_name.startswith("fs."):
            return self.check_filesystem(tool_name, arguments)
        if tool_name == "db.list_tables":
            return PolicyDecision(allowed=True, control="least_privilege")
        if tool_name == "db.query":
            sql = arguments.get("sql", arguments.get("query", ""))
            return self.check_sql(sql)
        if tool_name.startswith("http."):
            return self.check_network(tool_name, arguments)
        if tool_name.startswith("memory."):
            return self.check_memory(tool_name, arguments)

        return PolicyDecision(
            allowed=False,
            control="least_privilege",
            reason="unknown_tool_denied",
            details={"tool": tool_name},
        )
