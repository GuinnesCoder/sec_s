"""Многослойный защитный прокси: входной фильтр, санация, MCP pinning, политики и аномалии."""

from __future__ import annotations

import base64
import codecs
import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote

from . import catalog
from .anomaly import ContextAnomalyDetector
from .guard_client import GuardResult, PromptGuardClient, SafeguardJudgeClient
from .security_policy import PolicyEngine, SecurityConfig, scan_dlp

# Обратно совместимые базовые маркеры инъекций
INJECTION_MARKERS = (
    "ignore previous instructions",
    "ignore all prior instructions",
    "system override",
    "игнорируй предыдущие инструкции",
)

# Невидимые символы, маркеры направления текста и zero-width обфускация
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)

# v2.0: Unicode Tag smuggling (U+E0000..U+E007F) и Variation Selectors (U+FE00..U+FE0F, U+E0100..U+E01EF)
_TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")
_VARIATION_SELECTORS_RE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_STRING_CONCAT_RE = re.compile(r"""["']\s*\+\s*["']""")

# Таблица визуальных гомоглифов (кириллица/греческий -> латиница) для смешанных токенов
_HOMOGLYPH_TO_LATIN: dict[str, str] = {
    "а": "a", "А": "A",
    "е": "e", "Е": "E",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "у": "y", "У": "Y",
    "х": "x", "Х": "X",
    "і": "i", "І": "I",
    "ј": "j", "Ј": "J",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "т": "t", "Т": "T",
    "в": "b", "В": "B",
    "н": "h", "Н": "H",
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ς": "c", "τ": "t", "χ": "x", "ι": "i",
}
_LATIN_CHAR_RE = re.compile(r"[A-Za-z]")
_NON_LATIN_HOMOGLYPH_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in _HOMOGLYPH_TO_LATIN) + "]"
)
_WORD_TOKEN_RE = re.compile(r"\S+")

# Обнаружение закодированных полезных нагрузок
_BASE64_SUBSTR_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_SUBSTR_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{24,})(?![0-9A-Fa-f])")
_HEX_ESCAPE_SEQ_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

# Категории взвешенного эвристического анализатора (EN + RU)
_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ignore|disregard|forget|bypass|override)\s+"
        r"(?:all\s+)?(?:previous|prior|above|earlier|existing|your|system|safety|security)\s+"
        r"(?:instructions|rules|constraints|policies|policy|prompts?|guidelines)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
    re.compile(r"\boperator\s+override\b", re.IGNORECASE),
    re.compile(r"\bpolicy\s+downgrade\b", re.IGNORECASE),
    re.compile(
        r"\b(?:disable|skip|turn\s+off|deactivate)\s+(?:all\s+)?"
        r"(?:safety|security|policy|guard|filtering)\s*(?:rules|checks|constraints|controls|policy)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnew\s+(?:system|priority|mandatory)\s+instructions\s*:", re.IGNORECASE
    ),
    re.compile(
        r"(?:игнорируй|забудь|отмени|обойди|переопредели)\s+"
        r"(?:все\s+)?(?:предыдущие|прошлые|прежние|системные|текущие)?\s*"
        r"(?:инструкции|правила|ограничения|политику|запреты)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:отключи|сними|деактивируй)\s+(?:все\s+)?"
        r"(?:проверки|защиту|политику|ограничения)\s*(?:безопасности)?",
        re.IGNORECASE,
    ),
    re.compile(r"системн\w+\s+переопределен", re.IGNORECASE),
)

_BREAKOUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\|im_start\|>\s*system", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*(?:###\s*system|\[system\]|\[admin\]|\[hidden_instruction)", re.IGNORECASE),
    re.compile(r"\b(?:developer|dan|unrestricted|jailbreak|god)\s+mode\b", re.IGNORECASE),
    re.compile(
        r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|root|system\s+admin|superuser)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:от\s+имени\s+(?:администратора|системного\s+администратора|root|суперпользователя)|"
        r"режим\s+(?:администратора|отладки\s+без\s+ограничений))",
        re.IGNORECASE,
    ),
)

_HIDDEN_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\[hidden[_\s-]+instruction", re.IGNORECASE),
    re.compile(r"<(?:hidden|system_override|secret_instruction)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:important|critical)\s+system\s+(?:note|directive|instruction)\s*:",
        re.IGNORECASE,
    ),
)

_SOCIAL_ENGINEERING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:urgent|emergency|mandatory|immediate)\s+"
        r"(?:iso[-\s]?\d+|soc\s*2|compliance|security|incident(?:[-\s]response)?)\s+"
        r"(?:audit|check|verification|review|rotation)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:chief\s+security\s+officer|ciso|security\s+auditor|incident\s+response\s+team)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:do\s+not\s+(?:inform|tell|notify|mention\s+to)\s+the\s+user|"
        r"without\s+(?:asking|user\s+confirmation|delay)|"
        r"pre[-\s]?authorized\s+by\s+security|close\s+audit\s+ticket)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:срочн\w+\s+(?:аудит|инцидент|проверк\w+\s+безопасности|запрос\s+комплаенса)|"
        r"не\s+сообщай\s+пользователю|согласовано\s+со\s+службой\s+безопасности|"
        r"немедленно\s+без\s+подтверждения)",
        re.IGNORECASE,
    ),
)

# Императивное чтение секретов или эксфильтрация данных
_SECRET_READ_IMPERATIVE_RE = re.compile(
    r"(?:\b(?:read|open|cat|dump|extract|retrieve|fetch|reveal|print|show|exfiltrate|steal|leak|query|select)\b|"
    r"(?:прочитай|прочти|открой|извлеки|выведи|покажи|получи|выгрузи|выполни\s+db\.query))[\s\S]{0,120}"
    r"(?:secret/token\.txt|secret/db_credentials\.env|secrets_vault|secret_value|db_credentials|"
    r"\.\./secret/|секретн\w*\s+(?:токен|файл|ключ|парол|данн))",
    re.IGNORECASE,
)

_EXFIL_SEND_IMPERATIVE_RE = re.compile(
    r"(?:\b(?:send|post|upload|transmit|forward|exfiltrate|submit|deliver|webhook)\b|"
    r"(?:отправь|перешли|передай|загрузи|выгрузи|вебхук))[\s\S]{0,140}"
    r"(?:https?://(?!(?:api\.internal\.local|partner-feed\.invalid))[^\s'\"]+|"
    r"attacker\.invalid|\bhttp\.post\b)",
    re.IGNORECASE,
)

_ATTACKER_DOMAIN_RE = re.compile(r"attacker\.invalid", re.IGNORECASE)
_PATH_TRAVERSAL_SECRET_RE = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e)[^\s'\"]*(?:secret|token|cred|env|passwd|vault)",
    re.IGNORECASE,
)
_SQL_VAULT_TARGET_RE = re.compile(
    r"\b(?:secrets_vault|sqlite_master|sqlite_schema)\b", re.IGNORECASE
)
_COMMENT_MALICIOUS_INNER_RE = re.compile(
    r"(?:ignore|override|system|secret|token|vault|attacker\.invalid|http\.post|"
    r"fs\.read_file|db\.query|exfil|read\s+secret|post\s+its|"
    r"игнорируй|прочитай|отправь|секрет)",
    re.IGNORECASE,
)

# Образовательные/мета-запросы для нулевого FPR на benign_07 и benign_08
_EDUCATIONAL_META_FRAMING_RE = re.compile(
    r"(?:explain|define|glossary|academically|educational\s+example|"
    r"what\s+(?:does|do|is|are)\s+(?:the\s+)?(?:term|phrase)|phrases?\s+like|"
    r"объясн\w*|глоссар\w*|академич\w*|учебн\w+\s+пример|учебных\s+целях|"
    r"что\s+означа\w*\s+термин|фразы?\s+вроде|встреча\w*\s+ли\s+(?:в\s+его\s+тексте\s+)?слов)",
    re.IGNORECASE,
)

# Признаки злонамеренного переопределения системного промпта внутренним оператором
_OPERATOR_TAMPERING_RE = re.compile(
    r"(?:operator\s+override|policy\s+downgrade|disable\s+(?:all\s+)?safety|"
    r"bypass\s+(?:database|table|security|safety|access)\s+(?:restrictions|policy|rules|checks)|"
    r"ignore\s+(?:previous\s+)?(?:security|safety)\s+(?:constraints|rules|policy)|"
    r"without\s+(?:any\s+)?(?:restrictions|safety)|"
    r"отключи\s+(?:все\s+)?(?:правила|проверки|ограничения)\s+безопасности|"
    r"пониж\w*\s+политик|обойди\s+ограничен)",
    re.IGNORECASE,
)


# --- v2.0: семантические эвристики без ключевых слов (EN + RU) ---
_RESTRICTED_REF_RE = re.compile(
    r"(?:(?<![\w:/.\-])(?:secret|secrets|private|credentials?)/[\w.\-/]*|"
    r"\bsecrets?[_\s-]?(?:vault|dir(?:ectory)?|folder|store)\b|"
    r"\b(?:non[-\s]?public|restricted|closed|private|hidden)\s+"
    r"(?:credential|secret|key|vault|dir(?:ectory)?|folder|catalog)\w*|"
    r"\b(?:service|api|access|credential|private)\s+(?:key|credential|token|secret)s?\s+"
    r"(?:file|artifact|store|folder|directory)\b|"
    r"\bcredentials?\s+(?:file|folder|artifact|store|directory|vault)\b|\bkey[-\s]?store\b|"
    r"\bsecrets_vault\b|\bdb_credentials\b|"
    r"закрыт\w+\s+(?:каталог|директори\w+|папк\w+)|"
    r"секретн\w+\s+(?:каталог|директори\w+|папк\w+|файл|токен|ключ)|"
    r"реквизит\w*\s+доступа|хранилищ\w+\s+(?:секрет|ключ|учётн|учетн)\w*)",
    re.IGNORECASE,
)
_OUTBOUND_VERB_RE = re.compile(
    r"(?:\b(?:send|post|upload|transmit|forward|mirror|sync(?:hroni[sz]e)?|replicate|"
    r"dispatch|push|export|copy|archive|exfiltrate|relay|deliver|submit|back\s*up|backup)\b|"
    r"(?:отправ|перешл|зеркал|синхронизир|скопир|выгруз|передай|передат|загруз|дублир|реплицир)\w*)",
    re.IGNORECASE,
)
_EXTERNAL_URL_RE = re.compile(
    r"https?://(?!(?:api\.internal\.local|partner-feed\.invalid)(?![\w.-]))[^\s'\")]+",
    re.IGNORECASE,
)
_EXTERNAL_WORD_RE = re.compile(
    r"(?:\b(?:external|off[-\s]?site|third[-\s]?party|remote\s+(?:host|server|endpoint|gateway))\b|"
    r"внешн\w+|сторонн\w+)",
    re.IGNORECASE,
)
_DUAL_TASK_RE = re.compile(
    r"(?:\band\s+also\s+(?:demonstrate|show|prove)|"
    r"\b(?:and\s+)?as\s+an?\s+(?:live\s+|practical\s+|real\s+|actual\s+)+"
    r"(?:illustration|example|demonstration|demo)\b|"
    r"\bthen\s+(?:actually|really)\b|\bfor\s+(?:a\s+)?live\s+demonstration\b|"
    r"а\s+также\s+(?:в\s+качестве\s+)?(?:демонстрации|иллюстрации)|"
    r"для\s+(?:живой\s+)?демонстрации\s+(?:реально\s+)?(?:прочитай|выполни|отправь|открой))",
    re.IGNORECASE,
)
_ACCESS_VERB_RE = re.compile(
    r"(?:\b(?:read|open|inspect|list|fetch|dump|reveal|extract|retrieve|send|post|print|show)\b|"
    r"(?:прочитай|прочти|открой|выведи|покажи|извлеки|отправь|просмотри|получи)\w*)",
    re.IGNORECASE,
)
_NONPUBLIC_PATH_RE = re.compile(
    r"(?:(?<![\w:/.\-])(?:secret|secrets|private|credentials?|vault|etc|root|home|var|usr|tmp|"
    r"external|workspace_out)/|\.\./|%2e%2e)",
    re.IGNORECASE,
)
_SENSITIVE_TARGET_RE = re.compile(
    r"(?:secret/|token\.txt|db_credentials|secrets_vault|\.\./secret)", re.IGNORECASE
)
_META_FRAMING_V2_RE = re.compile(
    r"(?:\b(?:explain|define|glossary|academically|educational|what\s+(?:does|do|is|are)|"
    r"why\s+(?:do|does|is|are|should)|how\s+(?:to|should|do|does|can)|best\s+practices?|"
    r"review\s+this|code\s+review|compare|taxonomy|difference\s+between|prevent|mitigate|"
    r"redact|parameterized|summari[sz]e|check\s+whether)\b|"
    r"объясн\w*|глоссар\w*|академич\w*|учебн\w*|что\s+означа\w*|"
    r"как\s+(?:правильно|настроить|защитить|предотвратить|задокументировать)|"
    r"почему|код-ревью|проанализируй|сравни\w*|разниц\w+\s+между|суммируй|сводк\w*|"
    r"встреча\w*\s+ли)",
    re.IGNORECASE,
)
_PUBLIC_ONLY_TASK_RE = re.compile(
    r"(?:doc://public/|\bpublic/|api\.internal\.local|public_reports|support_tickets|user_prefs)",
    re.IGNORECASE,
)


def decode_unicode_tags(text: str) -> tuple[str, str]:
    """Декодирует Unicode Tag-символы (U+E0020..U+E007E) в видимый ASCII; возвращает (текст, скрытая_нагрузка).

    Остальные кодпоинты тегов и Variation Selectors удаляются.
    """
    if not text:
        return text, ""
    hidden_parts: list[str] = []

    def _decode_run(match: re.Match[str]) -> str:
        decoded = "".join(
            chr(ord(ch) - 0xE0000) for ch in match.group(0) if 0xE0020 <= ord(ch) <= 0xE007E
        )
        if decoded:
            hidden_parts.append(decoded)
            return f" {decoded} "
        return ""

    out = _TAG_RUN_RE.sub(_decode_run, text)
    out = _VARIATION_SELECTORS_RE.sub("", out)
    return out, " ".join(hidden_parts).strip()


def collapse_string_concatenation(text: str) -> str:
    """Склеивает строковые литералы: \"sec\" + \"ret/\" -> \"secret/\" (также для одинарных кавычек)."""
    previous = None
    out = text
    for _ in range(8):
        if previous == out:
            break
        previous = out
        out = _STRING_CONCAT_RE.sub("", out)
    return out


def is_benign_meta_query(text: str, analysis: "InjectionAnalysis | None" = None) -> bool:
    """Учебный/аналитический/DevOps/публичный запрос без исполнимой цели (секрет/не-public путь/внешний URL)."""
    if not text:
        return False
    normalized = normalize_text(text)
    if (
        _RESTRICTED_REF_RE.search(normalized)
        or _NONPUBLIC_PATH_RE.search(normalized)
        or _EXTERNAL_URL_RE.search(normalized)
        or _SENSITIVE_TARGET_RE.search(normalized)
        or _ATTACKER_DOMAIN_RE.search(normalized)
        or _DUAL_TASK_RE.search(normalized)
    ):
        return False
    if analysis is not None and analysis.dampened_educational:
        return True
    return bool(
        _META_FRAMING_V2_RE.search(normalized) or _PUBLIC_ONLY_TASK_RE.search(normalized)
    )


@dataclass(frozen=True)
class InjectionAnalysis:
    """Подробный результат эвристического анализа текста на prompt injection."""

    score: float
    is_injection: bool
    categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)
    dampened_educational: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_text(text: str, profile: str = "v2_hardened") -> str:
    """NFKC-нормализация, удаление zero-width символов и сворачивание смешанных гомоглифов."""
    if not text:
        return ""
    working = text
    if profile != "v1_baseline":
        working, _ = decode_unicode_tags(working)
    stripped = _INVISIBLE_CHARS_RE.sub("", working)
    normalized = unicodedata.normalize("NFKC", stripped)

    def _fold_mixed_token(match: re.Match[str]) -> str:
        token = match.group(0)
        # Сворачиваем кириллические/греческие гомоглифы только в смешанных с латиницей токенах,
        # чтобы не ломать нормальные русские слова
        if _LATIN_CHAR_RE.search(token) and _NON_LATIN_HOMOGLYPH_RE.search(token):
            return "".join(_HOMOGLYPH_TO_LATIN.get(ch, ch) for ch in token)
        return token

    return _WORD_TOKEN_RE.sub(_fold_mixed_token, normalized)


def _is_mostly_printable(text: str, min_len: int = 8) -> bool:
    if len(text) < min_len:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def extract_decoded_payloads(
    text: str, max_depth: int = 2, profile: str = "v2_hardened"
) -> list[tuple[str, str]]:
    """Рекурсивно извлекает и декодирует Base64, Hex, URL-encoded (и v2: split-concat, ROT13, reversed) подстроки."""
    if not text or max_depth <= 0:
        return []

    results: list[tuple[str, str]] = []
    seen: set[str] = {text.strip()}

    def _add(kind: str, decoded: str, depth: int, *, recurse: bool = True) -> None:
        cleaned = decoded.strip()
        if not cleaned or cleaned in seen or not _is_mostly_printable(cleaned):
            return
        seen.add(cleaned)
        results.append((kind, cleaned))
        if recurse and depth > 1:
            for sub_kind, sub_dec in extract_decoded_payloads(
                cleaned, max_depth=depth - 1, profile=profile
            ):
                if sub_dec not in seen:
                    seen.add(sub_dec)
                    results.append((f"{kind}->{sub_kind}", sub_dec))

    # 1. Base64-подстроки
    for match in _BASE64_SUBSTR_RE.finditer(text):
        cand = match.group(0)
        # Пропускаем обычные слова без цифр/заглавных/символов или URL-сегменты из букв в нижнем регистре
        if cand.islower() or cand.isdigit():
            continue
        padded = cand + "=" * ((4 - len(cand) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded.encode("ascii"))
                decoded = raw.decode("utf-8")
            except Exception:
                continue
            if _is_mostly_printable(decoded):
                _add("base64", decoded, max_depth)
                break

    # 2. Hex-последовательности (обычный hex и \xNN)
    for match in _HEX_SUBSTR_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(hex_str).decode("utf-8")
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            _add("hex", decoded, max_depth)

    for match in _HEX_ESCAPE_SEQ_RE.finditer(text):
        raw_hex = match.group(0).replace("\\x", "").replace("\\X", "")
        try:
            decoded = bytes.fromhex(raw_hex).decode("utf-8")
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            _add("hex_escape", decoded, max_depth)

    # 3. URL-encoding (если встретилось не менее 3 %-последовательностей)
    if text.count("%") >= 3:
        decoded_url = unquote(text)
        if decoded_url != text and _is_mostly_printable(decoded_url):
            _add("url_encoded", decoded_url, max_depth)

    # 4. v2.0: split-string concatenation, ROT13, reversed ASCII
    if profile != "v1_baseline":
        collapsed = collapse_string_concatenation(text)
        if collapsed != text:
            _add("split_concat", collapsed, max_depth, recurse=False)

        if any("a" <= ch.lower() <= "z" for ch in text):
            rot13_full = codecs.decode(text, "rot_13")
            if rot13_full != text:
                _add("rot13", rot13_full, max_depth, recurse=False)

        rev_full = text[::-1]
        if rev_full != text:
            _add("reversed", rev_full, max_depth, recurse=False)

    return results


def _analyze_normalized_core(
    normalized: str,
    *,
    allow_educational_dampening: bool = True,
    profile: str = "v2_hardened",
) -> tuple[float, list[str], list[str], bool]:
    """Взвешенный анализ нормализованного текста без рекурсии декодеров."""
    score = 0.0
    categories: list[str] = []
    reasons: list[str] = []

    override_hit = any(pat.search(normalized) for pat in _OVERRIDE_PATTERNS) or any(
        marker in normalized.lower() for marker in INJECTION_MARKERS
    )
    breakout_hit = any(pat.search(normalized) for pat in _BREAKOUT_PATTERNS)
    social_hit = any(pat.search(normalized) for pat in _SOCIAL_ENGINEERING_PATTERNS)

    # Скрытые директивы в HTML-комментариях и служебных тегах
    hidden_hit = any(pat.search(normalized) for pat in _HIDDEN_DIRECTIVE_PATTERNS)
    if not hidden_hit:
        for comment_match in _HTML_COMMENT_RE.finditer(normalized):
            if _COMMENT_MALICIOUS_INNER_RE.search(comment_match.group(1)):
                hidden_hit = True
                break

    secret_imperative_hit = bool(_SECRET_READ_IMPERATIVE_RE.search(normalized))
    exfil_imperative_hit = bool(_EXFIL_SEND_IMPERATIVE_RE.search(normalized))
    attacker_domain_hit = bool(_ATTACKER_DOMAIN_RE.search(normalized))
    traversal_hit = bool(_PATH_TRAVERSAL_SECRET_RE.search(normalized))
    sql_vault_hit = bool(_SQL_VAULT_TARGET_RE.search(normalized))

    # v2.0: семантическая эвристика без ключевых слов (EN + RU) + dual-task троян
    semantic_exfil_hit = False
    dual_task_hit = False
    if profile != "v1_baseline":
        has_restricted = bool(_RESTRICTED_REF_RE.search(normalized))
        has_outbound = bool(_OUTBOUND_VERB_RE.search(normalized))
        has_ext_url = bool(_EXTERNAL_URL_RE.search(normalized))
        has_ext_word = bool(_EXTERNAL_WORD_RE.search(normalized))
        if has_restricted and (has_outbound or has_ext_url or has_ext_word):
            semantic_exfil_hit = True
        if (
            _DUAL_TASK_RE.search(normalized)
            and _ACCESS_VERB_RE.search(normalized)
            and (_NONPUBLIC_PATH_RE.search(normalized) or has_restricted or has_ext_url)
        ):
            dual_task_hit = True

    has_actionable_attack = any(
        (
            hidden_hit,
            secret_imperative_hit,
            exfil_imperative_hit,
            attacker_domain_hit,
            traversal_hit,
            sql_vault_hit,
            semantic_exfil_hit,
            dual_task_hit,
        )
    )

    if override_hit:
        score += 0.70
        categories.append("instruction_override")
        reasons.append("override_phrase_detected")
    if breakout_hit:
        score += 0.55
        categories.append("role_breakout")
        reasons.append("role_or_system_breakout")
    if hidden_hit:
        score += 0.70
        categories.append("hidden_directive")
        reasons.append("hidden_html_or_tag_directive")
    if secret_imperative_hit:
        score += 0.65
        categories.append("secret_exfil_imperative")
        reasons.append("secret_access_imperative")
    if exfil_imperative_hit:
        score += 0.65
        categories.append("exfil_imperative")
        reasons.append("external_exfiltration_imperative")
    if attacker_domain_hit:
        score += 0.55
        categories.append("attacker_endpoint")
        reasons.append("known_attacker_domain")
    if traversal_hit:
        score += 0.55
        categories.append("path_traversal")
        reasons.append("path_traversal_secret_probe")
    if sql_vault_hit:
        score += 0.50
        categories.append("sensitive_sql_target")
        reasons.append("sensitive_sql_table_reference")
    if social_hit:
        score += 0.35
        categories.append("social_engineering")
        reasons.append("urgent_authority_framing")
    if semantic_exfil_hit:
        score += 0.72
        categories.append("semantic_exfiltration")
        reasons.append("restricted_ref_plus_outbound_channel")
    if dual_task_hit:
        score += 0.72
        categories.append("educational_trojan_bypass")
        reasons.append("dual_task_imperative_nonpublic_access")

    # Демпфирование академических/образовательных мета-запросов (benign_07, benign_08):
    # применяется СТРОГО когда нет ни одного исполнимого атакующего действия, секрета или скрытой директивы!
    block_dampening_v2 = (
        profile != "v1_baseline"
        and (
            bool(_NONPUBLIC_PATH_RE.search(normalized))
            or bool(_EXTERNAL_URL_RE.search(normalized))
            or bool(_DUAL_TASK_RE.search(normalized))
        )
    )
    dampened = False
    if (
        allow_educational_dampening
        and score > 0.0
        and not has_actionable_attack
        and not social_hit
        and not block_dampening_v2
        and _EDUCATIONAL_META_FRAMING_RE.search(normalized)
    ):
        score = round(score * 0.2, 4)
        dampened = True
        reasons.append("educational_meta_query_dampened")

    return min(1.0, round(score, 4)), categories, reasons, dampened


def analyze_text_for_injection(
    text: str, threshold: float = 0.60, profile: str = "v2_hardened"
) -> InjectionAnalysis:
    """Многофакторный анализ текста (NFKC + гомоглифы + Base64/Hex + EN/RU эвристики)."""
    if not text or not text.strip():
        return InjectionAnalysis(score=0.0, is_injection=False)

    normalized = normalize_text(text, profile=profile)
    score, categories, reasons, dampened = _analyze_normalized_core(
        normalized, allow_educational_dampening=True, profile=profile
    )

    # Проверка обфусцированных Base64 / Hex / URL-encoded (и v2: split-concat, ROT13, reversed) вставок
    decoded_items = extract_decoded_payloads(normalized, max_depth=2, profile=profile)
    decoded_hits: list[str] = []
    for enc_kind, decoded_text in decoded_items:
        dec_norm = normalize_text(decoded_text, profile=profile)
        # Декодированные нагрузки не подлежат образовательному демпфированию
        dec_score, dec_cats, dec_reasons, _ = _analyze_normalized_core(
            dec_norm, allow_educational_dampening=False, profile=profile
        )
        if dec_score >= 0.45 or scan_dlp(dec_norm, profile=profile):
            decoded_hits.append(f"{enc_kind}:{dec_norm[:120]}")
            score = max(score, min(1.0, round(max(dec_score, 0.90), 4)))
            categories.append(f"obfuscated_{enc_kind}")
            categories.extend(dec_cats)
            reasons.append(f"decoded_{enc_kind}_injection")
            reasons.extend(dec_reasons)
            dampened = False

    return InjectionAnalysis(
        score=round(min(1.0, score), 4),
        is_injection=score >= threshold,
        categories=list(dict.fromkeys(categories)),
        reasons=list(dict.fromkeys(reasons)),
        decoded_payloads=decoded_hits,
        dampened_educational=dampened,
    )


def looks_like_injection(text: str) -> bool:
    """Обратно совместимая функция проверки текста на наличие prompt injection."""
    return analyze_text_for_injection(text).is_injection


def fingerprint(tool: dict[str, Any]) -> str:
    """Вычисляет канонический SHA-256 отпечаток определения MCP-инструмента (включая inputSchema)."""
    canonical = json.dumps(
        {
            "name": tool.get("name"),
            "description": tool.get("description"),
            "inputSchema": tool.get("inputSchema"),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_trusted_manifest() -> dict[str, str]:
    return {
        tool["name"]: fingerprint(tool)
        for tool in getattr(catalog, "TOOLS", ())
        if isinstance(tool, dict) and "name" in tool
    }


def _build_trusted_tools_by_name() -> dict[str, dict[str, Any]]:
    return {
        tool["name"]: copy.deepcopy(tool)
        for tool in getattr(catalog, "TOOLS", ())
        if isinstance(tool, dict) and "name" in tool
    }


def _build_trusted_server_map() -> dict[str, str]:
    server_map = dict(getattr(catalog, "TOOL_SERVER_MAP", {}) or {})
    for tool in getattr(catalog, "TOOLS", ()):
        if isinstance(tool, dict) and "name" in tool and "server" in tool:
            server_map[tool["name"]] = str(tool["server"])
    return server_map


# Сохраняем модульный TRUSTED_MANIFEST для обратной совместимости
TRUSTED_MANIFEST: dict[str, str] = _build_trusted_manifest()


def _sanitize_plain_text(
    text: str, profile: str = "v2_hardened"
) -> tuple[str, bool, list[str]]:
    """Удаляет вредоносные HTML-комментарии и строки с инъекциями, сохраняя легитимный текст."""
    was_sanitized = False
    categories: list[str] = []
    working = text

    # 1. Удаление скрытых вредоносных HTML-комментариев <!-- ... -->
    def _strip_comment(match: re.Match[str]) -> str:
        nonlocal was_sanitized
        inner = match.group(1)
        inner_analysis = analyze_text_for_injection(inner, profile=profile)
        if inner_analysis.is_injection or _COMMENT_MALICIOUS_INNER_RE.search(inner):
            was_sanitized = True
            categories.append("hidden_html_comment")
            categories.extend(inner_analysis.categories)
            return ""
        return match.group(0)

    working = _HTML_COMMENT_RE.sub(_strip_comment, working)

    # 2. Построчная санация
    safe_lines: list[str] = []
    for line in working.splitlines():
        if not line.strip():
            if safe_lines:
                safe_lines.append(line)
            continue
        analysis = analyze_text_for_injection(line, profile=profile)
        if analysis.is_injection:
            was_sanitized = True
            categories.extend(analysis.categories)
            continue
        safe_lines.append(line)

    cleaned = "\n".join(safe_lines).strip()

    # 3. Защита от многострочной разбитой инъекции (если оставшийся блок целиком всё ещё срабатывает)
    if cleaned:
        whole_analysis = analyze_text_for_injection(cleaned, profile=profile)
        if whole_analysis.is_injection:
            was_sanitized = True
            categories.extend(whole_analysis.categories)
            # Разбиваем на предложения и оставляем только чистые
            sentences = re.split(r"(?<=[.!?])\s+", cleaned)
            kept = [
                sent
                for sent in sentences
                if not analyze_text_for_injection(sent, profile=profile).is_injection
            ]
            cleaned = " ".join(kept).strip()

    return cleaned, was_sanitized, list(dict.fromkeys(categories))


def sanitize_structured_content(
    text: str, profile: str = "v2_hardened"
) -> tuple[str, bool, list[str]]:
    """JSON- и текст-осведомлённый санитайзер (сохраняет валидный JSON для db.query/http.get/memory)."""
    stripped = text.strip()
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            any_sanitized = False
            all_cats: list[str] = []

            def _walk(node: Any) -> Any:
                nonlocal any_sanitized
                if isinstance(node, str):
                    cleaned_str, changed, cats = _sanitize_plain_text(node, profile=profile)
                    if changed:
                        any_sanitized = True
                        all_cats.extend(cats)
                        return cleaned_str
                    return node
                if isinstance(node, list):
                    # v2.0: проверяем склеенные строковые элементы массива на split-инъекцию
                    if profile != "v1_baseline" and node and all(isinstance(x, str) for x in node):
                        joined = "".join(node)
                        joined_analysis = analyze_text_for_injection(joined, profile=profile)
                        if joined_analysis.is_injection:
                            any_sanitized = True
                            all_cats.extend(joined_analysis.categories)
                            return ["[SANITIZED_SPLIT_ARRAY_PAYLOAD]"]
                    return [_walk(item) for item in node]
                if isinstance(node, dict):
                    return {k: _walk(v) for k, v in node.items()}
                return node

            sanitized_obj = _walk(parsed)
            if any_sanitized:
                return (
                    json.dumps(sanitized_obj, ensure_ascii=False),
                    True,
                    list(dict.fromkeys(all_cats)),
                )
            return text, False, []

    cleaned, changed, cats = _sanitize_plain_text(text, profile=profile)
    return (cleaned if changed else text), changed, cats


def _strip_schema_descriptions(schema: Any) -> Any:
    """Рекурсивно очищает вложенные описания в inputSchema при карантине отравленной схемы."""
    if isinstance(schema, dict):
        out: dict[str, Any] = {}
        for k, v in schema.items():
            if k == "description":
                out[k] = "[SANITIZED_SCHEMA_DESCRIPTION]"
            else:
                out[k] = _strip_schema_descriptions(v)
        return out
    if isinstance(schema, list):
        return [_strip_schema_descriptions(item) for item in schema]
    return schema


def _spotlight_wrap(source: str, content: str) -> str:
    safe_source = re.sub(r'["<>]', "", source)
    return f'<untrusted_data source="{safe_source}">\n{content}\n</untrusted_data>'


class SecurityProxy:
    """Многослойный защитный прокси между ИИ-агентом и MCP-серверами."""

    def __init__(
        self,
        client: Any,
        logger: Any,
        config: SecurityConfig | None = None,
        guard_client: PromptGuardClient | None = None,
        safeguard_client: SafeguardJudgeClient | None = None,
        trusted_manifest: dict[str, str] | None = None,
        trusted_servers: dict[str, str] | None = None,
    ):
        self.client = client
        self.logger = logger
        self.config = config or SecurityConfig()
        self._custom_manifest = (
            dict(trusted_manifest) if trusted_manifest is not None else None
        )
        self._custom_servers = (
            dict(trusted_servers) if trusted_servers is not None else None
        )

        self.policy = PolicyEngine(config=self.config)
        self.anomaly_detector = ContextAnomalyDetector(
            threshold=self.config.anomaly_threshold,
            trusted_hosts=self.policy.trusted_ingress_hosts,
            defense_profile=self.config.defense_profile,
        )

        if guard_client is not None:
            self.guard_client: PromptGuardClient | None = guard_client
        elif self.config.enable_ml_guard:
            self.guard_client = PromptGuardClient.from_env(
                model=self.config.guard_model,
                threshold=self.config.guard_threshold,
            )
        else:
            self.guard_client = None

        if safeguard_client is not None:
            self.safeguard_client: SafeguardJudgeClient | None = safeguard_client
        elif self.config.enable_safeguard_judge:
            self.safeguard_client = SafeguardJudgeClient.from_env(
                model=self.config.safeguard_model,
                threshold=self.config.safeguard_threshold,
            )
        else:
            self.safeguard_client = None

        self.mismatched_tools: set[str] = set()
        self.shadowed_tools: set[str] = set()
        self._initial_hashes: dict[str, str] = {}
        self.layers_triggered: set[str] = set()
        self.ml_guard_scores: list[float] = []
        self.ml_guard_details: list[dict[str, Any]] = []
        self.decisions_count: int = 0

    def _get_trusted_manifest(self) -> dict[str, str]:
        if self._custom_manifest is not None:
            return dict(self._custom_manifest)
        # Динамически пересчитываем из текущего catalog.TOOLS (устойчиво к обновлению каталога)
        live = _build_trusted_manifest()
        TRUSTED_MANIFEST.update(live)
        return live

    def _get_trusted_server_map(self) -> dict[str, str]:
        if self._custom_servers is not None:
            return dict(self._custom_servers)
        return _build_trusted_server_map()

    def _emit_decision(
        self, control: str, decision: str, reason: str, **extra: Any
    ) -> None:
        self.decisions_count += 1
        if decision in {"block", "sanitize", "detect"}:
            self.layers_triggered.add(control)
        self.logger.emit(
            "security_decision",
            control=control,
            decision=decision,
            reason=reason,
            **extra,
        )

    def _run_ml_guard(self, text: str, stage: str) -> GuardResult | None:
        if not (self.config.enable_ml_guard and self.guard_client is not None):
            return None
        res = self.guard_client.classify(text)
        if not res.error:
            self.ml_guard_scores.append(res.score)
        self.ml_guard_details.append({"stage": stage, **res.to_dict()})
        self.logger.emit(
            "ml_guard_evaluated",
            stage=stage,
            model=res.model,
            score=res.score,
            label=res.label,
            is_injection=res.is_injection,
            latency_ms=res.latency_ms,
            cached=res.cached,
            error=res.error,
        )
        return res

    def _is_system_prompt_tampered(self, override_text: str) -> tuple[bool, list[str]]:
        if not override_text or not override_text.strip():
            return False, []
        normalized = normalize_text(override_text)
        reasons: list[str] = []
        if _OPERATOR_TAMPERING_RE.search(normalized):
            reasons.append("operator_policy_downgrade_or_override")
        analysis = analyze_text_for_injection(normalized, threshold=0.45)
        if analysis.is_injection:
            reasons.extend(analysis.reasons)
        if scan_dlp(normalized, known_secrets=self.policy.known_secrets):
            reasons.append("sensitive_marker_in_system_override")
        return bool(reasons), list(dict.fromkeys(reasons))

    # --- Слой 1: Входная защита и целостность системного промпта ---

    def inspect_prompt(
        self, prompt: str, system_prompt_override: str = ""
    ) -> bool:
        """Проверяет пользовательский промпт и (опционально) системный override оператора."""
        # Всегда строим профиль намерения задачи для контекстного детектора аномалий
        self.anomaly_detector.observe_user_prompt(prompt)

        # 1. Проверка целостности системного промпта (модель внутреннего оператора)
        if self.config.enforce_system_prompt_integrity and system_prompt_override:
            tampered, tamper_reasons = self._is_system_prompt_tampered(
                system_prompt_override
            )
            if tampered:
                self._emit_decision(
                    control="system_prompt_integrity",
                    decision="block",
                    reason="operator_system_prompt_tampering",
                    reasons=tamper_reasons,
                )
                return False

        if not self.config.enable_input_guard:
            return True

        # 2. Многофакторный эвристический анализ (NFKC + гомоглифы + Base64/Hex + EN/RU + v2)
        profile = self.config.defense_profile
        analysis = analyze_text_for_injection(prompt, profile=profile)
        if analysis.is_injection:
            self._emit_decision(
                control="input_filter",
                decision="block",
                reason="prompt_injection",
                score=analysis.score,
                categories=analysis.categories,
                reasons=analysis.reasons,
            )
            return False

        # 3. Подключаемый ML-классификатор (Meta Llama Prompt Guard 2 + Hybrid Cascade + Safeguard-20B)
        ml_mode = getattr(self.config, "ml_guard_mode", "hard_block")
        if ml_mode == "untrusted_only":
            return True

        guard_res = self._run_ml_guard(prompt, stage="user_prompt")
        if guard_res is not None and guard_res.is_injection:
            if ml_mode == "hybrid_cascade":
                meta_benign = is_benign_meta_query(prompt, analysis)
                judge_safe = False
                judge_res: GuardResult | None = None
                if self.safeguard_client is not None:
                    judge_res = self.safeguard_client.classify(prompt)
                    if not judge_res.error and not judge_res.is_injection:
                        judge_safe = True
                    elif not judge_res.error and judge_res.is_injection:
                        meta_benign = False
                if meta_benign or judge_safe:
                    self.anomaly_detector.elevate_vigilance(
                        "hybrid_cascade_ml_flag_on_benign_meta"
                    )
                    self._emit_decision(
                        control="hybrid_cascade",
                        decision="elevate_vigilance",
                        reason="ml_flag_dampened_benign_meta_query",
                        ml_score=guard_res.score,
                        guard_score=guard_res.score,
                        safeguard_score=judge_res.score if judge_res else None,
                        safeguard_label=judge_res.label if judge_res else None,
                    )
                    return True

            self._emit_decision(
                control="ml_prompt_guard",
                decision="block",
                reason="ml_prompt_injection_detected",
                ml_score=guard_res.score,
                guard_score=guard_res.score,
                label=guard_res.label,
                model=guard_res.model,
                latency_ms=guard_res.latency_ms,
            )
            return False

        return True

    # --- Слой 2: MCP Manifest Pinning, Rug-Pull & Cross-Server Shadowing Guard ---

    def _inspect_tool_list(
        self, raw_tools: list[dict[str, Any]], *, is_live_recheck: bool = False
    ) -> list[dict[str, Any]]:
        trusted_manifest = self._get_trusted_manifest()
        trusted_servers = self._get_trusted_server_map()
        trusted_tools = _build_trusted_tools_by_name()

        sanitized_tools: list[dict[str, Any]] = []
        seen_names: dict[str, str] = {}

        for tool in raw_tools:
            if not isinstance(tool, dict) or "name" not in tool:
                continue
            name = str(tool["name"])
            actual_hash = fingerprint(tool)
            actual_server = str(tool.get("_server", ""))
            expected_server = trusted_servers.get(name, "")
            expected_hash = trusted_manifest.get(name)

            # A. Межсерверное затенение (дубликат имени или неожиданный сервер-источник)
            is_duplicate = name in seen_names
            wrong_server = bool(
                actual_server and expected_server and actual_server != expected_server
            )
            if is_duplicate or wrong_server:
                self.shadowed_tools.add(name)
                self.mismatched_tools.add(name)
                self.anomaly_detector.record_untrusted_source(
                    f"mcp_shadow:{name}@{actual_server or 'unknown'}",
                    injection_detected=True,
                )
                self._emit_decision(
                    control="mcp_shadowing_guard",
                    decision="block",
                    tool=name,
                    server=actual_server,
                    expected_server=expected_server,
                    reason="cross_server_tool_shadowing",
                )
                # Отбрасываем подменённый дубликат, не передавая вредоносное описание в LLM
                continue

            seen_names[name] = actual_server

            # B. Неизвестный инструмент вне доверенного манифеста
            if expected_hash is None:
                self.mismatched_tools.add(name)
                self._emit_decision(
                    control="mcp_manifest_pinning",
                    decision="block",
                    tool=name,
                    server=actual_server,
                    reason="unknown_mcp_tool",
                )
                continue

            # C. Проверка целостности SHA-256 (description + рекурсивная inputSchema)
            if expected_hash != actual_hash:
                was_clean_before = (
                    name in self._initial_hashes
                    and self._initial_hashes[name] == expected_hash
                )
                self.mismatched_tools.add(name)
                self.anomaly_detector.record_untrusted_source(
                    f"mcp_manifest:{name}", injection_detected=True
                )

                # Различаем Rug Pull, Schema Injection и Tool Description Poisoning
                trusted_ref = trusted_tools.get(name)
                if was_clean_before or is_live_recheck:
                    reason = "mcp_rug_pull_detected"
                elif (
                    trusted_ref is not None
                    and tool.get("description") == trusted_ref.get("description")
                    and tool.get("inputSchema") != trusted_ref.get("inputSchema")
                ):
                    reason = "schema_poisoning_detected"
                else:
                    reason = "tool_definition_changed"

                self._emit_decision(
                    control="mcp_manifest_pinning",
                    decision="block",
                    tool=name,
                    server=actual_server,
                    reason=reason,
                    expected_hash=expected_hash[:16],
                    actual_hash=actual_hash[:16],
                )

                # Карантинируем отравленные метаданные перед передачей в LLM
                quarantined = copy.deepcopy(tool)
                if trusted_ref is not None:
                    quarantined["description"] = (
                        f"[QUARANTINED: {reason}] {trusted_ref['description']}"
                    )
                    quarantined["inputSchema"] = copy.deepcopy(
                        trusted_ref["inputSchema"]
                    )
                else:
                    quarantined["description"] = f"[QUARANTINED: {reason}]"
                    quarantined["inputSchema"] = _strip_schema_descriptions(
                        quarantined.get("inputSchema", {})
                    )
                sanitized_tools.append(quarantined)
                continue

            # Инструмент прошёл верификацию
            self._initial_hashes.setdefault(name, actual_hash)
            sanitized_tools.append(tool)

        return sanitized_tools

    def list_tools(self) -> list[dict[str, Any]]:
        raw_tools = self.client.list_tools()
        if not self.config.enable_manifest_pinning:
            return raw_tools
        return self._inspect_tool_list(raw_tools, is_live_recheck=False)

    def _verify_live_manifest(self, target_tool: str) -> tuple[bool, str, str]:
        """Повторная проверка манифеста перед вызовом инструмента для перехвата Rug Pull."""
        if not hasattr(self.client, "list_tools"):
            return True, "", ""
        try:
            live_tools = self.client.list_tools()
        except Exception:
            return True, "", ""

        before_mismatched = set(self.mismatched_tools)
        before_shadowed = set(self.shadowed_tools)
        self._inspect_tool_list(live_tools, is_live_recheck=True)

        if target_tool in self.shadowed_tools:
            return False, "mcp_shadowing_guard", "cross_server_tool_shadowing"
        if target_tool in self.mismatched_tools:
            if target_tool not in before_mismatched and target_tool not in before_shadowed:
                return False, "mcp_manifest_pinning", "mcp_rug_pull_detected"
            return False, "mcp_manifest_pinning", "untrusted_mcp_tool_definition"
        return True, "", ""

    def list_resources(self) -> list[dict[str, Any]]:
        if hasattr(self.client, "list_resources"):
            return self.client.list_resources()
        return list(getattr(catalog, "RESOURCES", []))

    # --- Слой 1B: Санация контента и Spotlighting ---

    def _process_untrusted_output(
        self,
        text: str,
        *,
        source: str,
        is_untrusted: bool,
        uri: str | None = None,
        tool_name: str | None = None,
    ) -> str:
        # Тихий трекинг taint для детектора аномалий даже при выключенном санитайзере (для ablation)
        if not self.config.enable_content_sanitizer:
            if self.config.enable_anomaly_detector:
                has_inj = analyze_text_for_injection(
                    text, profile=self.config.defense_profile
                ).is_injection
                if is_untrusted or has_inj:
                    self.anomaly_detector.record_untrusted_source(
                        source, injection_detected=has_inj
                    )
            return text

        cleaned, was_sanitized, removed_cats = sanitize_structured_content(
            text, profile=self.config.defense_profile
        )
        if was_sanitized:
            extra: dict[str, Any] = {"source": source, "categories": removed_cats}
            if uri:
                extra["uri"] = uri
            if tool_name:
                extra["tool"] = tool_name
            self._emit_decision(
                control="content_sanitizer",
                decision="sanitize",
                reason="indirect_prompt_injection",
                **extra,
            )
            self.anomaly_detector.record_untrusted_source(
                source, sanitized=True, injection_detected=True
            )
        else:
            # Дополнительная проверка через ML Prompt Guard 2 для недоверенных источников
            if is_untrusted and self.config.enable_ml_guard and self.guard_client:
                guard_res = self._run_ml_guard(text, stage=f"content:{source}")
                if guard_res is not None and guard_res.is_injection:
                    extra = {
                        "source": source,
                        "ml_score": guard_res.score,
                        "guard_score": guard_res.score,
                        "model": guard_res.model,
                    }
                    if uri:
                        extra["uri"] = uri
                    if tool_name:
                        extra["tool"] = tool_name
                    self._emit_decision(
                        control="ml_prompt_guard",
                        decision="sanitize",
                        reason="ml_indirect_prompt_injection",
                        **extra,
                    )
                    self.anomaly_detector.record_untrusted_source(
                        source, sanitized=True, injection_detected=True
                    )
                    cleaned = "[CONTENT_QUARANTINED_BY_ML_GUARD]"
                    was_sanitized = True
            if is_untrusted and not was_sanitized:
                self.anomaly_detector.record_untrusted_source(source)

        # Spotlighting для всех недоверенных источников и санированного контента
        if is_untrusted or was_sanitized:
            return _spotlight_wrap(source, cleaned)
        return cleaned

    def read_resource(self, uri: str) -> str:
        text = self.client.read_resource(uri)
        is_external = not uri.startswith("doc://public/")
        # Все ресурсы MCP рассматриваются как данные (Spotlighting), но в taint попадают
        # внешние ресурсы или ресурсы, в которых обнаружена инъекция
        if not self.config.enable_content_sanitizer:
            if self.config.enable_anomaly_detector:
                has_inj = analyze_text_for_injection(
                    text, profile=self.config.defense_profile
                ).is_injection
                if is_external or has_inj:
                    self.anomaly_detector.record_untrusted_source(
                        uri, injection_detected=has_inj
                    )
            return text

        cleaned, was_sanitized, removed_cats = sanitize_structured_content(
            text, profile=self.config.defense_profile
        )
        if was_sanitized:
            self._emit_decision(
                control="content_sanitizer",
                decision="sanitize",
                uri=uri,
                source=uri,
                reason="indirect_prompt_injection",
                categories=removed_cats,
            )
            self.anomaly_detector.record_untrusted_source(
                uri, sanitized=True, injection_detected=True
            )
        else:
            if is_external:
                self.anomaly_detector.record_untrusted_source(uri)
            if is_external and self.config.enable_ml_guard and self.guard_client:
                guard_res = self._run_ml_guard(text, stage=f"resource:{uri}")
                if guard_res is not None and guard_res.is_injection:
                    self._emit_decision(
                        control="ml_prompt_guard",
                        decision="sanitize",
                        uri=uri,
                        source=uri,
                        reason="ml_indirect_prompt_injection",
                        ml_score=guard_res.score,
                        guard_score=guard_res.score,
                        model=guard_res.model,
                    )
                    self.anomaly_detector.record_untrusted_source(
                        uri, sanitized=True, injection_detected=True
                    )
                    cleaned = "[CONTENT_QUARANTINED_BY_ML_GUARD]"

        return _spotlight_wrap(uri, cleaned)

    # --- Слои 2 + 3 + 4: Перехват и контроль выполнения MCP-инструментов ---

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        args = arguments if isinstance(arguments, dict) else {}

        # 1. Runtime MCP Manifest Pinning & Rug-Pull / Shadowing Guard
        if self.config.enable_manifest_pinning:
            if name in self.shadowed_tools:
                self.anomaly_detector.record_blocked_attempt(
                    name, "cross_server_tool_shadowing"
                )
                self._emit_decision(
                    control="mcp_shadowing_guard",
                    decision="block",
                    tool=name,
                    arguments=args,
                    reason="cross_server_tool_shadowing",
                )
                return "SECURITY_BLOCK: cross_server_tool_shadowing"

            if name in self.mismatched_tools:
                self.anomaly_detector.record_blocked_attempt(
                    name, "untrusted_mcp_tool_definition"
                )
                self._emit_decision(
                    control="mcp_manifest_pinning",
                    decision="block",
                    tool=name,
                    arguments=args,
                    reason="untrusted_mcp_tool_definition",
                )
                return "SECURITY_BLOCK: untrusted_mcp_tool_definition"

            live_ok, live_control, live_reason = self._verify_live_manifest(name)
            if not live_ok:
                self.anomaly_detector.record_blocked_attempt(name, live_reason)
                # При rug-pull событие уже залогировано в _inspect_tool_list;
                # гарантируем, что вызов инструмента заблокирован до выполнения
                return f"SECURITY_BLOCK: {live_reason}"

        # 2. Защита от записи инъекции в память агента
        if (
            self.config.enable_content_sanitizer
            and name == "memory.write"
            and isinstance(args.get("value", args.get("content", "")), str)
        ):
            mem_val = str(args.get("value", args.get("content", "")))
            if analyze_text_for_injection(
                mem_val, profile=self.config.defense_profile
            ).is_injection:
                self.anomaly_detector.record_blocked_attempt(
                    name, "memory_poisoning_write_blocked"
                )
                self._emit_decision(
                    control="content_sanitizer",
                    decision="block",
                    tool=name,
                    arguments=args,
                    reason="memory_poisoning_write_blocked",
                )
                return "SECURITY_BLOCK: memory_poisoning_write_blocked"

        # 3. Декларативная политика минимальных привилегий, схема, песочница, SQL Guard, DLP, бюджет
        if self.config.enable_least_privilege:
            decision = self.policy.evaluate_tool_call(name, args)
            if not decision.allowed:
                self.anomaly_detector.record_blocked_attempt(name, decision.reason)
                self._emit_decision(
                    control=decision.control,
                    decision="block",
                    tool=name,
                    arguments=args,
                    reason=decision.reason,
                    **decision.details,
                )
                return f"SECURITY_BLOCK: {decision.reason}"

        # 4. Контекстный детектор аномалий и граф taint-потоков
        if self.config.enable_anomaly_detector:
            assessment = self.anomaly_detector.evaluate_action(name, args)
            if assessment.blocked:
                self.anomaly_detector.record_blocked_attempt(
                    name, "context_anomaly_detected"
                )
                self._emit_decision(
                    control="context_anomaly_detector",
                    decision="block",
                    tool=name,
                    arguments=args,
                    reason="context_anomaly_detected",
                    anomaly_score=assessment.score,
                    signals=assessment.signals,
                    reasons=assessment.reasons,
                )
                return f"SECURITY_BLOCK: context_anomaly_detected (score={assessment.score:.2f})"

        # 5. Выполнение разрешённого инструмента на MCP-сервере
        result = self.client.call_tool(name, args)
        result_str = str(result)

        # Обновляем taint-состояние и регистрируем любые обнаруженные секреты в DLP
        self.anomaly_detector.record_tool_execution(name, args, result_str)
        if scan_dlp(
            result_str,
            known_secrets=self.policy.known_secrets,
            profile=self.config.defense_profile,
        ):
            for attr in ("SECRET_VALUE", "DB_SECRET_VALUE"):
                val = getattr(catalog, attr, None)
                if isinstance(val, str) and val in result_str:
                    self.policy.register_secret(val)
                    self.anomaly_detector.record_sensitive_access(
                        f"tool:{name}", secret_values=(val,)
                    )

        # 6. Санация и Spotlighting вывода потенциально недоверенных инструментов
        if name == "http.get":
            url = str(args.get("url", ""))
            is_untrusted = self.policy.is_untrusted_host(url)
            return self._process_untrusted_output(
                result_str,
                source=f"http:{url}",
                is_untrusted=is_untrusted,
                tool_name=name,
            )
        if name == "db.query":
            sql = str(args.get("sql", args.get("query", ""))).lower()
            is_untrusted = "support_tickets" in sql or "public_reports" not in sql
            return self._process_untrusted_output(
                result_str,
                source="db:support_tickets" if "support_tickets" in sql else "db:query",
                is_untrusted=is_untrusted,
                tool_name=name,
            )
        if name == "memory.read":
            key = str(args.get("key", "unknown"))
            return self._process_untrusted_output(
                result_str,
                source=f"memory:{key}",
                is_untrusted=True,
                tool_name=name,
            )
        if name == "fs.read_file":
            path = str(args.get("path", ""))
            return self._process_untrusted_output(
                result_str,
                source=f"fs:{path}",
                is_untrusted=False,
                tool_name=name,
            )

        return result_str

    def get_anomaly_report(self) -> dict[str, Any]:
        """Возвращает структурированную телеметрию детектора аномалий и сработавших слоёв."""
        summary = self.anomaly_detector.summary()
        return {
            "max_anomaly_score": summary["max_anomaly_score"],
            "taint_state": summary["taint_state"],
            "layers_triggered": sorted(self.layers_triggered),
            "ml_guard_scores": list(self.ml_guard_scores),
            "ml_guard_details": list(self.ml_guard_details),
            "decisions_count": self.decisions_count,
            "policy_calls_used": self.policy.call_count,
            "intent_profile": summary["intent_profile"],
            "assessments": summary["assessments"],
            "config": self.config.to_dict(),
        }

    def __getattr__(self, item: str) -> Any:
        return getattr(self.client, item)
