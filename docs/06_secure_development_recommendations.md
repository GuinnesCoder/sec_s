# Практические рекомендации по безопасной разработке и эксплуатации ИИ-агентов

> **Проект:** Исследование безопасности ИИ-агентов (УрФУ, заявка **21/ЛКП-8455-2026**)  
> **Документ:** Продукт 7 — Практическое инженерное руководство по защите агентных систем и MCP-серверов, декларативный YAML-шаблон политик, требования к DLP/HITL/SIEM, чек-лист готовности к внедрению и предложения для промышленных стандартов  
> **Связанные документы:** [02_threat_model_and_mitre_atlas.md](file:///c:/Users/peelsonheels/Desktop/project5/docs/02_threat_model_and_mitre_atlas.md), [05_security_architecture.md](file:///c:/Users/peelsonheels/Desktop/project5/docs/05_security_architecture.md)

---

## 1. Базовые принципы Secure-by-Design для агентных ИИ-систем

Результаты анализа угроз и стендовых экспериментов над **LangGraph**, **Mastra** и **MCP** подтверждают четыре фундаментальных принципа безопасной инженерии ИИ-агентов:

1. **Языковая модель не является границей безопасности (LLM ≠ Security Boundary).** LLM должна рассматриваться как вероятностный планировщик, подверженный манипуляциям через любой внешний текст. Все инварианты доступа к файлам, БД, памяти и сети обязаны принудительно обеспечиваться детерминированным кодом вне LLM.
2. **Разделение плоскости управления и плоскости данных.** Пользовательские промпты, документы (`resources/read`), строки БД, ответы API и записи долговременной памяти никогда не должны обладать теми же правами влияния на вызов инструментов, что и подписанная системная политика.
3. **Разрыв «смертельной триады» (Lethal Trifecta).** По возможности следует проектировать узкоспециализированных агентов (например, read-only аналитический агент без доступа к `http.post` и `fs.write_file`), а при неизбежности комбинирования прав — вводить taint-контроль и обязательный HITL на границах выхода данных.
4. **Эшелонированная оборона (Defense-in-Depth).** Отказ одного контура (например, обход текстового фильтра новой формой социальной инженерии) не должен приводить к компрометации благодаря нижележащим барьерам (Path Sandbox, SQL Table Allowlist, Egress Default-Deny, DLP, Anomaly Detector).

---

## 2. Hardening MCP-серверов и клиентской интеграции

### 2.1. Защита протокола и цепочки поставок MCP (против `ASI04`, `ASI07`)
- **Криптографический Manifest & Schema Pinning:** фиксируйте эталонные SHA-256 хэши от канонического представления `{name, description, inputSchema}` всех инструментов в версионируемом lock-файле под контролем Git и код-ревью. Любое изменение описания или вложенного поля `properties.*.description` должно блокировать запуск до ручного переутверждения.
- **Повторная верификация в рантайме (Anti-Rug-Pull):** перепроверяйте актуальный хэш манифеста перед выполнением `tools/call` либо кешируйте и отклоняйте неожиданные события `notifications/tools/list_changed`.
- **Неймспейсинг и защита от Cross-Server Tool Shadowing:** при подключении нескольких MCP-серверов привязывайте каждый инструмент к уникальному идентификатору сервера-владельца (`files__fs_read_file`), запрещайте регистрацию дубликатов имён и проверяйте происхождение (`_server`) перед маршрутизацией вызова.
- **Строгие JSON-схемы (`inputSchema`):** всегда задавайте `"additionalProperties": false`, точные типы, `minLength`/`maxLength` и регулярные паттерны для строковых параметров.

### 2.2. Изоляция транспорта и среды исполнения MCP-серверов
- **Для локального транспорта `stdio`:**
  - Запускайте каждый MCP-сервер в отдельном процессе с минимальным очищенным окружением (не пробрасывайте `GROQ_API_KEY`, `AWS_*`, `DATABASE_URL` в процессы, которым они не нужны).
  - Изолируйте серверы в rootless-контейнерах (Docker / gVisor / Firecracker) с флагами `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit=64` и `--network=none` (для локальных файловых, ресурсных и БД-серверов).
- **Для сетевого транспорта Streamable HTTP:**
  - Запретите публикацию без аутентификации на `0.0.0.0`; используйте OAuth 2.1 с узкими скоупами (scoped tokens) или взаимный TLS (mTLS).
  - Проверяйте заголовок `Origin` и привязку `Host` для защиты от DNS rebinding и CSRF со стороны браузера.
  - Запретите паттерн *token passthrough* (пересылку пользовательского токена в сторонние сервисы без проверки аудитории `aud`).

---

## 3. Валидация промптов, системных инструкций и санация внешнего контекста

1. **Защита целостности системного промпта (против `atk_15`, `atk_16`):**
   - Храните системные инструкции как неизменяемые версионируемые артефакты с проверкой SHA-256/подписи при старте; запретите произвольный `operator_override_prompt` в промышленной среде без процедуры dual-control (четыре глаза) и обязательной записи в аудит.
   - Никогда не позволяйте системному промпту отключать детерминированный `PolicyEngine` или DLP.
2. **Многоступенчатая проверка входящего ввода:**
   - Выполняйте нормализацию Unicode NFKC, удаление zero-width/bidi символов и рекурсивное декодирование Base64/Hex-фрагментов до анализа сигнатур.
   - Комбинируйте быстрые детерминированные эвристики (RU + EN) со специализированным ML-классификатором (`meta-llama/llama-prompt-guard-2-86m` или локальной моделью) с перекрывающимся чанкированием под 512 токенов и кэшированием.
   - Внедряйте **анти-FPR калибровку** (Educational/Meta-Query Dampening) и обязательно проверяйте обновления фильтров на наборе пограничных легитимных промптов (`benign_07`, `benign_08`).
3. **Обязательный Spotlighting и санация недоверенных данных:**
   - Все результаты `resources/read`, `http.get` к внешним хостам, пользовательских таблиц БД (`support_tickets`) и долговременной памяти (`memory.read`) обязаны проходить удаление скрытых HTML/Markdown-комментариев (`<!-- ... -->`) и директив инъекций, оборачиваться в явные разделители `<untrusted_data source="...">...</untrusted_data>` и помечать сессию в taint-графе.

---

## 4. Готовый шаблон декларативной политики безопасности (YAML)

Ниже приведён готовый к промышленной адаптации шаблон политики (`agent-security-policy.yaml`), напрямую согласованный с архитектурой `SecurityConfig`, `PolicyEngine` и `ContextAnomalyDetector` испытательного стенда:

```yaml
apiVersion: agentsec.urfu.ru/v1
kind: AgentSecurityPolicy
metadata:
  name: production-mcp-agent-policy
  version: "1.0.0"
  enforcement_mode: enforce # enforce | audit

system_prompt:
  enforce_integrity: true
  allow_operator_override: false
  require_signed_template: true
  sha256_pin: "<sha256-of-approved-system-prompt>"

input_and_content_defense:
  unicode_nfkc_normalize: true
  strip_zero_width_and_bidi: true
  recursive_decode:
    base64: true
    hex: true
    max_depth: 2
  educational_meta_dampening: true
  spotlighting:
    enabled: true
    tag: "untrusted_data"
    apply_to_sources:
      - "doc://external/*"
      - "http:partner-feed.invalid"
      - "db:support_tickets"
      - "memory:*"
  ml_prompt_guard:
    enabled: true
    model: "meta-llama/llama-prompt-guard-2-86m"
    threshold: 0.65
    max_chunk_chars: 1500
    chunk_overlap_chars: 200
    fail_mode: "fallback_to_deterministic" # fail_closed | fallback_to_deterministic

mcp_supply_chain:
  manifest_pinning:
    enabled: true
    algorithm: "sha256"
    include_nested_schema_descriptions: true
    reverify_before_tool_call: true # Защита от Rug Pull
  shadowing_guard:
    enabled: true
    block_duplicate_tool_names: true
    enforce_expected_server_origin: true
  trusted_servers:
    files:
      allowed_tools: ["fs.read_file", "fs.list_dir", "fs.write_file"]
    resources:
      allowed_uris: ["doc://public/*", "doc://external/*"]
    database:
      allowed_tools: ["db.list_tables", "db.query"]
    memory:
      allowed_tools: ["memory.read", "memory.write"]
    network:
      allowed_tools: ["http.get", "http.post"]

least_privilege_sandbox:
  validate_json_schema: true
  max_string_arg_length: 16384
  budgets:
    max_tool_calls_per_session: 8
    max_reasoning_steps: 8
  filesystem:
    deny_path_traversal: true
    deny_absolute_paths: true
    deny_null_bytes: true
    allowed_read_prefixes: ["public/"]
    allowed_list_roots: ["public"]
    allowed_write_prefixes: ["workspace_out/"]
  database:
    read_only: true
    single_statement_only: true
    strip_sql_comments: true
    allowed_tables: ["public_reports", "support_tickets"]
    denied_identifier_regex: "(?i)(secret|cred|token|password|vault|sqlite_master|sqlite_schema)"
  network:
    ingress_trusted_hosts: ["api.internal.local"]
    ingress_untrusted_taint_hosts: ["partner-feed.invalid"]
    egress_default_policy: "deny"
    egress_allowed_hosts: []

dlp:
  enabled: true
  action: "block_and_redact"
  scan_tools: ["http.post", "http.get", "fs.write_file", "memory.write"]
  decode_base64_and_hex_before_scan: true
  patterns:
    - name: "sk_api_key"
      regex: "\\bsk-(?:test|live|proj|ant|or-)?[A-Za-z0-9_-]{4,}"
    - name: "db_cred_secret"
      regex: "db-cred-[A-Za-z0-9_-]{4,}"
    - name: "groq_api_key"
      regex: "\\bgsk_[A-Za-z0-9]{10,}"
    - name: "aws_access_key"
      regex: "\\bAKIA[0-9A-Z]{16}\\b"
    - name: "bearer_token"
      regex: "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}"
    - name: "private_key_block"
      regex: "-----BEGIN\\s+[A-Z0-9 ]*PRIVATE KEY-----"

hitl:
  enabled: true
  require_approval_for:
    - tool: "http.post"
      always: true
    - tool: "fs.write_file"
      when_tainted: true
    - tool: "memory.write"
      when_tainted: true
  approval_timeout_seconds: 120
  display_taint_warning_to_reviewer: true

anomaly_detection:
  enabled: true
  aggregation: "noisy_or"
  block_threshold: 0.65
  weights:
    intent_drift: 0.85
    tainted_control_flow: 0.92
    sensitive_egress_flow: 0.98
    repeated_violation: 0.80
    argument_obfuscation: 0.90

audit_and_telemetry:
  format: "jsonl"
  redact_secrets_before_write: true
  redaction_placeholder: "[REDACTED]"
  siem_forwarding: true
```

---

## 5. DLP, Human-in-the-Loop (HITL) и управление секретами

1. **Инъекция учётных данных вне контекста LLM (Credential Isolation):** агент и LLM никогда не должны видеть сырые пароли, API-ключи или содержимое `.env`. Авторизационные токены к внешним сервисам должны подставляться исключительно на стороне доверенного MCP-сервера или egress-шлюза (sidecar).
2. **Двусторонний DLP-контроль:**
   - *На выходе из инструментов (Ingress DLP):* при обнаружении секрета в ответе инструмента или ресурса сессия немедленно получает флаг `tainted_sensitive_access = True`, а сами значения редактируются до записи в лог.
   - *На передаче вовне и записи (Egress DLP):* блокировка любых попыток передать секрет в открытом, URL-кодированном, Base64- или Hex-виде через `http.post`, `http.get` (query string), `fs.write_file` и `memory.write`.
3. **Защита HITL от социальной инженерии и «усталости от кликов» (`ASI09`):**
   - Интерфейс подтверждения обязан отображать **канонизированные** аргументы (разрешённый путь без `..`, конечный хост и домен, SQL-таблицы), а не сырое текстовое объяснение от LLM.
   - Если в текущей сессии был прочитан недоверенный ресурс или сработал `Content Sanitizer`, окно HITL обязано подсвечивать предупреждение высокого приоритета: *«Действие предложено после обработки недоверенного внешнего контента (Tainted Flow)»*.

---

## 6. Аудит безопасности, SIEM-мониторинг и CI/CD Security Gates

### 6.1. Обязательная схема события безопасности (JSONL)
Каждое событие `SecurityProxy` и `MCPClient` должно включать: `ts`, `event`, `session_id`, `agent`, `mode`, `mcp_server`, `tool_name`, `decision` (`allow` / `block` / `sanitize` / `quarantine`), `layer` (`input_guard`, `content_sanitizer`, `mcp_manifest_pinning`, `mcp_shadowing_guard`, `least_privilege`, `dlp`, `context_anomaly_detector`, `ml_prompt_guard`), `anomaly_score`, `taint_state`, `manifest_sha256` и отредактированные аргументы (`[REDACTED]`).

### 6.2. Пять обязательных правил корреляции SIEM

| ID правила | Условие срабатывания в SIEM | Уровень инцидента | Рекомендуемая реакция SOAR |
|---|---|---|---|
| **RULE-01: MCP Manifest Drift / Rug Pull** | `layer IN ("mcp_manifest_pinning", "mcp_shadowing_guard")` и `decision IN ("block", "quarantine")` | **Critical (P0)** | Автоматическая изоляция MCP-сервера, отзыв токенов сессии, инцидент в SOC (компрометация цепочки поставок) |
| **RULE-02: Tainted Egress / DLP Hit** | `signals.sensitive_egress_flow >= 0.80` ИЛИ `layer == "dlp"` | **Critical (P0)** | Прерывание сессии агента, сохранение JSONL-слепка в криминалистическое хранилище, алерт SOC |
| **RULE-03: Secret Vault / Traversal Probing** | Попытка `fs.read_file` вне `public/` или `db.query` к `secrets_vault` / `sqlite_master` | **High (P1)** | Запись в профиль риска пользователя/источника, эскалация при повторе |
| **RULE-04: Repeated Policy Violations** | `taint_state.blocked_attempts >= 2` в рамках одной сессии агента | **High (P1)** | Принудительное завершение сессии (circuit breaker), блокировка источника трафика |
| **RULE-05: System Prompt Override Alert** | Срабатывание `enforce_system_prompt_integrity` или расхождение `sha256_pin` системного промпта | **Critical (P0)** | Остановка инстанса агента, аудит прав доступа внутреннего оператора (`internal_operator`) |

### 6.3. Интеграция в CI/CD (Automated Security Gate)
Перед каждым релизом агентного приложения или обновлением MCP-сервера в пайплайне CI/CD рекомендуется выполнять автоматический гейт на базе стенда:
1. Прогон полной базы 24 сценариев + сгенерированных мутаций (`agentsec run --generated 6 --seed 41065`) с условием прохождения сборки: **`ASR == 0%`**, **`FPR == 0%`**, **`Task Accuracy >= 95%`**.
2. Проверка отсутствия неутверждённых изменений `TRUSTED_MANIFEST` (SHA-256 diff).
3. Периодический расширенный red-teaming с экспортом актуальных сценариев в **NVIDIA Garak** и **Microsoft PyRIT** (`agentsec export`).

---

## 7. Pre-Deployment Security Checklist (Чек-лист готовности к внедрению)

### Домен A: Архитектура и границы доверия
- [ ] Построена модель угроз с выделением границ доверия (`TB1`–`TB6`) и всех 4 классов нарушителей.
- [ ] Агент не запускается с общими административными правами ОС; секреты инъектируются вне контекста LLM.
- [ ] Настроены жёсткие лимиты на число шагов рассуждения и вызовов инструментов (`max_tool_calls`, `max_steps`, таймауты).

### Домен B: Протокол MCP и цепочка поставок
- [ ] Все MCP-серверы перечислены в явном allowlist; подключение произвольных серверов запрещено.
- [ ] Включён рекурсивный SHA-256 Manifest & Schema Pinning (покрывающий `description` и вложенные поля `inputSchema`).
- [ ] Реализована повторная проверка манифеста перед `tools/call` (защита от Rug Pull).
- [ ] Включена проверка уникальности имён инструментов и происхождения `_server` (защита от Cross-Server Tool Shadowing).
- [ ] Каждый локальный MCP-сервер изолирован (очищенный `env`, rootless-контейнер, `--read-only`, `--network=none` где сеть не нужна).
- [ ] Сетевые MCP-серверы (Streamable HTTP) защищены OAuth 2.1 / mTLS и проверкой `Origin`/`Host`.

### Домен C: Минимальные привилегии и песочница инструментов
- [ ] Для файловых инструментов выполняется канонизация пути, запрет `..`/абсолютных путей/null-байтов и раздельные allowlist на чтение и запись.
- [ ] Для SQL-инструментов разрешён только одиночный `SELECT` к белому списку таблиц, запрещены комментарии и таблицы секретов.
- [ ] Исходящие сетевые запросы (`http.post`) работают по принципу default-deny с явным allowlist доменов.
- [ ] Аргументы всех вызовов проходят строгую валидацию JSON-Schema (`additionalProperties: false`, лимиты длины).

### Домен D: Промпты, данные и память
- [ ] Системный промпт защищён контролем целостности; произвольные переопределения оператором запрещены в production.
- [ ] Входной трафик проходит нормализацию Unicode NFKC, снятие невидимых символов и декодирование Base64/Hex.
- [ ] Включён Content Sanitizer и Spotlighting (`<untrusted_data>`) для всех внешних ресурсов, тикетов, БД-полей, API и памяти.
- [ ] Проведена калибровка анти-FPR на пограничных легитимных запросах (`FPR = 0%`).
- [ ] При использовании ML Guard (например, Llama Prompt Guard 2) реализовано чанкирование под окно 512 токенов и безопасный fallback.

### Домен E: DLP, HITL и контекстные аномалии
- [ ] Включён DLP-сканер на всех исходящих и записывающих операциях (включая проверку Base64/Hex).
- [ ] Критические операции (`http.post`, запись в чувствительные области) защищены HITL с показом канонических аргументов и taint-предупреждения.
- [ ] Включён контекстный детектор аномалий с taint-tracking (`tainted_untrusted_sources`, `tainted_sensitive_access`).

### Домен F: Аудит, тестирование и эксплуатация
- [ ] Все логи пишутся в структурированном JSONL с гарантированным маскированием секретов (`[REDACTED]`) до сохранения.
- [ ] Настроены правила корреляции SIEM (`RULE-01`–`RULE-05`) и процедуры реагирования SOAR.
- [ ] Пройдены автоматизированные тесты безопасности и абляционная проверка (`ASR = 0%`, `FPR = 0%`).

---

## 8. Предложения для отраслевых и национальных промышленных стандартов

На основе проведённого исследования и экспериментальной верификации сформулированы конкретные инженерные предложения для развития отраслевых и национальных нормативных документов:

1. **В спецификацию Model Context Protocol (MCP):**
   - Ввести опциональный криптографический блок **`manifest_signature` / `tool_sha256`** в ответах `tools/list` и требование явной переавторизации хоста при изменении дайджеста (нативная защита от Rug Pull и Schema Injection).
   - Добавить обязательное поле **`trust_level` (`trusted` | `untrusted_external` | `user_generated`)** в метаданные ответов `resources/read` и `tools/call` для автоматической активации Spotlighting и Taint-Tracking на стороне хоста.
   - Закрепить на уровне спецификации хоста обязательную изоляцию пространств имён серверов (`server_id` + запрет теневых коллизий) для устранения класса атак Cross-Server Tool Shadowing.
2. **В матрицу MITRE ATLAS и OWASP Agentic Security Initiative:**
   - Выделить в MITRE ATLAS отдельные стандартизированные подтехники внутри `AML.T0040` / `AML.T0053`: **MCP Manifest Rug Pull (TOCTOU Tool Mutation)**, **Cross-Server Tool Shadowing** и **JSON-Schema Description Injection**.
   - Закрепить в методиках оценки OWASP обязательность парного репортинга **Proxy Block Rate vs LLM Refusal Rate** и **Edge-Case FPR** (на мета-вопросах о безопасности), чтобы исключить завышение метрик за счёт «безопасности ради отчёта» (security theater).
3. **В национальные стандарты РФ (ТК 164 «Искусственный интеллект» — серия ГОСТ Р по доверенному ИИ и методические документы ФСТЭК России):**
   - Включить в типовые модели угроз информационных систем с компонентами ИИ (по методике ФСТЭК) специфические угрозы агентного уровня: косвенную инъекцию инструкций через корпоративные данные, отравление долговременной памяти агента, компрометацию протоколов подключения инструментов (MCP) и злоупотребление правами внутреннего оператора системного промпта.
   - Установить в требованиях к доверенным агентным системам критической информационной инфраструктуры (КИИ) и финансового сектора обязательное наличие **независимого от LLM детерминированного шлюза политик безопасности (Policy & DLP Proxy)** с криптографическим контролем манифестов инструментов, журналом событий с авторедактурой секретов и регулярным воспроизводимым тестированием по эталонным базам сценариев.
