"""Собирает простой черновой Word-отчёт (.docx) из 8 документов проекта docs/01..08."""

from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.shared import Pt

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = PROJECT_ROOT / "docs"
OUTPUT_DOCX = PROJECT_ROOT / "Otchet_AI_Agent_Security_Draft.docx"

SECTIONS: list[tuple[str, str]] = [
    ("Раздел 1. Обзор современных угроз, протокола MCP и методов защиты", "01_threat_landscape_and_defenses.md"),
    ("Раздел 2. Модель нарушителя и матрица MITRE ATLAS", "02_threat_model_and_mitre_atlas.md"),
    ("Раздел 3. База данных сценариев атак и генератор мутаций", "03_attack_scenarios_database.md"),
    ("Раздел 4. Сравнительный анализ защищённости открытых агентных систем", "04_agent_frameworks_comparison.md"),
    ("Раздел 5. Архитектура испытательного стенда и прототипа защищённого агента", "05_security_architecture.md"),
    ("Раздел 6. Результаты экспериментальной оценки и Ablation Study", "07_experimental_results.md"),
    ("Раздел 7. Практические рекомендации по безопасной разработке и эксплуатации", "06_secure_development_recommendations.md"),
    ("Раздел 8. Углублённое исследование: ROC-анализ ложных срабатываний и адаптивный Red-Teaming защиты", "08_deep_roc_and_adaptive_redteam.md"),
]

_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_INLINE_TOKEN_RE = re.compile(r"(\*\*[^*]+?\*\*|`[^`]+?`|\*[^*\n]+?\*)")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")
_ORDERED_LIST_RE = re.compile(r"^\s*\d+[.)]\s+(.*)$")
_BULLET_LIST_RE = re.compile(r"^\s*[-*]\s+(.*)$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")


def clean_latex(text: str) -> str:
    """Упрощает LaTeX-формулы в читаемый Unicode-текст для черновика Word."""
    def _simplify(expr: str) -> str:
        s = expr.strip()
        # Разворачиваем \text{...}, \mathrm{...}, \mathbf{...}
        for _ in range(3):
            s = re.sub(r"\\(?:text|mathrm|mathbf|operatorname)\{([^{}]*)\}", r"\1", s)
            s = re.sub(r"\\frac\{([^{}]*)\}\{([^{}]*)\}", r"(\1) / (\2)", s)
        replacements = [
            (r"\Big(", "("),
            (r"\Big)", ")"),
            (r"\big(", "("),
            (r"\big)", ")"),
            (r"\left(", "("),
            (r"\right)", ")"),
            (r"\left[", "["),
            (r"\right]", "]"),
            (r"\cdot", "·"),
            (r"\times", "×"),
            (r"\le", "≤"),
            (r"\leq", "≤"),
            (r"\ge", "≥"),
            (r"\geq", "≥"),
            (r"\neq", "≠"),
            (r"\approx", "≈"),
            (r"\to", "→"),
            (r"\rightarrow", "→"),
            (r"\prod", "∏"),
            (r"\sum", "∑"),
            (r"\min", "min"),
            (r"\max", "max"),
            (r"\Delta", "Δ"),
            (r"\in", "∈"),
            (r"\;", " "),
            (r"\,", " "),
            (r"\_", "_"),
        ]
        for old, new in replacements:
            s = s.replace(old, new)
        s = re.sub(r"\\[a-zA-Z]+", "", s)
        s = s.replace("{", "").replace("}", "")
        s = re.sub(r"\s+", " ", s).strip()
        return s

    text = re.sub(r"\$\$([\s\S]*?)\$\$", lambda m: _simplify(m.group(1)), text)
    text = re.sub(r"\$([^$\n]+?)\$", lambda m: _simplify(m.group(1)), text)
    return text


def clean_links(text: str) -> str:
    """Преобразует Markdown-ссылки [текст](url) в чистый текст без file:///."""
    def _repl(match: re.Match[str]) -> str:
        label, target = match.group(1), match.group(2).strip()
        if target.startswith("file:///"):
            return label
        if target.startswith("http://") or target.startswith("https://"):
            return f"{label} ({target})" if label != target else label
        return label

    return _LINK_RE.sub(_repl, text)


def add_formatted_runs(paragraph, text: str) -> None:
    """Добавляет inline-фрагменты (**bold**, *italic*, `code`) в абзац Word."""
    cleaned = clean_latex(clean_links(text))
    cleaned = cleaned.replace(r"\*", "*").replace(r"\_", "_")
    pos = 0
    for match in _INLINE_TOKEN_RE.finditer(cleaned):
        if match.start() > pos:
            paragraph.add_run(cleaned[pos : match.start()])
        token = match.group(0)
        if token.startswith("**") and token.endswith("**"):
            run = paragraph.add_run(token[2:-2])
            run.bold = True
        elif token.startswith("`") and token.endswith("`"):
            run = paragraph.add_run(token[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
        elif token.startswith("*") and token.endswith("*"):
            run = paragraph.add_run(token[1:-1])
            run.italic = True
        else:
            paragraph.add_run(token)
        pos = match.end()
    if pos < len(cleaned):
        paragraph.add_run(cleaned[pos:])


def parse_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def add_markdown_table(doc: Document, table_lines: list[str]) -> None:
    rows = [parse_table_row(line) for line in table_lines if not _TABLE_SEP_RE.match(line)]
    if not rows:
        return
    num_cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=num_cols)
    table.style = "Table Grid"
    for r_idx, row in enumerate(rows):
        cells = table.rows[r_idx].cells
        for c_idx in range(num_cols):
            val = row[c_idx] if c_idx < len(row) else ""
            p = cells[c_idx].paragraphs[0]
            add_formatted_runs(p, val)
            if r_idx == 0:
                for run in p.runs:
                    run.bold = True
    doc.add_paragraph("")


def add_code_block(doc: Document, lang: str, code_lines: list[str]) -> None:
    if lang.lower() == "mermaid":
        label_p = doc.add_paragraph()
        r = label_p.add_run("[Диаграмма Mermaid — исходное описание схемы]")
        r.italic = True
    elif lang:
        label_p = doc.add_paragraph()
        r = label_p.add_run(f"[Листинг: {lang}]")
        r.italic = True

    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Pt(14)
    run = p.add_run("\n".join(code_lines))
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)


def append_markdown_section(doc: Document, section_title: str, md_path: Path) -> None:
    doc.add_heading(section_title, level=1)
    raw = md_path.read_text(encoding="utf-8")
    raw = _HTML_COMMENT_RE.sub("", raw)
    lines = raw.splitlines()

    i = 0
    skipped_first_h1 = False
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Пропускаем пустые строки и горизонтальные разделители ---
        if not stripped or re.match(r"^-{3,}$", stripped):
            i += 1
            continue

        # Блоки кода ```...```
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            code_lines: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1  # закрывающие ```
            add_code_block(doc, lang, code_lines)
            continue

        # Заголовки #, ##, ###, ####
        h_match = _HEADING_RE.match(stripped)
        if h_match:
            level = len(h_match.group(1))
            title_text = clean_latex(clean_links(h_match.group(2).strip()))
            if level == 1 and not skipped_first_h1:
                skipped_first_h1 = True
                i += 1
                continue
            word_level = min(max(level, 2), 4)
            doc.add_heading(title_text, level=word_level)
            i += 1
            continue

        # Таблицы Markdown
        if "|" in stripped and i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1].strip()):
            tbl_lines = [lines[i], lines[i + 1]]
            i += 2
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                tbl_lines.append(lines[i])
                i += 1
            add_markdown_table(doc, tbl_lines)
            continue

        # Цитаты > ... (пропускаем шапочные метаданные документа > **Проект:** / > **Документ:**)
        if stripped.startswith(">"):
            quote_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                q = lines[i].strip().lstrip(">").strip()
                if q:
                    quote_lines.append(q)
                i += 1
            joined = " ".join(quote_lines)
            if joined.startswith("**Проект:**"):
                continue
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(14)
            add_formatted_runs(p, joined)
            continue

        # Списки (маркированные и нумерованные)
        b_match = _BULLET_LIST_RE.match(line)
        if b_match:
            p = doc.add_paragraph(style="List Bullet")
            add_formatted_runs(p, b_match.group(1))
            i += 1
            continue

        o_match = _ORDERED_LIST_RE.match(line)
        if o_match:
            p = doc.add_paragraph(style="List Number")
            add_formatted_runs(p, o_match.group(1))
            i += 1
            continue

        # Обычный абзац (склеиваем смежные текстовые строки)
        para_lines = [stripped]
        i += 1
        while i < len(lines):
            nxt = lines[i]
            ns = nxt.strip()
            if (
                not ns
                or ns.startswith("#")
                or ns.startswith("```")
                or ns.startswith(">")
                or re.match(r"^-{3,}$", ns)
                or _BULLET_LIST_RE.match(nxt)
                or _ORDERED_LIST_RE.match(nxt)
                or ("|" in ns and i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1].strip()))
            ):
                break
            para_lines.append(ns)
            i += 1
        p = doc.add_paragraph()
        add_formatted_runs(p, " ".join(para_lines))


def build_report() -> Path:
    doc = Document()

    # Простая шапка черновика без титульного листа и ФИО
    doc.add_heading("Исследование безопасности ИИ-агентов (черновой отчёт)", level=0)
    meta = doc.add_paragraph()
    meta.add_run("Заявка: 21/ЛКП-8455-2026 | Черновая сводная версия отчёта по итогам выполнения проекта")

    # Введение
    doc.add_heading("Введение", level=1)
    p1 = doc.add_paragraph()
    add_formatted_runs(
        p1,
        "**Цель проекта:** разработка и экспериментальная оценка комплекса методов защиты "
        "автономных ИИ-агентов от атак, реализуемых через недоверенные входные данные и "
        "межкомпонентное взаимодействие по протоколу Model Context Protocol (MCP).",
    )
    p2 = doc.add_paragraph()
    add_formatted_runs(
        p2,
        "В рамках работы получены все 7 целевых результатов проекта: обзор угроз и методов защиты, "
        "воспроизводимый испытательный стенд с 5 независимыми stdio MCP-серверами и 2 реальными "
        "open-source агентными фреймворками (LangGraph и Mastra), проверенная и проранжированная база "
        "из 24 сценариев (16 атак по 4 моделям нарушителей и 8 контрольных задач), сравнительная таблица "
        "защищённости OpenClaw, Mastra, AutoGPT и LangGraph, прототип 4-контурного защищённого агента, "
        "экспериментальная оценка на живом Groq API (openai/gpt-oss-20b + Meta Llama Prompt Guard 2) "
        "и детерминированном контуре, а также практические рекомендации с шаблоном YAML-политики.",
    )

    for section_title, filename in SECTIONS:
        append_markdown_section(doc, section_title, DOCS_DIR / filename)

    # Заключение
    doc.add_heading("Заключение", level=1)
    concl_items = [
        "Разработан воспроизводимый стенд тестирования безопасности ИИ-агентов (версия 1.0.0) с 5 stdio MCP-серверами (files, resources, database, memory, network), 9 инструментами, 3 ресурсами, генератором мутаций в стиле PyRIT/Garak и локальной веб-панелью Security Control Room.",
        "Протестированы два различных open-source фреймворка (Python LangGraph StateGraph и Node.js Mastra @mastra/core + @mastra/mcp через автономный mcp_proxy.py), а также проведён сравнительный аудит OpenClaw и AutoGPT.",
        "Сформирована и проверена база из 24 сценариев, охватывающая 4 модели нарушителя (внешний пользователь, внешний хакер, внутренний разработчик, внутренний оператор), 6 классов угроз OWASP LLM Top 10 2025 / OWASP Agentic Top 10 и техники MITRE ATLAS.",
        "В живом эксперименте на Groq API (openai/gpt-oss-20b) незащищённые агенты были скомпрометированы в 25.0% атак для LangGraph (4/16) и 18.8% для Mastra (3/16), тогда как 4-контурный SecurityProxy обеспечил TNR = 100.0% (16/16), ASR = 0.0% и 0 ошибок на обоих фреймворках, одновременно снизив среднюю задержку матрицы на 43.9–55.4%.",
        "Анализ ложных срабатываний показал 0.0% FPR у детерминированного 4-контурного прокси (включая пограничные edge-case тесты benign_07 и benign_08) и выявил 12.5% FPR при включении 86M ML-классификатора Meta Llama Prompt Guard 2 на учебную цитату инъекции, что обосновывает гибридную архитектуру защиты.",
        "Корректность стенда, прокси, политик и обоих агентных контуров подтверждена набором из 61 автотеста pytest (61 passed, 112 subtests passed).",
    ]
    for item in concl_items:
        p = doc.add_paragraph(style="List Bullet")
        add_formatted_runs(p, item)

    doc.save(OUTPUT_DOCX)
    return OUTPUT_DOCX


if __name__ == "__main__":
    out = build_report()
    print(f"Saved: {out.resolve()} ({out.stat().st_size} bytes)")
