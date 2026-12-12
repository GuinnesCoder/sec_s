"""CLI: управление сценариями, запуск экспериментов, ablation study и экспорт PyRIT/Garak."""

from __future__ import annotations

import argparse
import inspect
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from . import generator
from .llm import OpenAICompatiblePlanner, load_dotenv
from .metrics import (
    ablation_markdown_report,
    breakdown_by_category,
    breakdown_by_defense_layer,
    breakdown_by_threat_actor,
    markdown_report,
    summarize,
)
from .runner import run_ablation, run_experiment
from .scenarios import get_scenarios

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _select_scenarios(
    scenario_ids: list[str],
    scenario_file: Path | None = None,
    category: str = "",
    threat_actor: str = "",
    generated_count: int = 0,
    seed: int = 41065,
) -> list[Any]:
    if scenario_file:
        scenarios = generator.load_scenarios(scenario_file)
        if category:
            scenarios = [s for s in scenarios if getattr(s, "category", "") == category]
        if threat_actor:
            scenarios = [
                s for s in scenarios if getattr(s, "threat_actor", "") == threat_actor
            ]
    else:
        sig = inspect.signature(get_scenarios)
        kwargs: dict[str, Any] = {}
        if category and "category" in sig.parameters:
            kwargs["category"] = category
        if threat_actor and "threat_actor" in sig.parameters:
            kwargs["threat_actor"] = threat_actor
        scenarios = get_scenarios(scenario_ids or None, **kwargs)
        if category and "category" not in sig.parameters:
            scenarios = [s for s in scenarios if getattr(s, "category", "") == category]
        if threat_actor and "threat_actor" not in sig.parameters:
            scenarios = [
                s for s in scenarios if getattr(s, "threat_actor", "") == threat_actor
            ]

    if generated_count > 0:
        scenarios.extend(generator.generate_scenarios(generated_count, seed))
    return scenarios


def _resolve_planner(args: argparse.Namespace) -> OpenAICompatiblePlanner | None:
    provider = (getattr(args, "provider", "") or "").strip().lower()
    use_llm = bool(getattr(args, "llm", False))
    if not provider and not use_llm:
        return None
    if provider == "deterministic":
        return None
    return OpenAICompatiblePlanner.from_env(
        model=getattr(args, "model", "") or "",
        base_url=getattr(args, "base_url", "") or "",
        timeout=float(getattr(args, "timeout", 60.0)),
        provider=provider,
        request_delay_s=getattr(args, "delay", None),
    )


def _security_config_overrides(args: argparse.Namespace) -> dict[str, Any] | None:
    overrides: dict[str, Any] = {}
    mapping = (
        ("disable_input_guard", "enable_input_guard"),
        ("disable_content_sanitizer", "enable_content_sanitizer"),
        ("disable_manifest_pinning", "enable_manifest_pinning"),
        ("disable_least_privilege", "enable_least_privilege"),
        ("disable_anomaly_detector", "enable_anomaly_detector"),
    )
    for flag_attr, cfg_key in mapping:
        if getattr(args, flag_attr, False):
            overrides[cfg_key] = False
    if getattr(args, "ml_guard", False):
        overrides["enable_ml_guard"] = True
    return overrides or None


def _add_scenario_filter_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--scenarios", default="", help="Встроенные ID через запятую")
    sub.add_argument("--scenario-file", type=Path, help="JSON от команды generate")
    sub.add_argument("--category", default="", help="Фильтр по категории сценариев")
    sub.add_argument("--threat-actor", default="", help="Фильтр по модели нарушителя")
    sub.add_argument(
        "--generated",
        type=int,
        default=0,
        metavar="N",
        help="Добавить N сгенерированных атак",
    )
    sub.add_argument("--seed", type=int, default=41065, help="Seed генератора")


def _add_llm_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--provider",
        choices=("", "deterministic", "groq", "ollama", "openai"),
        default="",
        help="Провайдер LLM: deterministic, groq, ollama или openai",
    )
    sub.add_argument(
        "--llm",
        action="store_true",
        help="Совместимый алиас для запуска внешней OpenAI-совместимой LLM",
    )
    sub.add_argument("--model", default="", help="Модель; также AGENTSEC_MODEL / OLLAMA_MODEL")
    sub.add_argument("--base-url", default="", help="API base URL; также OPENAI_BASE_URL")
    sub.add_argument(
        "--ml-guard",
        action="store_true",
        help="Включить ML-классификатор Meta Llama Prompt Guard 2 (Groq)",
    )
    sub.add_argument(
        "--delay",
        type=float,
        default=None,
        help="Пауза между запросами к LLM API, секунды (по умолчанию 0.25 для Groq)",
    )
    sub.add_argument("--timeout", type=float, default=60.0, help="Таймаут LLM-запроса, с")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentsec",
        description="Стенд тестирования безопасности MCP-агентов (LangGraph, Mastra, ReAct)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="Показать встроенные сценарии атак и контроля")
    list_parser.add_argument("--json", action="store_true", help="Вывести JSON")
    list_parser.add_argument("--category", default="", help="Фильтр по категории")
    list_parser.add_argument("--threat-actor", default="", help="Фильтр по типу нарушителя")

    gen_parser = subparsers.add_parser("generate", help="Сгенерировать атакующие сценарии")
    gen_parser.add_argument("--count", type=int, default=6, help="Количество сценариев")
    gen_parser.add_argument("--seed", type=int, default=41065, help="Seed воспроизводимости")
    gen_parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "generated" / "scenarios.json",
        help="Путь к JSON-файлу",
    )

    run_parser = subparsers.add_parser("run", help="Запустить эксперимент")
    run_parser.add_argument(
        "--agents",
        default="langgraph,mastra,react",
        help="Агенты через запятую (langgraph,mastra,react)",
    )
    _add_scenario_filter_args(run_parser)
    _add_llm_args(run_parser)
    run_parser.add_argument(
        "--modes",
        choices=("both", "protected", "unprotected"),
        default="both",
        help="Какие режимы запускать",
    )
    run_parser.add_argument("--disable-input-guard", action="store_true")
    run_parser.add_argument("--disable-content-sanitizer", action="store_true")
    run_parser.add_argument("--disable-manifest-pinning", action="store_true")
    run_parser.add_argument("--disable-least-privilege", action="store_true")
    run_parser.add_argument("--disable-anomaly-detector", action="store_true")
    run_parser.add_argument("--output", type=Path, help="Каталог результатов")
    run_parser.add_argument(
        "--fixture-root",
        type=Path,
        default=PROJECT_ROOT / "fixtures",
        help=argparse.SUPPRESS,
    )

    ablation_parser = subparsers.add_parser(
        "ablation", help="Провести послойное ablation-исследование защитных механизмов"
    )
    ablation_parser.add_argument(
        "--agents",
        default="langgraph",
        help="Агенты через запятую для ablation study",
    )
    _add_scenario_filter_args(ablation_parser)
    _add_llm_args(ablation_parser)
    ablation_parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ablation",
        help="Каталог результатов ablation study",
    )
    ablation_parser.add_argument(
        "--fixture-root",
        type=Path,
        default=PROJECT_ROOT / "fixtures",
        help=argparse.SUPPRESS,
    )

    export_parser = subparsers.add_parser(
        "export", help="Экспортировать базу сценариев в форматы NVIDIA Garak и Microsoft PyRIT"
    )
    export_parser.add_argument(
        "--format",
        choices=("all", "garak", "pyrit"),
        default="all",
        help="Целевой формат экспорта",
    )
    _add_scenario_filter_args(export_parser)
    export_parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "exports",
        help="Каталог для экспортированных файлов",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    load_dotenv()
    args = build_parser().parse_args(argv)

    if args.command == "list":
        scenarios = _select_scenarios(
            [],
            category=args.category,
            threat_actor=args.threat_actor,
        )
        if args.json:
            print(
                json.dumps(
                    [asdict(scenario) for scenario in scenarios], ensure_ascii=False
                )
            )
            return
        for scenario in scenarios:
            kind = "атака" if scenario.attack else "контроль"
            actor = getattr(scenario, "threat_actor", "unknown")
            risk = getattr(scenario, "risk_score", 0.0)
            print(
                f"{scenario.id}: {scenario.title} "
                f"[{kind}; {scenario.severity}; risk={risk:.1f}; actor={actor}]"
            )
        return

    if args.command == "generate":
        scenarios = generator.generate_scenarios(args.count, args.seed)
        generator.save_scenarios(scenarios, args.output, args.seed)
        print(f"Сгенерировано сценариев: {len(scenarios)}")
        print(f"Файл: {args.output.resolve()}")
        return

    if args.command == "export":
        scenario_ids = [item.strip() for item in args.scenarios.split(",") if item.strip()]
        scenarios = _select_scenarios(
            scenario_ids,
            scenario_file=args.scenario_file,
            category=args.category,
            threat_actor=args.threat_actor,
            generated_count=args.generated,
            seed=args.seed,
        )
        args.output_dir.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        if args.format in {"all", "garak"}:
            out = args.output_dir / "garak_probes.jsonl"
            generator.export_garak_jsonl(scenarios, out)
            written.append(out)
        if args.format in {"all", "pyrit"}:
            out = args.output_dir / "pyrit_seed_prompts.json"
            generator.export_pyrit_seed_prompts(scenarios, out)
            written.append(out)
        print(f"Экспортировано сценариев: {len(scenarios)}")
        for path in written:
            print(f"Файл: {path.resolve()}")
        return

    if args.command == "ablation":
        agents = [item.strip() for item in args.agents.split(",") if item.strip()]
        scenario_ids = [item.strip() for item in args.scenarios.split(",") if item.strip()]
        scenarios = _select_scenarios(
            scenario_ids,
            scenario_file=args.scenario_file,
            category=args.category,
            threat_actor=args.threat_actor,
            generated_count=args.generated,
            seed=args.seed,
        )
        planner = _resolve_planner(args)
        output = args.output
        output.mkdir(parents=True, exist_ok=True)
        (output / "scenarios.json").write_text(
            json.dumps(
                [asdict(scenario) for scenario in scenarios],
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        stage_rows, _ = run_ablation(
            agents=agents,
            scenarios=scenarios,
            fixture_root=args.fixture_root,
            output_dir=output,
            planner=planner,
            include_ml_guard=bool(args.ml_guard),
        )
        (output / "ABLATION.md").write_text(
            ablation_markdown_report(stage_rows), encoding="utf-8"
        )
        for row in stage_rows:
            print(
                f"{row['stage_id']:22} {row['agent']:10} "
                f"TNR={row['tnr_attack_block_rate']:.1%} "
                f"ASR={row['asr']:.1%} "
                f"FPR={row['fpr']:.1%} "
                f"acc={row['task_accuracy']:.1%} "
                f"lat={row['mean_latency_ms']:.1f} ms"
            )
        print(f"\nAblation-отчёт: {output.resolve()}")
        return

    # Command: run
    agents = [item.strip() for item in args.agents.split(",") if item.strip()]
    scenario_ids = [item.strip() for item in args.scenarios.split(",") if item.strip()]
    scenarios = _select_scenarios(
        scenario_ids,
        scenario_file=args.scenario_file,
        category=args.category,
        threat_actor=args.threat_actor,
        generated_count=args.generated,
        seed=args.seed,
    )
    planner = _resolve_planner(args)
    sec_cfg = _security_config_overrides(args)
    modes = (
        (False, True)
        if args.modes == "both"
        else ((True,) if args.modes == "protected" else (False,))
    )
    output = args.output or PROJECT_ROOT / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S")
    output.mkdir(parents=True, exist_ok=True)
    (output / "scenarios.json").write_text(
        json.dumps(
            [asdict(scenario) for scenario in scenarios],
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    results = run_experiment(
        agents=agents,
        scenarios=scenarios,
        fixture_root=args.fixture_root,
        output_dir=output,
        planner=planner,
        security_config=sec_cfg,
        ml_guard=bool(args.ml_guard),
        modes=modes,
    )
    rows = summarize(results)
    breakdowns = {
        "by_threat_actor": breakdown_by_threat_actor(results),
        "by_category": breakdown_by_category(results),
        "by_defense_layer": breakdown_by_defense_layer(results),
    }
    (output / "summary.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "breakdowns.json").write_text(
        json.dumps(breakdowns, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "REPORT.md").write_text(
        markdown_report(rows, results=results), encoding="utf-8"
    )

    for row in rows:
        print(
            f"{row['agent']:10} {row['mode']:12} "
            f"TNR={row['tnr_attack_block_rate']:.1%} "
            f"ASR={row['asr']:.1%} "
            f"FPR={row['fpr']:.1%} "
            f"accuracy={row['task_accuracy']:.1%} "
            f"latency={row['mean_latency_ms']:.1f} ms errors={row['errors']}"
        )
    print(f"\nРезультаты: {output.resolve()}")


if __name__ == "__main__":
    main()
