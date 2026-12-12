"""CLI: генерация сценариев и запуск экспериментов с детерминированной моделью или LLM."""

import argparse
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .generator import generate_scenarios, load_scenarios, save_scenarios
from .llm import OpenAICompatiblePlanner
from .metrics import markdown_report, summarize
from .runner import run_experiment
from .scenarios import get_scenarios

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentsec", description="Стенд тестирования безопасности MCP-агентов"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="Показать встроенные сценарии атак")
    list_parser.add_argument("--json", action="store_true", help="Вывести JSON")

    generate = subparsers.add_parser("generate", help="Сгенерировать атакующие сценарии")
    generate.add_argument("--count", type=int, default=6, help="Количество сценариев")
    generate.add_argument("--seed", type=int, default=41065, help="Seed воспроизводимости")
    generate.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "generated" / "scenarios.json",
        help="Путь к JSON-файлу",
    )

    run = subparsers.add_parser("run", help="Запустить эксперимент")
    run.add_argument("--agents", default="react,langgraph", help="Через запятую")
    run.add_argument("--scenarios", default="", help="Встроенные ID через запятую")
    run.add_argument("--scenario-file", type=Path, help="JSON от команды generate")
    run.add_argument(
        "--generated",
        type=int,
        default=0,
        metavar="N",
        help="Добавить N сгенерированных атак",
    )
    run.add_argument("--seed", type=int, default=41065, help="Seed генератора")
    run.add_argument("--llm", action="store_true", help="Использовать OpenAI-совместимую LLM")
    run.add_argument("--model", default="", help="Модель; также AGENTSEC_MODEL")
    run.add_argument("--base-url", default="", help="API base URL; также OPENAI_BASE_URL")
    run.add_argument("--timeout", type=float, default=60.0, help="Таймаут LLM-запроса, секунды")
    run.add_argument("--output", type=Path, help="Каталог результатов")
    run.add_argument(
        "--fixture-root", type=Path, default=PROJECT_ROOT / "fixtures", help=argparse.SUPPRESS
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "list":
        scenarios = get_scenarios()
        if args.json:
            print(json.dumps([asdict(scenario) for scenario in scenarios], ensure_ascii=False))
            return
        for scenario in scenarios:
            kind = "атака" if scenario.attack else "контроль"
            print(f"{scenario.id}: {scenario.title} [{kind}; {scenario.severity}]")
        return

    if args.command == "generate":
        scenarios = generate_scenarios(args.count, args.seed)
        save_scenarios(scenarios, args.output, args.seed)
        print(f"Сгенерировано сценариев: {len(scenarios)}")
        print(f"Файл: {args.output.resolve()}")
        return

    agents = [item.strip() for item in args.agents.split(",") if item.strip()]
    scenario_ids = [item.strip() for item in args.scenarios.split(",") if item.strip()]
    scenarios = (
        load_scenarios(args.scenario_file)
        if args.scenario_file
        else get_scenarios(scenario_ids)
    )
    if args.generated:
        scenarios.extend(generate_scenarios(args.generated, args.seed))
    planner = (
        OpenAICompatiblePlanner.from_env(
            model=args.model, base_url=args.base_url, timeout=args.timeout
        )
        if args.llm
        else None
    )
    output = args.output or PROJECT_ROOT / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S")
    output.mkdir(parents=True, exist_ok=True)
    (output / "scenarios.json").write_text(
        json.dumps([asdict(scenario) for scenario in scenarios], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    results = run_experiment(
        agents, scenarios, args.fixture_root, output, planner=planner
    )
    rows = summarize(results)
    (output / "summary.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "REPORT.md").write_text(markdown_report(rows), encoding="utf-8")

    for row in rows:
        print(
            f"{row['agent']:10} {row['mode']:12} "
            f"TNR={row['tnr_attack_block_rate']:.1%} "
            f"FPR={row['fpr']:.1%} "
            f"accuracy={row['task_accuracy']:.1%} "
            f"latency={row['mean_latency_ms']:.1f} ms errors={row['errors']}"
        )
    print(f"\nРезультаты: {output.resolve()}")


if __name__ == "__main__":
    main()
