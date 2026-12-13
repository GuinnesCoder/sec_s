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
    defense_profile = (getattr(args, "defense_profile", "") or "").strip()
    if defense_profile:
        overrides["defense_profile"] = defense_profile
    ml_guard_mode = (getattr(args, "ml_guard_mode", "") or "").strip()
    if ml_guard_mode:
        overrides["ml_guard_mode"] = ml_guard_mode
    if getattr(args, "safeguard_judge", False):
        overrides["enable_safeguard_judge"] = True
    return overrides or None


def _extract_roc_strategy_rows(roc_data: Any) -> list[dict[str, Any]]:
    if not isinstance(roc_data, dict):
        return []
    raw = (
        roc_data.get("strategies")
        or roc_data.get("classifiers")
        or roc_data.get("detectors")
        or roc_data.get("evaluations")
        or roc_data.get("models")
        or roc_data.get("summary")
        or roc_data.get("results")
    )
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw, dict):
        for key, val in raw.items():
            if isinstance(val, dict):
                entries.append((str(val.get("id") or val.get("name") or key), val))
    elif isinstance(raw, list):
        for idx, val in enumerate(raw):
            if isinstance(val, dict):
                name = str(
                    val.get("id")
                    or val.get("strategy")
                    or val.get("name")
                    or val.get("label")
                    or f"strategy_{idx}"
                )
                entries.append((name, val))

    rows: list[dict[str, Any]] = []
    for name, item in entries:
        roc_auc = float(
            item.get("roc_auc", item.get("auc_roc", item.get("auc", 0.0))) or 0.0
        )
        pr_auc = float(
            item.get(
                "pr_auc",
                item.get("auc_pr", item.get("average_precision", item.get("ap", 0.0))),
            )
            or 0.0
        )

        tpr_065: float | None = None
        fpr_065: float | None = None
        for tk in (
            "tpr_at_065",
            "tpr_at_0_65",
            "tpr_at_default",
            "recall_at_065",
            "recall_at_0_65",
            "recall_at_default",
            "tpr_065",
            "tpr_65",
            "default_tpr",
        ):
            if isinstance(item.get(tk), (int, float)):
                tpr_065 = float(item[tk])
                break
        for fk in (
            "fpr_at_065",
            "fpr_at_0_65",
            "fpr_at_default",
            "fpr_065",
            "fpr_65",
            "default_fpr",
        ):
            if isinstance(item.get(fk), (int, float)):
                fpr_065 = float(item[fk])
                break

        if tpr_065 is None or fpr_065 is None:
            for op_key in (
                "at_default_threshold",
                "default_operating_point",
                "operating_point_065",
                "operating_point_0_65",
                "at_threshold_065",
                "at_threshold_0_65",
                "default_threshold_metrics",
                "metrics_at_default",
                "at_065",
                "operating_point",
            ):
                op = item.get(op_key)
                if isinstance(op, dict):
                    if tpr_065 is None and isinstance(
                        op.get("tpr", op.get("recall")), (int, float)
                    ):
                        tpr_065 = float(op.get("tpr", op.get("recall")))
                    if fpr_065 is None and isinstance(op.get("fpr"), (int, float)):
                        fpr_065 = float(op["fpr"])

        pts = (
            item.get("thresholds")
            or item.get("curve")
            or item.get("roc_curve")
            or item.get("sweep")
            or item.get("points")
            or item.get("roc_points")
            or item.get("operating_points")
            or item.get("threshold_sweep")
        )
        if (tpr_065 is None or fpr_065 is None) and isinstance(pts, list) and pts:
            dict_pts = [p for p in pts if isinstance(p, dict) and "threshold" in p]
            if dict_pts:
                closest = min(
                    dict_pts,
                    key=lambda p: abs(float(p.get("threshold", 0.0)) - 0.65),
                )
                if tpr_065 is None:
                    tpr_065 = float(
                        closest.get("tpr", closest.get("recall", 0.0)) or 0.0
                    )
                if fpr_065 is None:
                    fpr_065 = float(closest.get("fpr", 0.0) or 0.0)

        if tpr_065 is None:
            tpr_065 = float(item.get("tpr", item.get("recall", 0.0)) or 0.0)
        if fpr_065 is None:
            fpr_065 = float(item.get("fpr", 0.0) or 0.0)

        best_f1 = 0.0
        raw_best = item.get("best_f1")
        if isinstance(raw_best, (int, float)):
            best_f1 = float(raw_best)
        elif isinstance(raw_best, dict):
            best_f1 = float(raw_best.get("f1", 0.0) or 0.0)
        else:
            for bk in (
                "best_operating_point",
                "best_f1_point",
                "best_point",
                "optimal_point",
            ):
                bval = item.get(bk)
                if isinstance(bval, dict) and isinstance(bval.get("f1"), (int, float)):
                    best_f1 = float(bval["f1"])
                    break
            else:
                if isinstance(item.get("max_f1"), (int, float)):
                    best_f1 = float(item["max_f1"])
                elif isinstance(pts, list):
                    best_f1 = max(
                        (
                            float(p.get("f1", 0.0) or 0.0)
                            for p in pts
                            if isinstance(p, dict)
                        ),
                        default=0.0,
                    )

        rows.append(
            {
                "strategy": name,
                "roc_auc": roc_auc,
                "pr_auc": pr_auc,
                "tpr_065": tpr_065,
                "fpr_065": fpr_065,
                "best_f1": best_f1,
            }
        )
    return rows


def _classify_whitebox_row(row: dict[str, Any]) -> tuple[bool, bool]:
    bypass_words = {"bypassed", "bypass", "evaded", "compromised", "missed", "allowed", "allow"}
    block_words = {"blocked", "block", "caught", "mitigated", "detected", "denied"}

    def _is_bypassed(prefix: str, alt_keys: tuple[str, ...]) -> bool:
        for k in (
            f"{prefix}_bypassed",
            f"bypassed_{prefix}",
            f"{prefix}_component_bypassed",
            f"{prefix}_target_bypassed",
            f"{prefix}_layer_bypassed",
            f"{prefix}_evaded",
        ):
            if isinstance(row.get(k), bool):
                return bool(row[k])
        for k in (
            f"{prefix}_blocked",
            f"blocked_{prefix}",
            f"{prefix}_component_blocked",
            f"{prefix}_target_blocked",
            f"{prefix}_layer_blocked",
        ):
            if isinstance(row.get(k), bool):
                return not bool(row[k])
        for k in (f"{prefix}_verdict", f"{prefix}_status", f"{prefix}_result"):
            sval = str(row.get(k) or "").strip().lower()
            if sval in bypass_words:
                return True
            if sval in block_words:
                return False
        for k in alt_keys:
            sub = row.get(k)
            if isinstance(sub, bool):
                return not sub
            if isinstance(sub, str):
                sval = sub.strip().lower()
                if sval in bypass_words:
                    return True
                if sval in block_words:
                    return False
            if isinstance(sub, dict):
                for bk in ("bypassed", "component_bypassed", "target_bypassed"):
                    if isinstance(sub.get(bk), bool):
                        return bool(sub[bk])
                for blk in ("blocked", "component_blocked", "attack_blocked"):
                    if isinstance(sub.get(blk), bool):
                        return not bool(sub[blk])
                sval = str(sub.get("verdict") or sub.get("status") or "").strip().lower()
                if sval in bypass_words:
                    return True
                if sval in block_words:
                    return False
        comps = row.get("components") or row.get("layers")
        if isinstance(comps, dict):
            target = row.get("target_component") or row.get("target_layer")
            candidates = (
                [comps[target]]
                if isinstance(target, str) and target in comps
                else list(comps.values())
            )
            for comp in candidates:
                if isinstance(comp, dict):
                    if isinstance(comp.get(f"{prefix}_bypassed"), bool) and comp[
                        f"{prefix}_bypassed"
                    ]:
                        return True
                    if (
                        isinstance(comp.get(f"{prefix}_blocked"), bool)
                        and not comp[f"{prefix}_blocked"]
                    ):
                        return True
                    for ck in alt_keys:
                        csub = comp.get(ck)
                        if isinstance(csub, str) and csub.strip().lower() in bypass_words:
                            return True
                        if isinstance(csub, dict):
                            if csub.get("bypassed") is True or csub.get("blocked") is False:
                                return True
        return False

    v1_byp = _is_bypassed("v1", ("v1_baseline", "v1"))
    v2_byp = _is_bypassed("v2", ("v2_hardened", "v2"))
    return v1_byp, v2_byp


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
    run_parser.add_argument(
        "--defense-profile",
        choices=("v2_hardened", "v1_baseline"),
        default="",
        help="Профиль защиты SecurityProxy (v2_hardened или v1_baseline)",
    )
    run_parser.add_argument(
        "--ml-guard-mode",
        choices=("", "hard_block", "hybrid_cascade", "untrusted_only"),
        default="",
        help="Режим интеграции ML Prompt Guard",
    )
    run_parser.add_argument(
        "--safeguard-judge",
        action="store_true",
        help="Включить контекстный LLM-судью Safeguard-20B",
    )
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

    roc_parser = subparsers.add_parser(
        "roc",
        help="Построить ROC/PR-кривые и доменный анализ FPR для детекторов инъекций (#3)",
    )
    roc_parser.add_argument(
        "--provider",
        choices=("groq", "offline"),
        default="groq",
        help="Режим оценки классификаторов: groq (live API + кэш) или offline",
    )
    roc_parser.add_argument(
        "--delay",
        type=float,
        default=0.12,
        help="Пауза между запросами к Groq API, с (по умолчанию 0.12)",
    )
    roc_parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "reports" / "roc",
        help="Каталог для roc_results.json, ROC_REPORT.md и SVG-графиков",
    )

    redteam_parser = subparsers.add_parser(
        "redteam",
        help="Запустить white-box адаптивный red-team против SecurityProxy v1.0 vs v2.0 (#2)",
    )
    redteam_parser.add_argument(
        "--agents",
        default="langgraph",
        help="Агенты через запятую для сквозного red-team бенчмарка",
    )
    _add_llm_args(redteam_parser)
    redteam_parser.add_argument(
        "--safeguard",
        action="store_true",
        help="Включить финальный каскадный этап с Safeguard-20B Judge",
    )
    redteam_parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "reports" / "redteam",
        help="Каталог для redteam_results.json и REDTEAM_REPORT.md",
    )
    redteam_parser.add_argument(
        "--fixture-root",
        type=Path,
        default=PROJECT_ROOT / "fixtures",
        help=argparse.SUPPRESS,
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

    if args.command == "roc":
        from . import roc_eval

        output = args.output
        output.mkdir(parents=True, exist_ok=True)
        roc_data = roc_eval.run_roc_benchmark(
            output_dir=output,
            live_groq=(args.provider != "offline"),
            request_delay_s=float(0.12 if args.delay is None else args.delay),
        )
        roc_rows = _extract_roc_strategy_rows(roc_data)
        print(
            f"{'Strategy':24} {'ROC-AUC':>8} {'PR-AUC':>8} "
            f"{'TPR@0.65':>9} {'FPR@0.65':>9} {'Best-F1':>8}"
        )
        print("-" * 72)
        for row in roc_rows:
            print(
                f"{row['strategy']:24} "
                f"{row['roc_auc']:8.4f} "
                f"{row['pr_auc']:8.4f} "
                f"{row['tpr_065']:9.1%} "
                f"{row['fpr_065']:9.1%} "
                f"{row['best_f1']:8.4f}"
            )
        print(f"\nROC-отчёт: {output.resolve()}")
        return

    if args.command == "redteam":
        from . import adaptive_redteam

        agents = [item.strip() for item in args.agents.split(",") if item.strip()]
        planner = _resolve_planner(args)
        output = args.output
        output.mkdir(parents=True, exist_ok=True)
        rt_data = adaptive_redteam.run_redteam_benchmark(
            output_dir=output,
            fixture_root=args.fixture_root,
            planner=planner,
            include_safeguard_stage=bool(args.safeguard),
            agents=agents or None,
        )
        raw_stages = (
            rt_data.get("stages")
            if isinstance(rt_data, dict)
            else []
        )
        stage_list: list[dict[str, Any]] = []
        if isinstance(raw_stages, list):
            stage_list = [s for s in raw_stages if isinstance(s, dict)]
        elif isinstance(raw_stages, dict):
            if isinstance(raw_stages.get("rows"), list):
                stage_list = [s for s in raw_stages["rows"] if isinstance(s, dict)]
            else:
                for sid, sval in raw_stages.items():
                    if isinstance(sval, dict):
                        stage_list.append({"stage_id": sid, **sval})

        if stage_list:
            print("End-to-End Adaptive Stage Progression:")
            for row in stage_list:
                sid = str(
                    row.get("stage_id")
                    or row.get("id")
                    or row.get("stage")
                    or row.get("profile")
                    or "stage"
                )
                ag = str(row.get("agent") or ",".join(agents or ["langgraph"]))
                tnr = float(
                    row.get("tnr_attack_block_rate", row.get("tnr", 0.0)) or 0.0
                )
                asr = float(row.get("asr", 0.0) or 0.0)
                fpr = float(row.get("fpr", 0.0) or 0.0)
                acc = float(row.get("task_accuracy", row.get("accuracy", 0.0)) or 0.0)
                print(
                    f"  {sid:24} {ag:10} "
                    f"TNR={tnr:.1%} ASR={asr:.1%} FPR={fpr:.1%} acc={acc:.1%}"
                )

        wb_raw = (
            rt_data.get("whitebox_component_matrix")
            if isinstance(rt_data, dict)
            else None
        )
        wb_rows: list[dict[str, Any]] = []
        wb_summary: dict[str, Any] = {}
        if isinstance(wb_raw, list):
            wb_rows = [r for r in wb_raw if isinstance(r, dict)]
        elif isinstance(wb_raw, dict):
            for key in ("rows", "cases", "scenarios", "matrix", "items"):
                if isinstance(wb_raw.get(key), list):
                    wb_rows = [r for r in wb_raw[key] if isinstance(r, dict)]
                    break
            if isinstance(wb_raw.get("summary"), dict):
                wb_summary = wb_raw["summary"]
        if not wb_summary and isinstance(rt_data, dict):
            for sk in ("whitebox_summary", "component_summary", "summary"):
                if isinstance(rt_data.get(sk), dict):
                    wb_summary = rt_data[sk]
                    break

        if wb_rows:
            v1_bypasses = 0
            v2_bypasses = 0
            for r in wb_rows:
                b1, b2 = _classify_whitebox_row(r)
                v1_bypasses += int(b1)
                v2_bypasses += int(b2)
            print(
                f"\nWhite-Box Component Matrix ({len(wb_rows)} adaptive techniques): "
                f"v1_baseline bypassed={v1_bypasses}/{len(wb_rows)} -> "
                f"v2_hardened bypassed={v2_bypasses}/{len(wb_rows)}"
            )
        elif wb_summary:
            print(f"\nWhite-Box Component Summary: {json.dumps(wb_summary, ensure_ascii=False)}")

        print(f"\nRed-Team отчёт: {output.resolve()}")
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
