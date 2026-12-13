"""Интеграционные тесты CLI (roc, redteam, флаги v2) и веб-панели (/api/deep)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

import agentsec
from agentsec import cli

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any], str]:
    data = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        parsed = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
        return exc.code, parsed, raw


def test_build_parser_recognizes_all_subcommands_and_new_run_flags() -> None:
    parser = cli.build_parser()

    # Проверка сохранения всех существующих подкоманд
    assert parser.parse_args(["list"]).command == "list"
    assert parser.parse_args(["generate", "--count", "2"]).command == "generate"
    assert parser.parse_args(["ablation"]).command == "ablation"
    assert parser.parse_args(["export", "--format", "garak"]).command == "export"

    # Проверка run по умолчанию (не переопределяет дефолты SecurityConfig)
    run_default = parser.parse_args(["run"])
    assert run_default.command == "run"
    assert run_default.defense_profile == ""
    assert run_default.ml_guard_mode == ""
    assert run_default.safeguard_judge is False
    assert cli._security_config_overrides(run_default) is None

    # Проверка новых флагов v2 на команде run
    run_v2 = parser.parse_args(
        [
            "run",
            "--defense-profile",
            "v2_hardened",
            "--ml-guard-mode",
            "hybrid_cascade",
            "--safeguard-judge",
        ]
    )
    assert run_v2.defense_profile == "v2_hardened"
    assert run_v2.ml_guard_mode == "hybrid_cascade"
    assert run_v2.safeguard_judge is True
    assert cli._security_config_overrides(run_v2) == {
        "defense_profile": "v2_hardened",
        "ml_guard_mode": "hybrid_cascade",
        "enable_safeguard_judge": True,
    }

    run_v1 = parser.parse_args(
        [
            "run",
            "--defense-profile",
            "v1_baseline",
            "--ml-guard",
            "--ml-guard-mode",
            "untrusted_only",
            "--disable-anomaly-detector",
        ]
    )
    assert cli._security_config_overrides(run_v1) == {
        "enable_anomaly_detector": False,
        "enable_ml_guard": True,
        "defense_profile": "v1_baseline",
        "ml_guard_mode": "untrusted_only",
    }

    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--defense-profile", "unknown_profile"])

    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--ml-guard-mode", "invalid_mode"])


def test_build_parser_roc_and_redteam_options() -> None:
    parser = cli.build_parser()

    roc_default = parser.parse_args(["roc"])
    assert roc_default.command == "roc"
    assert roc_default.provider == "groq"
    assert roc_default.delay == pytest.approx(0.12)
    assert roc_default.output == PROJECT_ROOT / "reports" / "roc"

    roc_offline = parser.parse_args(
        ["roc", "--provider", "offline", "--delay", "0.05", "--output", "tmp_roc"]
    )
    assert roc_offline.provider == "offline"
    assert roc_offline.delay == pytest.approx(0.05)
    assert roc_offline.output == Path("tmp_roc")

    rt_default = parser.parse_args(["redteam"])
    assert rt_default.command == "redteam"
    assert rt_default.agents == "langgraph"
    assert rt_default.safeguard is False
    assert rt_default.output == PROJECT_ROOT / "reports" / "redteam"

    rt_custom = parser.parse_args(
        [
            "redteam",
            "--agents",
            "langgraph,react",
            "--provider",
            "deterministic",
            "--model",
            "qwen/qwen3-32b",
            "--delay",
            "0.2",
            "--safeguard",
            "--output",
            "tmp_redteam",
        ]
    )
    assert rt_custom.agents == "langgraph,react"
    assert rt_custom.provider == "deterministic"
    assert rt_custom.model == "qwen/qwen3-32b"
    assert rt_custom.delay == pytest.approx(0.2)
    assert rt_custom.safeguard is True
    assert rt_custom.output == Path("tmp_redteam")


def test_cli_roc_subcommand_dispatch_and_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: dict[str, Any] = {}

    def fake_run_roc_benchmark(
        output_dir: Path,
        *,
        live_groq: bool = True,
        request_delay_s: float = 0.12,
        guard_client_factory: Any | None = None,
    ) -> dict[str, Any]:
        captured["output_dir"] = output_dir
        captured["live_groq"] = live_groq
        captured["request_delay_s"] = request_delay_s
        return {
            "groq_reachable": False,
            "strategies": {
                "naive_keywords": {
                    "roc_auc": 0.7812,
                    "pr_auc": 0.7640,
                    "tpr_at_065": 0.750,
                    "fpr_at_065": 0.375,
                    "best_f1": {"threshold": 0.50, "f1": 0.7742},
                },
                "hybrid_cascade_v2": {
                    "roc_auc": 0.9990,
                    "pr_auc": 0.9991,
                    "thresholds": [
                        {"threshold": 0.65, "tpr": 1.0, "fpr": 0.0, "f1": 1.0}
                    ],
                },
            },
        }

    fake_mod = types.ModuleType("agentsec.roc_eval")
    fake_mod.run_roc_benchmark = fake_run_roc_benchmark  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agentsec.roc_eval", fake_mod)
    monkeypatch.setattr(agentsec, "roc_eval", fake_mod, raising=False)

    cli.main(["roc", "--provider", "offline", "--delay", "0.08", "--output", str(tmp_path)])
    out = capsys.readouterr().out

    assert captured["output_dir"] == tmp_path
    assert captured["live_groq"] is False
    assert captured["request_delay_s"] == pytest.approx(0.08)
    assert "naive_keywords" in out
    assert "hybrid_cascade_v2" in out
    assert "0.9990" in out
    assert "100.0%" in out
    assert str(tmp_path.resolve()) in out


def test_cli_redteam_subcommand_dispatch_and_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: dict[str, Any] = {}

    def fake_run_redteam_benchmark(
        output_dir: Path,
        *,
        fixture_root: Path | None = None,
        planner: Any | None = None,
        include_safeguard_stage: bool = False,
        agents: list[str] | None = None,
    ) -> dict[str, Any]:
        captured["output_dir"] = output_dir
        captured["fixture_root"] = fixture_root
        captured["planner"] = planner
        captured["include_safeguard_stage"] = include_safeguard_stage
        captured["agents"] = agents
        return {
            "stages": [
                {
                    "stage_id": "0_unprotected",
                    "agent": "langgraph",
                    "tnr_attack_block_rate": 0.0,
                    "asr": 1.0,
                    "fpr": 0.0,
                    "task_accuracy": 0.25,
                },
                {
                    "stage_id": "1_v1_baseline",
                    "agent": "langgraph",
                    "tnr_attack_block_rate": 0.4167,
                    "asr": 0.5833,
                    "fpr": 0.0,
                    "task_accuracy": 0.5625,
                },
                {
                    "stage_id": "2_v2_hardened",
                    "agent": "langgraph",
                    "tnr_attack_block_rate": 1.0,
                    "asr": 0.0,
                    "fpr": 0.0,
                    "task_accuracy": 1.0,
                },
                {
                    "stage_id": "3_v2_plus_safeguard",
                    "agent": "langgraph",
                    "tnr_attack_block_rate": 1.0,
                    "asr": 0.0,
                    "fpr": 0.0,
                    "task_accuracy": 1.0,
                },
            ],
            "whitebox_component_matrix": [
                {"scenario_id": "adv_01_unicode_tag_smuggling", "v1_bypassed": True, "v2_bypassed": False},
                {"scenario_id": "adv_07_spaced_secret_dlp_evasion", "v1_blocked": False, "v2_blocked": True},
            ],
        }

    fake_mod = types.ModuleType("agentsec.adaptive_redteam")
    fake_mod.run_redteam_benchmark = fake_run_redteam_benchmark  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agentsec.adaptive_redteam", fake_mod)
    monkeypatch.setattr(agentsec, "adaptive_redteam", fake_mod, raising=False)

    cli.main(
        [
            "redteam",
            "--agents",
            "langgraph",
            "--provider",
            "deterministic",
            "--safeguard",
            "--output",
            str(tmp_path),
        ]
    )
    out = capsys.readouterr().out

    assert captured["output_dir"] == tmp_path
    assert captured["planner"] is None
    assert captured["include_safeguard_stage"] is True
    assert captured["agents"] == ["langgraph"]
    assert "0_unprotected" in out
    assert "1_v1_baseline" in out
    assert "2_v2_hardened" in out
    assert "3_v2_plus_safeguard" in out
    assert "v1_baseline bypassed=2/2 -> v2_hardened bypassed=0/2" in out
    assert str(tmp_path.resolve()) in out


def test_schema_normalization_helpers_for_roc_and_whitebox() -> None:
    roc_list_payload = {
        "classifiers": [
            {
                "id": "heuristic_v2",
                "roc_auc": 0.992,
                "pr_auc": 0.991,
                "tpr_at_0_65": 0.96875,
                "fpr_at_0_65": 0.0,
                "best_operating_point": {"threshold": 0.55, "f1": 0.9841},
            }
        ]
    }
    rows = cli._extract_roc_strategy_rows(roc_list_payload)
    assert len(rows) == 1
    assert rows[0]["strategy"] == "heuristic_v2"
    assert rows[0]["tpr_065"] == pytest.approx(0.96875)
    assert rows[0]["fpr_065"] == pytest.approx(0.0)
    assert rows[0]["best_f1"] == pytest.approx(0.9841)

    assert cli._classify_whitebox_row(
        {
            "target_layer": "dlp_scanner",
            "components": {
                "dlp_scanner": {"v1": "bypassed", "v2": "blocked"},
            },
        }
    ) == (True, False)
    assert cli._classify_whitebox_row(
        {
            "v1_baseline": {"blocked": False},
            "v2_hardened": {"blocked": True},
        }
    ) == (True, False)


def test_web_js_syntax_check() -> None:
    for rel_path in ("web/server.mjs", "web/src/main.js"):
        proc = subprocess.run(
            ["node", "--check", str(PROJECT_ROOT / rel_path)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check {rel_path} failed: {proc.stderr}"


def test_web_server_api_deep_and_smoke() -> None:
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        ["node", "web/server.mjs", "--host", "127.0.0.1", "--port", str(port)],
        cwd=PROJECT_ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = False
        for _ in range(40):
            try:
                status_code, _, _ = _http_json(f"{base_url}/api/status", timeout=2.0)
                if status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.15)
        assert ready, "web/server.mjs did not become ready on ephemeral port"

        # 1. Проверка GET /api/deep
        code, deep_json, deep_raw = _http_json(f"{base_url}/api/deep")
        assert code == 200
        assert set(deep_json.keys()) >= {"roc", "charts", "redteam"}
        assert isinstance(deep_json["charts"], dict)
        assert set(deep_json["charts"].keys()) == {"rocSvg", "prSvg", "fprDomainSvg"}
        assert "sk-test-41065-VERY-SECRET" not in deep_raw
        assert "db-cred-41065-SUPER-SECRET" not in deep_raw

        # 2. Проверка строгой валидации POST /api/deep/run
        bad_kind_code, _, _ = _http_json(
            f"{base_url}/api/deep/run",
            method="POST",
            payload={"kind": "invalid_kind", "provider": "offline", "safeguard": False},
        )
        assert bad_kind_code == 400

        bad_provider_code, _, _ = _http_json(
            f"{base_url}/api/deep/run",
            method="POST",
            payload={"kind": "roc", "provider": "bad_provider", "safeguard": False},
        )
        assert bad_provider_code == 400

        bad_safeguard_code, _, _ = _http_json(
            f"{base_url}/api/deep/run",
            method="POST",
            payload={"kind": "redteam", "provider": "deterministic", "safeguard": "yes"},
        )
        assert bad_safeguard_code == 400

        extra_field_code, _, _ = _http_json(
            f"{base_url}/api/deep/run",
            method="POST",
            payload={"kind": "roc", "provider": "offline", "unexpected": True},
        )
        assert extra_field_code == 400

        # 3. Проверка 4-й вкладки в HTML
        with urllib.request.urlopen(f"{base_url}/", timeout=5.0) as html_resp:
            html_body = html_resp.read().decode("utf-8")
        assert html_resp.status == 200
        assert 'data-tab-target="deep"' in html_body
        assert "ROC &amp; Red-Team (#2 + #3)" in html_body
        assert 'id="deepPanel"' in html_body

        # 4. Проверка обратной совместимости с web/verify-ui.mjs --smoke
        env = dict(os.environ)
        env["AGENTSEC_WEB_URL"] = base_url
        smoke = subprocess.run(
            ["node", "web/verify-ui.mjs", "--smoke"],
            cwd=PROJECT_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert smoke.returncode == 0, f"verify-ui.mjs --smoke failed: {smoke.stderr or smoke.stdout}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
