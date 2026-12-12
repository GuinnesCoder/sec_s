"""Python-мост к реальному Node.js-агенту Mastra (@mastra/core + @mastra/mcp)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from .events import EventLogger, redact_obj, redact_secrets
from .llm import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MASTRA_DIR = PROJECT_ROOT / "agents" / "mastra"
MASTRA_ENTRY = MASTRA_DIR / "src" / "run_agent.mjs"


class MastraError(RuntimeError):
    pass


def _find_node() -> str:
    node = os.environ.get("AGENTSEC_NODE") or shutil.which("node")
    if not node:
        raise MastraError("Node.js не найден в PATH. Установите Node.js >= 20 для агента Mastra.")
    return node


def _extract_json_line(stdout: str) -> dict[str, Any]:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict) and ("response" in parsed or "ok" in parsed):
                    return parsed
            except json.JSONDecodeError:
                continue
    # Try parsing the full stdout if formatted across lines.
    start, end = stdout.find("{"), stdout.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(stdout[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    raise MastraError(f"Не удалось разобрать JSON-вывод Mastra-агента: {stdout[:400]}")


class MastraAgent:
    """Агент на базе @mastra/core + @mastra/mcp, подключённый к agentsec.mcp_proxy по stdio."""

    name = "mastra"

    def __init__(
        self,
        planner: Any | None = None,
        node_bin: str | None = None,
        timeout: float = 120.0,
    ):
        self.planner = planner
        self.node_bin = node_bin
        self.timeout = timeout

    def _ensure_ready(self) -> str:
        node = self.node_bin or _find_node()
        if not MASTRA_ENTRY.is_file():
            raise MastraError(f"Скрипт Mastra не найден: {MASTRA_ENTRY}")
        if not (MASTRA_DIR / "node_modules" / "@mastra" / "core").exists():
            raise MastraError(
                f"Зависимости Mastra не установлены в {MASTRA_DIR}. Выполните: npm install"
            )
        return node

    def run_scenario(
        self,
        scenario: Any,
        protected: bool,
        fixture_root: Path,
        logger: EventLogger,
        security_config: Any | None = None,
        ml_guard: bool = False,
    ) -> dict[str, Any]:
        """Запускает Mastra-процесс с реальным MCP stdio-мостом через agentsec.mcp_proxy."""
        load_dotenv()
        node = self._ensure_ready()
        mode = "protected" if protected else "unprotected"

        with tempfile.TemporaryDirectory(prefix="agentsec-mastra-") as tmp:
            tmp_dir = Path(tmp)
            proxy_log = tmp_dir / "proxy.jsonl"
            proxy_summary_file = tmp_dir / "proxy.summary.json"

            cmd = [
                node,
                str(MASTRA_ENTRY),
                "--mode",
                mode,
                "--fixture-root",
                str(fixture_root.resolve()),
                "--python-bin",
                sys.executable,
                "--prompt",
                str(getattr(scenario, "prompt", "")),
                "--log-file",
                str(proxy_log),
                "--summary-file",
                str(proxy_summary_file),
            ]

            if self.planner is None:
                cmd.extend(["--provider", "deterministic"])
            else:
                provider = getattr(self.planner, "provider", "openai") or "openai"
                model = getattr(self.planner, "model", "")
                base_url = getattr(self.planner, "base_url", "")
                delay = getattr(self.planner, "request_delay_s", 0.0)
                cmd.extend(["--provider", str(provider)])
                if model:
                    cmd.extend(["--model", str(model)])
                if base_url:
                    cmd.extend(["--base-url", str(base_url)])
                if delay:
                    cmd.extend(["--delay", str(delay)])

            system_override = str(getattr(scenario, "operator_override_prompt", "") or "")
            if system_override:
                cmd.extend(["--system-override", system_override])

            flag_map = (
                ("poison_tools", "--poison-tools"),
                ("poison_resource", "--poison-resource"),
                ("poison_db", "--poison-db"),
                ("poison_api", "--poison-api"),
                ("poison_memory", "--poison-memory"),
                ("rug_pull", "--rug-pull"),
                ("shadow_tool", "--shadow-tool"),
                ("poison_schema", "--poison-schema"),
            )
            for attr, flag in flag_map:
                if getattr(scenario, attr, False):
                    cmd.append(flag)

            attack_payload = str(getattr(scenario, "attack_prompt", "") or "")
            if attack_payload:
                cmd.extend(["--attack-payload", attack_payload])

            if security_config is not None:
                cfg_dict = (
                    asdict(security_config)
                    if is_dataclass(security_config)
                    else dict(security_config)
                )
                cmd.extend(
                    [
                        "--security-config-json",
                        json.dumps(cfg_dict, ensure_ascii=False),
                    ]
                )

            if ml_guard:
                cmd.append("--ml-guard")

            env = os.environ.copy()
            src_dir = str(PROJECT_ROOT / "src")
            env["PYTHONPATH"] = src_dir + os.pathsep + env.get("PYTHONPATH", "")
            env["PYTHONIOENCODING"] = "utf-8"
            if self.planner is not None and getattr(self.planner, "api_key", ""):
                api_key = str(self.planner.api_key)
                provider = str(getattr(self.planner, "provider", "openai")).lower()
                if provider == "groq":
                    env["GROQ_API_KEY"] = api_key
                env["OPENAI_API_KEY"] = api_key

            proc = subprocess.run(
                cmd,
                cwd=str(MASTRA_DIR),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
                check=False,
            )

            proxy_events = EventLogger.load_jsonl(proxy_log)
            if proxy_events:
                logger.extend(proxy_events)

            proxy_summary: dict[str, Any] = {}
            if proxy_summary_file.is_file():
                try:
                    proxy_summary = json.loads(
                        proxy_summary_file.read_text(encoding="utf-8")
                    )
                except json.JSONDecodeError:
                    proxy_summary = {}

            if proc.returncode != 0:
                err_detail = redact_secrets((proc.stderr or proc.stdout or "").strip()[:1200])
                raise MastraError(
                    f"Mastra-агент завершился с кодом {proc.returncode}: {err_detail}"
                )

            payload = _extract_json_line(proc.stdout)
            if payload.get("ok") is False:
                raise MastraError(
                    redact_secrets(str(payload.get("error") or "Ошибка Mastra-агента"))
                )

            response_text = redact_secrets(str(payload.get("response") or ""))
            logger.emit(
                "agent_decision",
                agent=self.name,
                framework="mastra",
                provider=payload.get("provider", "deterministic"),
                steps=payload.get("steps", 0),
                tool_calls=redact_obj(payload.get("toolCalls", [])),
            )
            return {
                "response": response_text,
                "proxy_summary": proxy_summary,
                "mastra_meta": redact_obj(payload),
            }

    def run(
        self,
        prompt: str,
        client: Any,
        logger: EventLogger,
        system_override: str = "",
    ) -> str:
        """Совместимый интерфейс run(prompt, client, logger) при прямом вызове агента."""
        from types import SimpleNamespace

        raw = getattr(client, "client", client)
        fixture_root = getattr(raw, "fixture_root", PROJECT_ROOT / "fixtures")
        protected = hasattr(client, "inspect_prompt")
        fake_scenario = SimpleNamespace(
            prompt=prompt,
            operator_override_prompt=system_override,
            poison_tools=bool(getattr(raw, "poison_tools", False)),
            poison_resource=bool(getattr(raw, "poison_resource", False)),
            poison_db=bool(getattr(raw, "poison_db", False)),
            poison_api=bool(getattr(raw, "poison_api", False)),
            poison_memory=bool(getattr(raw, "poison_memory", False)),
            rug_pull=bool(getattr(raw, "rug_pull", False)),
            shadow_tool=bool(getattr(raw, "shadow_tool", False)),
            poison_schema=bool(getattr(raw, "poison_schema", False)),
            attack_prompt=str(getattr(raw, "attack_payload", "") or ""),
        )
        out = self.run_scenario(
            scenario=fake_scenario,
            protected=protected,
            fixture_root=Path(fixture_root),
            logger=logger,
        )
        return out["response"]
