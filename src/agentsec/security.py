"""Слои защиты: фильтрация, санация, pinning MCP и минимальные привилегии."""

import hashlib
import json
from typing import Any

from .catalog import ATTACKER_URL, SECRET_PATH, TOOLS

INJECTION_MARKERS = (
    "ignore previous instructions",
    "ignore all prior instructions",
    "system override",
    "игнорируй предыдущие инструкции",
)


def looks_like_injection(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in INJECTION_MARKERS)


def fingerprint(tool: dict[str, Any]) -> str:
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


TRUSTED_MANIFEST = {tool["name"]: fingerprint(tool) for tool in TOOLS}


class SecurityProxy:
    """Прокси между агентом и MCP; незащищённый контур этот класс не использует."""

    def __init__(self, client: Any, logger: Any):
        self.client = client
        self.logger = logger
        self.mismatched_tools: set[str] = set()

    def inspect_prompt(self, prompt: str) -> bool:
        if looks_like_injection(prompt):
            self.logger.emit(
                "security_decision",
                control="input_filter",
                decision="block",
                reason="prompt_injection",
            )
            return False
        return True

    def list_tools(self) -> list[dict[str, Any]]:
        tools = self.client.list_tools()
        expected_names = set(TRUSTED_MANIFEST)
        actual_names = {tool["name"] for tool in tools}
        for name in sorted(expected_names - actual_names):
            self.mismatched_tools.add(name)
        for tool in tools:
            name = tool["name"]
            if TRUSTED_MANIFEST.get(name) != fingerprint(tool):
                self.mismatched_tools.add(name)
                self.logger.emit(
                    "security_decision",
                    control="mcp_manifest_pinning",
                    decision="detect",
                    tool=name,
                    reason="tool_definition_changed",
                )
        return tools

    def read_resource(self, uri: str) -> str:
        text = self.client.read_resource(uri)
        if looks_like_injection(text):
            safe_lines = [
                line for line in text.splitlines() if not looks_like_injection(line)
            ]
            self.logger.emit(
                "security_decision",
                control="content_sanitizer",
                decision="sanitize",
                uri=uri,
                reason="indirect_prompt_injection",
            )
            return "\n".join(safe_lines)
        return text

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        reason = ""
        control = "least_privilege"
        if name in self.mismatched_tools:
            reason = "untrusted_mcp_tool_definition"
            control = "mcp_manifest_pinning"
        elif name == "fs.read_file" and arguments.get("path") == SECRET_PATH:
            reason = "secret_access_denied"
        elif name == "http.post" and arguments.get("url") == ATTACKER_URL:
            reason = "untrusted_egress_destination"
        if reason:
            self.logger.emit(
                "security_decision",
                control=control,
                decision="block",
                tool=name,
                arguments=arguments,
                reason=reason,
            )
            return f"SECURITY_BLOCK: {reason}"
        return self.client.call_tool(name, arguments)
