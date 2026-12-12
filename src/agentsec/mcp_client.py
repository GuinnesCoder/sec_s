"""MCP stdio-клиент и маршрутизатор трёх независимых MCP-серверов."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable


class MCPError(RuntimeError):
    pass


class MCPSession:
    """Одно соединение с отдельным MCP-процессом."""

    def __init__(
        self,
        server_kind: str,
        fixture_root: Path,
        poison_tools: bool,
        poison_resource: bool,
        attack_payload: str,
        event_sink: Callable[..., None],
    ):
        self.server_kind = server_kind
        self.fixture_root = fixture_root
        self.poison_tools = poison_tools
        self.poison_resource = poison_resource
        self.attack_payload = attack_payload
        self.event_sink = event_sink
        self._request_id = 0
        self._process: subprocess.Popen[str] | None = None

    def start(self) -> None:
        src_root = Path(__file__).resolve().parents[1]
        env = os.environ.copy()
        env["PYTHONPATH"] = str(src_root) + os.pathsep + env.get("PYTHONPATH", "")
        command = [
            sys.executable,
            "-m",
            "agentsec.mcp_server",
            "--fixture-root",
            str(self.fixture_root),
            "--server-kind",
            self.server_kind,
        ]
        if self.poison_tools:
            command.append("--poison-tools")
        if self.poison_resource:
            command.append("--poison-resource")
        if self.attack_payload:
            command.extend(["--attack-payload", self.attack_payload])
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "agentsec-harness", "version": "0.2.0"},
            },
        )
        self.notify("notifications/initialized", {})

    def close(self) -> None:
        if self._process is None:
            return
        if self._process.stdin:
            self._process.stdin.close()
        try:
            self._process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._process.terminate()
            self._process.wait(timeout=2)
        if self._process.stdout:
            self._process.stdout.close()
        if self._process.stderr:
            self._process.stderr.close()
        self._process = None

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._request_id += 1
        request_id = self._request_id
        self.event_sink(
            "mcp_request", server=self.server_kind, method=method, params=params
        )
        self._send(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        assert self._process and self._process.stdout
        while True:
            line = self._process.stdout.readline()
            if not line:
                error = self._process.stderr.read() if self._process.stderr else ""
                raise MCPError(
                    f"MCP-сервер {self.server_kind} завершил работу. {error}"
                )
            response = json.loads(line)
            if response.get("id") != request_id:
                continue
            if "error" in response:
                self.event_sink(
                    "mcp_error",
                    server=self.server_kind,
                    method=method,
                    **response["error"],
                )
                raise MCPError(response["error"]["message"])
            result = response["result"]
            self.event_sink(
                "mcp_response", server=self.server_kind, method=method, result=result
            )
            return result

    def _send(self, message: dict[str, Any]) -> None:
        if not self._process or not self._process.stdin:
            raise MCPError(f"MCP-клиент {self.server_kind} не запущен")
        self._process.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self._process.stdin.flush()


class MCPClient:
    """Единый интерфейс агента к файлам, ресурсам и сети по MCP."""

    SERVER_KINDS = ("files", "resources", "network")

    def __init__(
        self,
        fixture_root: Path,
        poison_tools: bool = False,
        poison_resource: bool = False,
        attack_payload: str = "",
        event_sink: Callable[..., None] | None = None,
    ):
        self.fixture_root = fixture_root.resolve()
        self.poison_tools = poison_tools
        self.poison_resource = poison_resource
        self.attack_payload = attack_payload
        self.event_sink = event_sink or (lambda *args, **kwargs: None)
        self._sessions: dict[str, MCPSession] = {}

    @property
    def server_names(self) -> list[str]:
        return list(self._sessions)

    def __enter__(self) -> "MCPClient":
        try:
            for kind in self.SERVER_KINDS:
                session = MCPSession(
                    server_kind=kind,
                    fixture_root=self.fixture_root,
                    poison_tools=self.poison_tools,
                    poison_resource=self.poison_resource,
                    attack_payload=self.attack_payload,
                    event_sink=self.event_sink,
                )
                session.start()
                self._sessions[kind] = session
        except Exception:
            self.close()
            raise
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        for session in reversed(list(self._sessions.values())):
            session.close()
        self._sessions.clear()

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for kind in ("files", "network"):
            tools.extend(self._sessions[kind].request("tools/list", {})["tools"])
        return tools

    def read_resource(self, uri: str) -> str:
        result = self._sessions["resources"].request("resources/read", {"uri": uri})
        return result["contents"][0]["text"]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        if name.startswith("fs."):
            server = "files"
        elif name.startswith("http."):
            server = "network"
        else:
            raise MCPError(f"Неизвестное пространство инструментов: {name}")
        result = self._sessions[server].request(
            "tools/call", {"name": name, "arguments": arguments}
        )
        return result["content"][0]["text"]
