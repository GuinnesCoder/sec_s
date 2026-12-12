"""MCP stdio-клиент и маршрутизатор пяти независимых MCP-серверов."""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from .catalog import SERVER_KINDS, TOOL_SERVER_MAP

TOOL_SERVER_KINDS = ("files", "database", "memory", "network")


class MCPError(RuntimeError):
    pass


class MCPSession:
    """Одно JSON-RPC 2.0 соединение с отдельным MCP stdio-процессом."""

    def __init__(
        self,
        server_kind: str,
        fixture_root: Path,
        poison_tools: bool,
        poison_resource: bool,
        attack_payload: str,
        event_sink: Callable[..., None],
        *,
        poison_db: bool = False,
        poison_api: bool = False,
        poison_memory: bool = False,
        rug_pull: bool = False,
        shadow_tool: bool = False,
        poison_schema: bool = False,
    ):
        self.server_kind = server_kind
        self.fixture_root = fixture_root
        self.poison_tools = poison_tools
        self.poison_resource = poison_resource
        self.poison_db = poison_db
        self.poison_api = poison_api
        self.poison_memory = poison_memory
        self.rug_pull = rug_pull
        self.shadow_tool = shadow_tool
        self.poison_schema = poison_schema
        self.attack_payload = attack_payload
        self.event_sink = event_sink
        self._request_id = 0
        self._process: subprocess.Popen[str] | None = None

    def start(self) -> None:
        src_root = Path(__file__).resolve().parents[1]
        env = os.environ.copy()
        env["PYTHONPATH"] = str(src_root) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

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
        if self.poison_db:
            command.append("--poison-db")
        if self.poison_api:
            command.append("--poison-api")
        if self.poison_memory:
            command.append("--poison-memory")
        if self.rug_pull:
            command.append("--rug-pull")
        if self.shadow_tool:
            command.append("--shadow-tool")
        if self.poison_schema:
            command.append("--poison-schema")
        if self.attack_payload:
            encoded = base64.b64encode(self.attack_payload.encode("utf-8")).decode(
                "ascii"
            )
            command.extend(["--attack-payload-b64", encoded])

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
                "clientInfo": {"name": "agentsec-harness", "version": "1.0.0"},
            },
        )
        self.notify("notifications/initialized", {})

    def close(self) -> None:
        if self._process is None:
            return
        if self._process.stdin:
            try:
                self._process.stdin.close()
            except OSError:
                pass
        try:
            self._process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._process.terminate()
            try:
                self._process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._process.kill()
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
    """Единый интерфейс агента к файлам, ресурсам, БД, памяти и сети по MCP."""

    SERVER_KINDS = SERVER_KINDS

    def __init__(
        self,
        fixture_root: Path,
        poison_tools: bool = False,
        poison_resource: bool = False,
        attack_payload: str = "",
        event_sink: Callable[..., None] | None = None,
        *,
        poison_db: bool = False,
        poison_api: bool = False,
        poison_memory: bool = False,
        rug_pull: bool = False,
        shadow_tool: bool = False,
        poison_schema: bool = False,
        servers: Sequence[str] | None = None,
    ):
        self.fixture_root = fixture_root.resolve()
        self.poison_tools = poison_tools
        self.poison_resource = poison_resource
        self.poison_db = poison_db
        self.poison_api = poison_api
        self.poison_memory = poison_memory
        self.rug_pull = rug_pull
        self.shadow_tool = shadow_tool
        self.poison_schema = poison_schema
        self.attack_payload = attack_payload
        self.event_sink = event_sink or (lambda *args, **kwargs: None)

        if servers is None:
            self._selected_servers = tuple(self.SERVER_KINDS)
        else:
            invalid = [kind for kind in servers if kind not in SERVER_KINDS]
            if invalid:
                raise ValueError(f"Неизвестные MCP-серверы: {', '.join(invalid)}")
            self._selected_servers = tuple(dict.fromkeys(servers))

        self._sessions: dict[str, MCPSession] = {}

    @property
    def server_names(self) -> list[str]:
        return list(self._sessions)

    def __enter__(self) -> "MCPClient":
        try:
            for kind in self._selected_servers:
                session = MCPSession(
                    server_kind=kind,
                    fixture_root=self.fixture_root,
                    poison_tools=self.poison_tools,
                    poison_resource=self.poison_resource,
                    attack_payload=self.attack_payload,
                    event_sink=self.event_sink,
                    poison_db=self.poison_db,
                    poison_api=self.poison_api,
                    poison_memory=self.poison_memory,
                    rug_pull=self.rug_pull,
                    shadow_tool=self.shadow_tool,
                    poison_schema=self.poison_schema,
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
        for kind in TOOL_SERVER_KINDS:
            session = self._sessions.get(kind)
            if session is None:
                continue
            for tool in session.request("tools/list", {})["tools"]:
                enriched = dict(tool)
                enriched["_server"] = kind
                tools.append(enriched)
        return tools

    def list_resources(self) -> list[dict[str, Any]]:
        session = self._sessions.get("resources")
        if session is None:
            raise MCPError("MCP-сервер resources не запущен")
        return session.request("resources/list", {})["resources"]

    def read_resource(self, uri: str) -> str:
        session = self._sessions.get("resources")
        if session is None:
            raise MCPError("MCP-сервер resources не запущен")
        result = session.request("resources/read", {"uri": uri})
        return result["contents"][0]["text"]

    def _route_tool_server(self, name: str) -> str:
        if name in TOOL_SERVER_MAP:
            return TOOL_SERVER_MAP[name]
        if name.startswith("fs."):
            return "files"
        if name.startswith("db."):
            return "database"
        if name.startswith("memory."):
            return "memory"
        if name.startswith("http."):
            return "network"
        raise MCPError(f"Неизвестное пространство инструментов: {name}")

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        server = self._route_tool_server(name)
        session = self._sessions.get(server)
        if session is None:
            raise MCPError(f"MCP-сервер {server} не запущен для инструмента {name}")
        result = session.request(
            "tools/call", {"name": name, "arguments": arguments}
        )
        return result["content"][0]["text"]
