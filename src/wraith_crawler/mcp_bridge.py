from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select

from . import __version__
from .config import AppConfig, MCPServerConfig, MCPToolConfig
from .domain import redact_text, redact_url
from .logging import SENSITIVE_KEYS
from .persistence.database import Database
from .persistence.models import Application, Assessment, MCPInvocation


class MCPBridgeError(RuntimeError):
    """An MCP connection or explicitly approved tool call failed safely."""


class MCPStdioSession:
    """Small, bounded MCP stdio client with no shell or LLM callbacks."""

    def __init__(self, server: MCPServerConfig) -> None:
        self.server = server
        self.process: asyncio.subprocess.Process | None = None
        self._request_id = 0
        self._stderr = bytearray()
        self._stderr_task: asyncio.Task[None] | None = None
        self.protocol_version: str | None = None
        self.server_info: dict[str, Any] = {}

    async def __aenter__(self) -> MCPStdioSession:
        command = Path(self.server.command)
        if not command.is_file() or not os.access(command, os.X_OK):
            raise MCPBridgeError(f"MCP adapter is not executable: {command}")
        environment = {
            "HOME": os.environ.get("HOME", "/var/lib/wraith-crawler"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PYTHONUNBUFFERED": "1",
        }
        try:
            self.process = await asyncio.create_subprocess_exec(
                self.server.command,
                *self.server.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=environment,
                start_new_session=True,
                limit=self.server.max_response_bytes + 1,
            )
            assert self.process.stderr is not None
            self._stderr_task = asyncio.create_task(self._drain_stderr())
            initialize = await self._request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "wraith-crawler", "version": __version__},
                },
            )
            self.protocol_version = str(initialize.get("protocolVersion") or "")
            server_info = initialize.get("serverInfo")
            if isinstance(server_info, dict):
                self.server_info = _bounded_json(server_info)
            await self._notify("notifications/initialized", {})
            return self
        except Exception:
            await self.close()
            raise

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def list_tools(self) -> list[dict[str, Any]]:
        result = await self._request("tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise MCPBridgeError("MCP tools/list returned an invalid tool collection")
        return [tool for tool in tools if isinstance(tool, dict)]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = await self._request("tools/call", {"name": name, "arguments": arguments})
        return _bounded_json(result)

    async def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._request_id += 1
        request_id = self._request_id
        await self._write(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        try:
            async with asyncio.timeout(self.server.timeout_seconds):
                while True:
                    message = await self._read_message()
                    if message.get("id") == request_id:
                        if "error" in message:
                            raise MCPBridgeError(
                                f"MCP {method} failed: {redact_text(str(message['error']))[:500]}"
                            )
                        result = message.get("result")
                        if not isinstance(result, dict):
                            raise MCPBridgeError(f"MCP {method} returned a non-object result")
                        return result
                    if "method" in message and "id" in message:
                        await self._write(
                            {
                                "jsonrpc": "2.0",
                                "id": message["id"],
                                "error": {
                                    "code": -32601,
                                    "message": "Wraith does not accept MCP server callbacks",
                                },
                            }
                        )
        except TimeoutError as exc:
            raise MCPBridgeError(f"MCP {method} exceeded {self.server.timeout_seconds}s") from exc

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        await self._write({"jsonrpc": "2.0", "method": method, "params": params})

    async def _write(self, message: dict[str, Any]) -> None:
        if not self.process or not self.process.stdin:
            raise MCPBridgeError("MCP adapter is not running")
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        self.process.stdin.write(payload)
        try:
            await self.process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise MCPBridgeError(self._process_exit_message()) from exc

    async def _read_message(self) -> dict[str, Any]:
        if not self.process or not self.process.stdout:
            raise MCPBridgeError("MCP adapter is not running")
        try:
            line = await self.process.stdout.readline()
        except ValueError as exc:
            raise MCPBridgeError(
                f"MCP response exceeded {self.server.max_response_bytes} bytes"
            ) from exc
        if not line:
            raise MCPBridgeError(self._process_exit_message())
        if len(line) > self.server.max_response_bytes:
            raise MCPBridgeError(
                f"MCP response exceeded {self.server.max_response_bytes} bytes"
            )
        try:
            message = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MCPBridgeError("MCP adapter wrote non-protocol data to stdout") from exc
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise MCPBridgeError("MCP adapter returned an invalid JSON-RPC message")
        return message

    async def _drain_stderr(self) -> None:
        assert self.process is not None and self.process.stderr is not None
        while chunk := await self.process.stderr.read(4096):
            remaining = 16_384 - len(self._stderr)
            if remaining > 0:
                self._stderr.extend(chunk[:remaining])

    def _process_exit_message(self) -> str:
        detail = redact_text(self._stderr.decode("utf-8", errors="replace")).strip()
        suffix = f": {detail[:1000]}" if detail else ""
        code = self.process.returncode if self.process else "unknown"
        return f"MCP adapter exited before completing the request (code {code}){suffix}"

    async def close(self) -> None:
        if self.process and self.process.returncode is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(self.process.wait(), timeout=2.0)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        if self._stderr_task:
            try:
                await asyncio.wait_for(self._stderr_task, timeout=1.0)
            except TimeoutError:
                self._stderr_task.cancel()
        self.process = None


class MCPBridgeService:
    """Exact-assessment, allowlisted bridge from Wraith to an MCP server."""

    def __init__(self, database: Database, config: AppConfig) -> None:
        self.database = database
        self.config = config

    async def check(self, server_name: str | None = None) -> list[dict[str, Any]]:
        names = (
            [server_name]
            if server_name
            else [name for name, server in self.config.mcp.servers.items() if server.enabled]
        )
        if not names:
            raise MCPBridgeError("no MCP servers are enabled")
        return [await self.tools(name) for name in names]

    async def tools(self, server_name: str) -> dict[str, Any]:
        server = self._server(server_name)
        async with MCPStdioSession(server) as session:
            advertised = await session.list_tools()
        available = {str(tool.get("name")) for tool in advertised if tool.get("name")}
        return {
            "server": server_name,
            "server_info": session.server_info,
            "protocol_version": session.protocol_version,
            "advertised_tool_count": len(advertised),
            "allowlisted_tools": sorted(server.tools),
            "available_allowlisted_tools": sorted(set(server.tools) & available),
            "missing_allowlisted_tools": sorted(set(server.tools) - available),
        }

    async def invoke(
        self,
        assessment_id: str,
        server_name: str,
        tool_name: str,
        *,
        confirmed_authorized: bool,
    ) -> dict[str, Any]:
        if not confirmed_authorized:
            raise MCPBridgeError("MCP invocation requires --confirm-authorized")
        server = self._server(server_name)
        tool = server.tools.get(tool_name)
        if tool is None:
            raise MCPBridgeError(
                f"MCP tool {tool_name!r} is not allowlisted for server {server_name!r}"
            )
        target_url = self._assessment_target(assessment_id)
        arguments = dict(tool.fixed_arguments)
        arguments[tool.target_argument] = self._target_value(target_url, tool)
        invocation_id = self._start_invocation(
            assessment_id, server_name, tool_name, target_url, arguments
        )
        try:
            async with MCPStdioSession(server) as session:
                advertised = await session.list_tools()
                selected = next(
                    (item for item in advertised if item.get("name") == tool_name), None
                )
                if selected is None:
                    raise MCPBridgeError(
                        f"configured MCP tool {tool_name!r} was not advertised by {server_name!r}"
                    )
                schema = selected.get("inputSchema") or selected.get("input_schema")
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    if tool.target_argument not in schema["properties"]:
                        raise MCPBridgeError(
                            f"MCP tool {tool_name!r} does not accept configured target argument "
                            f"{tool.target_argument!r}"
                        )
                result = await session.call_tool(tool_name, arguments)
            if result.get("isError") is True:
                raise MCPBridgeError(f"MCP tool {tool_name!r} returned an error result")
            bounded = _bounded_json(result)
            self._finish_invocation(invocation_id, "completed", result=bounded)
            return {
                "invocation_id": invocation_id,
                "assessment_id": assessment_id,
                "server": server_name,
                "tool": tool_name,
                "target": redact_url(target_url),
                "status": "completed",
                "result": bounded,
            }
        except Exception as exc:
            message = redact_text(f"{type(exc).__name__}: {exc}")[:4_000]
            self._finish_invocation(invocation_id, "failed", error=message)
            if isinstance(exc, MCPBridgeError):
                raise
            raise MCPBridgeError(message) from exc

    def history(self, assessment_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.database.session() as session:
            statement = select(MCPInvocation).order_by(MCPInvocation.created_at.desc())
            if assessment_id:
                statement = statement.where(MCPInvocation.assessment_id == assessment_id)
            rows = session.scalars(statement.limit(max(1, min(limit, 1000))))
            return [self._serialize(row) for row in rows]

    def _server(self, name: str) -> MCPServerConfig:
        if not self.config.mcp.enabled:
            raise MCPBridgeError("MCP integration is disabled; set WRAITH_MCP_ENABLED=true")
        server = self.config.mcp.servers.get(name)
        if server is None:
            raise MCPBridgeError(f"MCP server is not configured: {name}")
        if not server.enabled:
            raise MCPBridgeError(f"MCP server is disabled: {name}")
        return server

    def _assessment_target(self, assessment_id: str) -> str:
        with self.database.session() as session:
            assessment = session.get(Assessment, assessment_id)
            if not assessment:
                raise MCPBridgeError(f"assessment not found: {assessment_id}")
            if assessment.status not in {"completed", "partial"}:
                raise MCPBridgeError("only completed or partial assessments can use MCP tools")
            application = session.get(Application, assessment.application_id)
            if not application:
                raise MCPBridgeError("assessment application is missing")
            return application.seed_url

    @staticmethod
    def _target_value(target_url: str, tool: MCPToolConfig) -> str:
        parts = urlsplit(target_url)
        if not parts.hostname:
            raise MCPBridgeError("assessment target has no valid hostname")
        if tool.target_format == "hostname":
            return parts.hostname
        if tool.target_format == "origin":
            return urlunsplit((parts.scheme, parts.netloc, "", "", "")).rstrip("/")
        return target_url

    def _start_invocation(
        self,
        assessment_id: str,
        server_name: str,
        tool_name: str,
        target_url: str,
        arguments: dict[str, Any],
    ) -> str:
        with self.database.session() as session:
            row = MCPInvocation(
                assessment_id=assessment_id,
                server_name=server_name,
                tool_name=tool_name,
                target_url=redact_url(target_url),
                status="running",
                arguments_json=_bounded_json(arguments),
                started_at=datetime.now(UTC),
            )
            session.add(row)
            session.flush()
            return row.id

    def _finish_invocation(
        self,
        invocation_id: str,
        status: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        with self.database.session() as session:
            row = session.get(MCPInvocation, invocation_id)
            if not row:
                return
            row.status = status
            row.result_json = result or {}
            row.error = error
            row.completed_at = datetime.now(UTC)

    @staticmethod
    def _serialize(row: MCPInvocation) -> dict[str, Any]:
        return {
            "id": row.id,
            "assessment_id": row.assessment_id,
            "server": row.server_name,
            "tool": row.tool_name,
            "target": redact_url(row.target_url),
            "status": row.status,
            "arguments": _bounded_json(row.arguments_json),
            "result": _bounded_json(row.result_json),
            "error": row.error,
            "started_at": row.started_at.isoformat(),
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        }


def _bounded_json(value: Any, *, depth: int = 0) -> Any:
    """Redact secrets and bound arbitrary MCP output before display or storage."""

    if depth >= 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        bounded: dict[str, Any] = {}
        for key, item in list(value.items())[:200]:
            name = str(key)[:128]
            if any(marker in name.lower() for marker in SENSITIVE_KEYS):
                bounded[name] = "[REDACTED]"
            else:
                bounded[name] = _bounded_json(item, depth=depth + 1)
        return bounded
    if isinstance(value, list):
        return [_bounded_json(item, depth=depth + 1) for item in value[:200]]
    if isinstance(value, str):
        return redact_text(value)[:20_000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))[:2_000]
