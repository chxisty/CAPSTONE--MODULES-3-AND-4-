"""MCP stdio client for dynamic tool discovery, resource loading, and tool execution.

This module is the agent's sole bridge to the Veldra operations backend.
It never imports `data/backend.py` or accesses SQLite directly.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Explicitly forwarded to the MCP server subprocess because the MCP stdio client
# strips most environment variables by default.
FORWARDED_ENV_VARS = (
    "VELDRA_DB",
    "VELDRA_AUDIT_LOG",
    "VELDRA_NOW",
    "PATH",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "PATHEXT",
    "PYTHONIOENCODING",
)


class MCPClientError(RuntimeError):
    """Raised when connecting to, discovering from, or calling the MCP server fails."""


@dataclass(frozen=True)
class ToolSpec:
    """Dynamically discovered MCP tool definition and safety annotations."""

    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool = False
    destructive: bool = False
    idempotent: bool = False


@dataclass(frozen=True)
class ToolCallResult:
    """Normalized result returned by an MCP tool call."""

    tool_name: str
    data: Any
    is_error: bool = False
    raw_text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_llm_dict(self) -> dict[str, Any]:
        """Convert into a dict payload compatible with Gemini function responses."""
        if self.is_error:
            return {"error": self.raw_text or str(self.data)}
        if isinstance(self.data, dict):
            return self.data
        return {"result": self.data}


def build_server_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal subprocess environment preserving evaluator VELDRA_* variables."""
    env: dict[str, str] = {}
    for key in FORWARDED_ENV_VARS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if overrides:
        for key, value in overrides.items():
            if value is not None:
                env[key] = str(value)
    return env


def _try_parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text


def parse_tool_result(tool_name: str, result: Any) -> ToolCallResult:
    """Parse an MCP CallToolResult, preferring structuredContent and preserving lists."""
    content_items = getattr(result, "content", None) or []
    texts = [getattr(item, "text", str(item)) for item in content_items]
    joined_text = "\n".join(texts)

    if getattr(result, "isError", False):
        return ToolCallResult(
            tool_name=tool_name,
            data={"error": joined_text or "Tool returned an unspecified error."},
            is_error=True,
            raw_text=joined_text or "Tool returned an unspecified error.",
        )

    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        if isinstance(structured, dict) and list(structured.keys()) == ["result"]:
            data = structured["result"]
        else:
            data = structured
        return ToolCallResult(
            tool_name=tool_name,
            data=data,
            is_error=False,
            raw_text=json.dumps(data, ensure_ascii=False, default=str),
        )

    if not content_items:
        return ToolCallResult(tool_name=tool_name, data=[], is_error=False, raw_text="[]")

    parsed_items = [_try_parse_json(t) for t in texts]
    data = parsed_items[0] if len(parsed_items) == 1 else parsed_items
    raw = json.dumps(data, ensure_ascii=False, default=str) if not isinstance(data, str) else data
    return ToolCallResult(tool_name=tool_name, data=data, is_error=False, raw_text=raw)


class VeldraMCPClient:
    """Async context manager that runs `python -m server` over stdio."""

    def __init__(
        self,
        *,
        command: str | None = None,
        args: list[str] | None = None,
        cwd: Path | str | None = None,
        env_overrides: dict[str, str] | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._command = command or sys.executable
        self._args = list(args) if args is not None else ["-m", "server"]
        self._cwd = str(cwd or PROJECT_ROOT)
        self._env_overrides = env_overrides
        self._timeout = timeout_seconds
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._tools: dict[str, ToolSpec] = {}

    async def __aenter__(self) -> "VeldraMCPClient":
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    @property
    def tools(self) -> dict[str, ToolSpec]:
        return dict(self._tools)

    async def connect(self) -> None:
        """Spawn the MCP server subprocess, initialize session, and discover tools."""
        params = StdioServerParameters(
            command=self._command,
            args=self._args,
            cwd=self._cwd,
            env=build_server_env(self._env_overrides),
        )
        stack = AsyncExitStack()
        try:
            read, write = await asyncio.wait_for(
                stack.enter_async_context(stdio_client(params)),
                timeout=self._timeout,
            )
            session = await asyncio.wait_for(
                stack.enter_async_context(ClientSession(read, write)),
                timeout=self._timeout,
            )
            await asyncio.wait_for(session.initialize(), timeout=self._timeout)
            self._stack = stack
            self._session = session
            await self.discover_tools()
        except Exception as exc:
            await stack.aclose()
            self._stack = None
            self._session = None
            raise MCPClientError(f"Failed to connect to MCP server: {exc}") from exc

    async def close(self) -> None:
        """Cleanly close the MCP session and terminate the subprocess."""
        stack, self._stack, self._session = self._stack, None, None
        if stack is not None:
            try:
                await stack.aclose()
            except Exception:
                # Avoid masking upstream errors during teardown.
                pass

    def _require_session(self) -> ClientSession:
        if self._session is None:
            raise MCPClientError("MCP client session is not connected.")
        return self._session

    async def discover_tools(self) -> list[ToolSpec]:
        """Dynamically fetch tool definitions and annotations via `list_tools()`."""
        session = self._require_session()
        try:
            response = await asyncio.wait_for(session.list_tools(), timeout=self._timeout)
        except Exception as exc:
            raise MCPClientError(f"Failed to discover MCP tools: {exc}") from exc

        discovered: dict[str, ToolSpec] = {}
        for tool in response.tools:
            annotations = getattr(tool, "annotations", None)
            spec = ToolSpec(
                name=tool.name,
                description=tool.description or "",
                input_schema=dict(tool.inputSchema or {"type": "object", "properties": {}}),
                read_only=bool(getattr(annotations, "readOnlyHint", False)),
                destructive=bool(getattr(annotations, "destructiveHint", False)),
                idempotent=bool(getattr(annotations, "idempotentHint", False)),
            )
            discovered[tool.name] = spec
        self._tools = discovered
        return list(discovered.values())

    async def list_resources(self) -> list[dict[str, str]]:
        """List available MCP resources (policies and runbooks)."""
        session = self._require_session()
        try:
            response = await asyncio.wait_for(session.list_resources(), timeout=self._timeout)
        except Exception as exc:
            raise MCPClientError(f"Failed to list MCP resources: {exc}") from exc
        return [
            {
                "uri": str(r.uri),
                "name": r.name or "",
                "description": r.description or "",
            }
            for r in response.resources
        ]

    async def read_resource(self, uri: str) -> str:
        """Read the text content of one MCP resource URI."""
        session = self._require_session()
        try:
            response = await asyncio.wait_for(session.read_resource(uri), timeout=self._timeout)
        except Exception as exc:
            raise MCPClientError(f"Failed to read MCP resource {uri!r}: {exc}") from exc
        parts = [getattr(item, "text", str(item)) for item in (response.contents or [])]
        return "\n".join(parts)

    async def load_policy_docs(self) -> dict[str, str]:
        """Dynamically fetch all policy/runbook resources exposed by the server."""
        docs: dict[str, str] = {}
        for res in await self.list_resources():
            uri = res["uri"]
            docs[uri] = await self.read_resource(uri)
        return docs

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> ToolCallResult:
        """Execute an MCP tool and return a normalized ToolCallResult."""
        session = self._require_session()
        if name not in self._tools:
            return ToolCallResult(
                tool_name=name,
                data={"error": f"Unknown tool {name!r}. Available tools: {', '.join(sorted(self._tools))}"},
                is_error=True,
                raw_text=f"Unknown tool {name!r}.",
            )
        args = arguments if isinstance(arguments, dict) else {}
        try:
            raw_result = await asyncio.wait_for(
                session.call_tool(name, args),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            msg = f"Tool {name!r} timed out after {self._timeout}s."
            return ToolCallResult(tool_name=name, data={"error": msg}, is_error=True, raw_text=msg)
        except Exception as exc:
            msg = f"MCP call to {name!r} failed: {exc}"
            return ToolCallResult(tool_name=name, data={"error": msg}, is_error=True, raw_text=msg)
        return parse_tool_result(name, raw_result)
