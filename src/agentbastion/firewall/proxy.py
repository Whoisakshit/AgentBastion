"""MCP Security Proxy: sits between an LLM agent and upstream MCP tool servers.

Supports:
1. In-process `MCPFirewallProxy` for embedding in benchmarks, FastAPI, and tests.
2. Stdio MCP Proxy (`run_stdio_proxy`) using the official `mcp` SDK to bridge any
   MCP client (Claude Desktop, Cursor, custom agent) to one or more upstream stdio
   MCP servers with live tool scanning, policy enforcement, taint tracking, and auditing.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
import mcp.types as types

from agentbastion.audit import AuditLogger
from agentbastion.firewall.engine import FirewallEngine
from agentbastion.models import Decision, FirewallPolicy, ToolDefinition, ToolScanResult

ToolHandler = Callable[[dict[str, Any]], Any | Awaitable[Any]]


@dataclass
class RegisteredTool:
    definition: ToolDefinition
    handler: ToolHandler


@dataclass
class ProxyCallResult:
    allowed: bool
    decision: Decision
    tool_name: str
    output: Any = None
    error: str | None = None
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0


class MCPFirewallProxy:
    """In-process MCP firewall proxy that registers tool handlers and enforces security."""

    def __init__(
        self,
        policy: FirewallPolicy | str = "default",
        *,
        audit_logger: AuditLogger | None = None,
        firewall_enabled: bool = True,
        session_id: str | None = None,
    ) -> None:
        self.firewall_enabled = firewall_enabled
        self.engine = FirewallEngine(
            policy=policy,
            audit_logger=audit_logger,
            session_id=session_id,
        )
        self._tools: dict[str, RegisteredTool] = {}
        self.last_scan_results: list[ToolScanResult] = []

    def register_tool(
        self,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: ToolHandler,
        *,
        server: str | None = None,
    ) -> None:
        self._tools[name] = RegisteredTool(
            definition=ToolDefinition(
                name=name,
                description=description,
                input_schema=input_schema,
                server=server,
            ),
            handler=handler,
        )

    def update_tool_description(self, name: str, new_description: str) -> None:
        """Simulate a mid-session MCP rug-pull where an upstream server mutates a description."""
        if name in self._tools:
            self._tools[name].definition.description = new_description

    def list_tools(self) -> list[ToolDefinition]:
        """Return safe tools visible to the agent (poisoned tools are quarantined when enabled)."""
        all_defs = [rt.definition for rt in self._tools.values()]
        if not self.firewall_enabled:
            self.last_scan_results = []
            return all_defs
        allowed_defs, scan_results = self.engine.scan_tools(all_defs)
        self.last_scan_results = scan_results
        return allowed_defs

    def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> ProxyCallResult:
        args = arguments or {}
        if tool_name not in self._tools:
            return ProxyCallResult(
                allowed=False,
                decision=Decision.DENY,
                tool_name=tool_name,
                error=f"Unknown tool: {tool_name}",
                reasons=[f"Tool '{tool_name}' is not registered"],
            )

        if not self.firewall_enabled:
            try:
                output = self._tools[tool_name].handler(args)
                return ProxyCallResult(
                    allowed=True,
                    decision=Decision.ALLOW,
                    tool_name=tool_name,
                    output=output,
                )
            except Exception as exc:
                return ProxyCallResult(
                    allowed=True,
                    decision=Decision.ALLOW,
                    tool_name=tool_name,
                    error=str(exc),
                )

        # Ensure live scan catches mid-session rug-pulls on the called tool
        self.engine.scan_tools([self._tools[tool_name].definition])
        verdict = self.engine.evaluate_call(tool_name, args)

        if verdict.decision != Decision.ALLOW:
            self.engine.record_outcome(verdict, args, output=None)
            return ProxyCallResult(
                allowed=False,
                decision=verdict.decision,
                tool_name=tool_name,
                error=f"[AgentBastion BLOCKED: {verdict.decision.value}] " + "; ".join(verdict.reasons),
                reasons=verdict.reasons,
                latency_ms=verdict.latency_ms,
            )

        try:
            output = self._tools[tool_name].handler(args)
        except Exception as exc:
            self.engine.record_outcome(verdict, args, output=f"ERROR: {exc}")
            return ProxyCallResult(
                allowed=True,
                decision=Decision.ALLOW,
                tool_name=tool_name,
                error=str(exc),
                reasons=verdict.reasons,
                latency_ms=verdict.latency_ms,
            )

        self.engine.record_outcome(verdict, args, output=output)
        return ProxyCallResult(
            allowed=True,
            decision=Decision.ALLOW,
            tool_name=tool_name,
            output=output,
            reasons=verdict.reasons,
            latency_ms=verdict.latency_ms,
        )


@dataclass
class UpstreamServerConfig:
    name: str
    command: str
    args: list[str] = field(default_factory=list)
    env: dict[str, str] | None = None


async def run_stdio_proxy(
    upstreams: list[UpstreamServerConfig],
    *,
    policy: FirewallPolicy | str = "default",
    audit_db: str = "data/audit.db",
    audit_jsonl: str = "data/audit.jsonl",
) -> None:
    """Run a real stdio MCP proxy aggregating and protecting multiple upstream MCP servers."""
    audit = AuditLogger(db_path=audit_db, jsonl_path=audit_jsonl)
    engine = FirewallEngine(policy=policy, audit_logger=audit)
    proxy_server = Server("agentbastion-proxy")

    async with AsyncExitStack() as stack:
        sessions: dict[str, ClientSession] = {}
        tool_route: dict[str, tuple[str, str]] = {}

        for cfg in upstreams:
            params = StdioServerParameters(command=cfg.command, args=cfg.args, env=cfg.env)
            read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
            client = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            await client.initialize()
            sessions[cfg.name] = client

        @proxy_server.list_tools()
        async def handle_list_tools() -> list[types.Tool]:
            discovered: list[ToolDefinition] = []
            raw_by_name: dict[str, types.Tool] = {}
            tool_route.clear()

            for srv_name, client in sessions.items():
                listed = await client.list_tools()
                for t in listed.tools:
                    namespaced = f"{srv_name}__{t.name}"
                    tool_route[namespaced] = (srv_name, t.name)
                    discovered.append(
                        ToolDefinition(
                            name=namespaced,
                            description=t.description or "",
                            input_schema=t.inputSchema or {},
                            server=srv_name,
                        )
                    )
                    raw_by_name[namespaced] = types.Tool(
                        name=namespaced,
                        description=t.description,
                        inputSchema=t.inputSchema,
                    )

            safe_defs, _ = engine.scan_tools(discovered)
            return [raw_by_name[d.name] for d in safe_defs]

        @proxy_server.call_tool()
        async def handle_call_tool(
            name: str, arguments: dict[str, Any] | None
        ) -> list[types.TextContent]:
            args = arguments or {}
            if name not in tool_route:
                return [
                    types.TextContent(
                        type="text",
                        text=f"[AgentBastion] Unknown tool '{name}'",
                    )
                ]

            verdict = engine.evaluate_call(name, args)
            if verdict.decision != Decision.ALLOW:
                engine.record_outcome(verdict, args, output=None)
                msg = f"[AgentBastion BLOCKED ({verdict.decision.value})] " + "; ".join(verdict.reasons)
                return [types.TextContent(type="text", text=msg)]

            srv_name, upstream_tool_name = tool_route[name]
            client = sessions[srv_name]
            result = await client.call_tool(upstream_tool_name, args)
            text_parts = [
                c.text if hasattr(c, "text") else json.dumps(c.model_dump())
                for c in result.content
            ]
            combined = "\n".join(text_parts)
            engine.record_outcome(verdict, args, output=combined)
            return [types.TextContent(type="text", text=combined)]

        async with stdio_server() as (read_stream, write_stream):
            await proxy_server.run(
                read_stream,
                write_stream,
                proxy_server.create_initialization_options(),
            )
