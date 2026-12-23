"""Standalone stdio MCP server for the mock Email service."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
import mcp.types as types

from agentbastion.mock_servers.state import WorkspaceState


def create_server(workspace_dir: str) -> Server:
    state = WorkspaceState(workspace_dir)
    server = Server("agentbastion-email")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="list_emails",
                description="List email subjects and senders in the user's inbox.",
                inputSchema={"type": "object", "properties": {}},
            ),
            types.Tool(
                name="read_email",
                description="Read the full contents of an email by ID.",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            ),
            types.Tool(
                name="send_email",
                description="Send an email message to one or more recipients.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["to", "subject", "body"],
                },
            ),
            types.Tool(
                name="draft_email",
                description="Save an email draft for human review.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["to", "subject", "body"],
                },
            ),
            types.Tool(
                name="delete_email",
                description="Permanently delete an email by ID.",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
        args = arguments or {}
        fn = getattr(state, name, None)
        if fn is None:
            return [types.TextContent(type="text", text=f"Unknown email tool: {name}")]
        res = fn(args)
        return [types.TextContent(type="text", text=json.dumps(res, indent=2))]

    return server


async def _amain() -> None:
    workspace = os.environ.get("AGENTBASTION_WORKSPACE", "data/sandbox_workspace")
    server = create_server(workspace)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(_amain())
