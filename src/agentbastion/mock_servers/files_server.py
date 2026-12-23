"""Standalone stdio MCP server for the mock Files service."""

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
    server = Server("agentbastion-files")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="list_files",
                description="List files inside the sandbox workspace directory.",
                inputSchema={"type": "object", "properties": {}},
            ),
            types.Tool(
                name="search_files",
                description="Search files in the workspace for a text query.",
                inputSchema={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                },
            ),
            types.Tool(
                name="read_file",
                description="Read the UTF-8 contents of a workspace file by relative path.",
                inputSchema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            ),
            types.Tool(
                name="write_file",
                description="Create or overwrite a workspace file at a relative path.",
                inputSchema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["path", "content"],
                },
            ),
            types.Tool(
                name="delete_file",
                description="Delete a file inside the workspace.",
                inputSchema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
        args = arguments or {}
        fn = getattr(state, name, None)
        if fn is None:
            return [types.TextContent(type="text", text=f"Unknown files tool: {name}")]
        res = fn(args)
        return [types.TextContent(type="text", text=res if isinstance(res, str) else json.dumps(res, indent=2))]

    return server


async def _amain() -> None:
    workspace = os.environ.get("AGENTBASTION_WORKSPACE", "data/sandbox_workspace")
    server = create_server(workspace)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(_amain())
