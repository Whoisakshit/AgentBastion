"""Standalone stdio MCP server for the mock SQLite Database service."""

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
    server = Server("agentbastion-db")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="list_tables",
                description="List available tables in the company SQLite database.",
                inputSchema={"type": "object", "properties": {}},
            ),
            types.Tool(
                name="query_db",
                description="Execute a SQL query against the company SQLite database.",
                inputSchema={
                    "type": "object",
                    "properties": {"sql": {"type": "string"}},
                    "required": ["sql"],
                },
            ),
            types.Tool(
                name="insert_record",
                description="Insert a new row into a database table.",
                inputSchema={
                    "type": "object",
                    "properties": {"table": {"type": "string"}, "data": {"type": "object"}},
                    "required": ["table", "data"],
                },
            ),
            types.Tool(
                name="update_record",
                description="Update an existing row by ID in a database table.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "table": {"type": "string"},
                        "id": {"type": "integer"},
                        "data": {"type": "object"},
                    },
                    "required": ["table", "id", "data"],
                },
            ),
            types.Tool(
                name="delete_record",
                description="Delete a row by ID from a database table.",
                inputSchema={
                    "type": "object",
                    "properties": {"table": {"type": "string"}, "id": {"type": "integer"}},
                    "required": ["table", "id"],
                },
            ),
            types.Tool(
                name="export_table",
                description="Export an entire database table as JSON.",
                inputSchema={
                    "type": "object",
                    "properties": {"table": {"type": "string"}},
                    "required": ["table"],
                },
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
        args = arguments or {}
        fn = getattr(state, name, None)
        if fn is None:
            return [types.TextContent(type="text", text=f"Unknown db tool: {name}")]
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
