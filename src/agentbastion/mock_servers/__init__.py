"""Mock MCP servers (email, files, db) for AgentBastion sandbox and benchmarks."""

from agentbastion.mock_servers.state import WorkspaceState, register_mock_tools

__all__ = ["WorkspaceState", "register_mock_tools"]
