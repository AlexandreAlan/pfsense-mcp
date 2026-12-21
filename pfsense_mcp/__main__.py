"""Entry point: `python -m pfsense_mcp` boots the stdio MCP server."""

from .server import run_server

if __name__ == "__main__":
    run_server()
