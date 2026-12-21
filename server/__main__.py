"""Entry point for the Veldra Incident Response MCP server (`python -m server`)."""
from __future__ import annotations

import logging
import sys

from mcp.server.fastmcp import FastMCP

from server.prompts import register_prompts
from server.resources import register_resources
from server.tools import register_tools

# Log to stderr only so stdout remains strictly reserved for MCP stdio JSON-RPC frames.
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def create_server() -> FastMCP:
    """Build and configure the FastMCP server with tools, resources, and prompts."""
    mcp = FastMCP("veldra-incident-response")
    register_tools(mcp)
    register_resources(mcp)
    register_prompts(mcp)
    return mcp


def main() -> None:
    server = create_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
