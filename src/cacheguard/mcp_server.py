"""Local MCP access to CacheGuard's existing policy review."""
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .graph import analyze
from .storage import history

server = FastMCP("CacheGuard")
NOTICE = "Policy review only. Findings do not establish a vulnerability or actual cache behavior."


@server.tool()
def analyze_capture(file_path: str) -> dict:
    """Review a local HAR, JSON capture, or HTTP response header file.

    The rules-only report is saved to the local CacheGuard database. The input
    path must be accessible to the server. No network requests are made.
    """
    report = analyze(Path(file_path).expanduser(), rules_only=True)
    return {"notice": NOTICE, "report": report}


@server.tool()
def list_reports() -> dict:
    """List previously saved local CacheGuard reports."""
    return {"notice": NOTICE, "reports": history()}


def main():
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
