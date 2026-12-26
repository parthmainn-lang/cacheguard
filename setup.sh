#!/bin/sh
set -eu

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$project_dir"

usage() {
    printf '%s\n' 'Usage: ./setup.sh [--codex] [--claude]' \
        'Install CacheGuard and its MCP server. Optionally register with Codex and/or Claude Code.'
}

codex_register=false
claude_register=false
for arg in "$@"; do
    case "$arg" in
        --codex) codex_register=true ;;
        --claude) claude_register=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if ! command -v python3.13 >/dev/null 2>&1; then
    printf '%s\n' 'Python 3.13 is required. Install it and rerun setup.' >&2
    exit 1
fi
if [ ! -x .venv/bin/python ]; then
    python3.13 -m venv .venv
fi
.venv/bin/python -c 'import sys; assert sys.version_info >= (3, 13), "The existing .venv requires Python 3.13 or newer"'

if command -v uv >/dev/null 2>&1; then
    uv pip install --python .venv/bin/python -e '.[mcp]'
elif .venv/bin/python -m pip --version >/dev/null 2>&1; then
    .venv/bin/python -m pip install -e '.[mcp]'
else
    printf '%s\n' 'Install uv or pip for the virtual environment, then rerun setup.' >&2
    exit 1
fi

if [ "$codex_register" = true ]; then
    command -v codex >/dev/null 2>&1 || { printf '%s\n' 'codex command not found.' >&2; exit 1; }
    codex mcp add cacheguard -- "$project_dir/.venv/bin/cacheguard-mcp"
fi
if [ "$claude_register" = true ]; then
    command -v claude >/dev/null 2>&1 || { printf '%s\n' 'claude command not found.' >&2; exit 1; }
    claude mcp add --transport stdio cacheguard -- "$project_dir/.venv/bin/cacheguard-mcp"
fi

printf '%s\n' 'CacheGuard installed. Run ./cacheguard doctor to check the installation.'
