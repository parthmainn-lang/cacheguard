# CacheGuard

CacheGuard reviews saved HTTP response headers and HAR captures for cache-policy risks. It is an offline review tool: it does not make URL requests, replay traffic, probe caches, or claim that a cache actually stored or disclosed a response.

Policy findings are prompts for manual review. Severity indicates review priority, not proof of exploitability.

## What it checks

- Conflicting `public` and `private` cache directives
- Shared-cache indications alongside `Set-Cookie`
- Missing `Cache-Control`
- Unsupported or malformed cache-policy syntax
- Cache-specific policy headers and overrides

URLs and paths are not retained in reports because they may contain secrets. Captures and reports can still contain sensitive information, so keep them private.

## Requirements

- Python 3.13 or newer
- `uv` or `pip` for the full installation
- Optional: Ollama with a local model for explanations (rules-only mode works without a model)

## Setup

Clone the repository and run the installer:

```sh
git clone https://github.com/parthmainn-lang/cacheguard.git
cd cacheguard
./setup.sh
```

The installer creates `.venv`, installs CacheGuard and its MCP extra, and verifies the Python version. It does not enable a model or change `.env`.

Check the installation:

```sh
./cacheguard doctor
```

If you only need the standard-library fallback, no installation is required; use the launcher directly after confirming Python 3.13 is available.

## Usage

Analyze a HAR capture using only deterministic rules:

```sh
./cacheguard analyze --file examples/demo.har --rules-only
```

Analyze a saved HTTP response-header block:

```sh
./cacheguard analyze --file examples/headers.txt
```

Review saved reports:

```sh
./cacheguard history
./cacheguard report --id 1 --format json > report.json
./cacheguard report --id 1 --format html > report.html
```

Generate or serve the local dashboard:

```sh
./cacheguard dashboard --static > dashboard.html
./cacheguard dashboard --port 8501
```

Then open <http://127.0.0.1:8501>. The server is intended for one trusted local user.

## Optional local model

CacheGuard works without AI. To enable explanations, start Ollama with a locally installed model and set `CACHEGUARD_MODEL` in the shell or project `.env`:

```sh
export CACHEGUARD_MODEL=your-local-model
./cacheguard analyze --file examples/demo.har
```

Only predefined policy titles are sent to `127.0.0.1:11434`. Model text is unverified and cannot change rule results or severity. Keep cloud features disabled in Ollama if the captures must remain local.

## MCP server

Install and register the MCP server with Codex:

```sh
./setup.sh --codex
```

Or with Claude Code:

```sh
./setup.sh --claude
```

The server exposes `analyze_capture` and `list_reports`. It reads files on the machine where the server runs, stores reports in `~/.cacheguard/reports.sqlite3`, and does not make network requests or verify real cache behavior.

## Development and tests

```sh
PYTHONPATH=src python3.13 -m unittest discover -s tests -v
```

With the development dependencies installed:

```sh
uv run pytest
```

## Data locations

- Reports: `~/.cacheguard/reports.sqlite3`
- Override the report directory with `CACHEGUARD_HOME`
- `.env` is ignored by Git; use `.env.example` as the template

## License

This project is currently distributed without a separate license file.
