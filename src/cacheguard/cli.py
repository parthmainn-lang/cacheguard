import argparse
import importlib.util
import os
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

for key in ("LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2", "LANGSMITH_TRACING", "LANGSMITH_TRACING_V2"):
    os.environ[key] = "false"

from .dashboard import launch, summary, snapshot
from .graph import analyze
from .config import ai_status
from .reports import export, NOTICE
from .storage import history, location

try:
    import typer
    from rich.console import Console
    console = Console(markup=False, highlight=False)
    output = console.print
except ImportError:
    typer = None
    output = print


def run_analysis(file: Path, rules_only: bool = False):
    report = analyze(file, rules_only)
    output(summary(report))
    output(f"{report['count']} response{'s' if report['count'] != 1 else ''} · {report['mode']}")
    output(NOTICE)
    for limitation in report.get("limitations", []):
        output(limitation)
    groups = defaultdict(list)
    for finding in report["findings"]:
        groups[finding["code"]].append(finding)
    for findings in groups.values():
        first = findings[0]
        output(f"  {first['severity']} · {first['title']} · {len(findings)} response(s)")
        output("  " + first["advice"])
        for f in findings:
            meta = f.get("response", {})
            context = " · ".join(str(x) for x in (meta.get("status"), meta.get("content_type")) if x)
            output(f"    Response {f['entry']}" + (" · " + context if context else "") + " · " + (", ".join(f["evidence"]) or "No policy flags"))
        if first["code"] in report["notes"]:
            output("  Local AI · " + report["notes"][first["code"]])


def list_reports():
    output("\n".join(map(summary, history())) or "No assessments yet.")


def show_report(id: int, format: str = "html"):
    for item in history():
        if item["id"] == id:
            print(export(item, format))
            return
    raise ValueError("Unknown report ID. Run cacheguard history.")


def doctor():
    output(f"Python {sys.version.split()[0]} · database {location()}")
    for name in ("langgraph", "langchain", "langchain_ollama", "streamlit", "typer", "rich", "pydantic"):
        output(name + (" installed" if importlib.util.find_spec(name) else " missing"))
    output(ai_status())


def dashboard(port: int = 8501, static: bool = False):
    if static:
        print(snapshot())
        return
    launch(port)


def commands():
    if typer:
        app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)

        @app.command("analyze")
        def check(file: Path = typer.Option(...), rules_only: bool = False):
            run_analysis(file, rules_only)

        @app.command("report")
        def report(id: int = typer.Option(...), format: str = "html"):
            show_report(id, format)

        app.command("history")(list_reports)
        app.command()(dashboard)
        app.command()(doctor)
        app(prog_name="cacheguard")
        return
    parser = argparse.ArgumentParser(prog="cacheguard")
    subs = parser.add_subparsers(required=True)
    for name, func in [("analyze", run_analysis), ("history", list_reports), ("report", show_report),
                       ("dashboard", dashboard), ("doctor", doctor)]:
        sub = subs.add_parser(name)
        sub.set_defaults(func=func)
        if name == "analyze":
            sub.add_argument("--file", required=True, type=Path)
            sub.add_argument("--rules-only", action="store_true")
        if name == "report":
            sub.add_argument("--id", required=True, type=int)
            sub.add_argument("--format", default="html", choices=["json", "html"])
        if name == "dashboard":
            sub.add_argument("--port", type=int, default=8501)
            sub.add_argument("--static", action="store_true")
    args = vars(parser.parse_args())
    args.pop("func")(**args)


def main():
    try:
        commands()
    except (ValueError, OSError, sqlite3.Error) as exc:
        sys.exit(f"CacheGuard: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
