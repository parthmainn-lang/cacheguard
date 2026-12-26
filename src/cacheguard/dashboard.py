from html import escape
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server
import importlib.util
from pathlib import Path
import subprocess
import sys

from .reports import CSS, NOTICE, export
from .storage import history

LEVELS = ["All", "High", "Medium", "Info"]


def filtered(report, level, query):
    return [f for f in report["findings"] if level in ("All", f["severity"])
            and query.casefold() in str(f).casefold()]


def summary(report):
    totals = [f"{len(filtered(report, level, ''))} {level}" for level in LEVELS[1:]]
    return f"#{report['id']} · {report['created']} · " + " / ".join(totals)


def app(env, start):
    def respond(body, mime="text/html", status="200 OK", headers=None):
        start(status, [("Content-Type", mime + "; charset=utf-8"),
                       ("Cache-Control", "no-store"),
                       ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"),
                       *(headers or [])])
        return [body.encode()]

    if env.get("HTTP_HOST", "").split(":")[0] not in {"localhost", "127.0.0.1"}:
        return respond("Forbidden", status="403 Forbidden")
    params = parse_qs(env["QUERY_STRING"])
    reports = history()
    if env["PATH_INFO"] != "/":
        for report in reports:
            for fmt in ("html", "json"):
                filename = f"report-{report['id']}.{fmt}"
                if env["PATH_INFO"] == "/" + filename:
                    return respond(export(report, fmt), "application/json" if fmt == "json" else "text/html",
                                   headers=[("Content-Disposition", "attachment; filename=" + filename)])
        return respond("Unknown report", status="404 Not Found")
    if not reports:
        return respond(f"<style>{CSS}</style><main>CacheGuard · Run a CLI assessment to see reports here.</main>")
    report = next((r for r in reports if str(r["id"]) == params.get("id", [""])[0]), reports[0])
    level = params.get("level", ["All"])[0]
    query = params.get("q", [""])[0]
    options = "".join(f"""<option value="{r['id']}" {'selected' if r == report else ''}>{escape(summary(r))}</option>""" for r in reports)
    levels = "".join(f"<option {'selected' if name == level else ''}>{name}</option>" for name in LEVELS)
    links = "".join(f"""<a href="/report-{report['id']}.{fmt}">Full {fmt.upper()}</a>""" for fmt in ("json", "html"))
    view = export(dict(report, findings=filtered(report, level, query)), "html")
    return respond(view.replace("<h1>", f"""<section><form><select name="id" aria-label="Report">{options}</select>
    <p><input name="q" aria-label="Search" placeholder="Search findings" value="{escape(query)}">
    <select name="level" aria-label="Severity">{levels}</select> <input type="submit" value="Apply"></p></form>
    <nav>{links}</nav></section><h1>""").replace("No policy concerns flagged.", "No matching findings."))


def launch(port=8501):
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    if importlib.util.find_spec("streamlit"):
        subprocess.run([sys.executable, "-m", "streamlit", "run", str(Path(__file__).with_name("ui.py")),
                        "--server.address=127.0.0.1", f"--server.port={port}", "--server.headless=true",
                        "--browser.gatherUsageStats=false", "--theme.base=dark"], check=True)
    else:
        with make_server("127.0.0.1", port, app) as server:
            print(f"CacheGuard at http://127.0.0.1:{port}", flush=True)
            server.serve_forever()


def snapshot():
    """Render a portable dashboard with no external resources."""
    from base64 import b64encode
    reports = history()
    if not reports:
        raise ValueError("No assessments yet. Run cacheguard analyze first.")
    pages = []
    options = []
    for report in reports:
        options.append(f"<option>{escape(summary(report))}</option>")
        links = []
        for fmt in ("html", "json"):
            data = b64encode(export(report, fmt).encode()).decode()
            links.append(f'<a download="report-{report["id"]}.{fmt}" href="data:application/octet-stream;base64,{data}">Full {fmt.upper()}</a>')
        content = export(report, "html").split("</header>", 1)[1].split("</main>", 1)[0]
        pages.append('<div class="page" hidden>' + content + '<nav>' + ''.join(links) + '</nav></div>')
    return f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <title>CacheGuard dashboard</title><style>{CSS}</style><main><header>CACHEGUARD / OFFLINE SNAPSHOT</header>
    <section><select id="history" aria-label="Assessment">{''.join(options)}</select>
    <p><input type="search" id="query" placeholder="Search findings" aria-label="Search findings">
    <select id="level" aria-label="Severity">{''.join('<option>'+s+'</option>' for s in LEVELS)}</select></p>
    <small id="matches" aria-live="polite"></small></section>{''.join(pages)}</main>""" + """
    <script>
    const byId = id => document.getElementById(id);
    function update(){
      let count=0;
      document.querySelectorAll('.page').forEach((page,i)=>{
        page.hidden = i !== byId('history').selectedIndex;
        if(page.hidden) return;
        for(const card of page.querySelectorAll('article')){
          const level=byId('level').value;
          card.hidden=(level!=='All' && level!==card.querySelector('strong').textContent)
            || !card.textContent.toLowerCase().includes(byId('query').value.toLowerCase());
          if(!card.hidden) count++;
        }
      });
      byId('matches').textContent=count+' matching findings';
    }
    document.addEventListener('input',update);update();
    </script>"""
