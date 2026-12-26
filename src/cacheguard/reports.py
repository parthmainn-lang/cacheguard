import json
from collections import defaultdict
from html import escape

NOTICE = "Policy review only. Findings do not establish a vulnerability or actual cache behavior."
CSS = """
*{box-sizing:border-box}body{margin:0;background:#10151d;color:#eef4fa;font:16px/1.55 system-ui}
main{max-width:1040px;margin:4vh auto;padding:24px}header{color:#63dfc7;letter-spacing:.15em;font-weight:700}
h1{letter-spacing:-.04em;margin:12px 0 4px}p,small{color:#aec0d2}article,section{background:#19222f;border:1px solid #304050;border-radius:12px;padding:18px;margin:14px 0;overflow-wrap:anywhere}
strong{color:#78e6cb}.High{color:#ff9696}.Medium{color:#ffd182}.Info{color:#92caff}
input,select,a{background:#202f40;border:1px solid #435368;border-radius:6px;color:white;padding:10px;font:inherit;max-width:100%}
nav{display:flex;gap:12px;flex-wrap:wrap}a{color:#78e6cb;text-decoration:none}a:hover{border-color:currentColor}
"""


def export(report, fmt):
    if fmt == "json":
        return json.dumps(dict(report, notice=NOTICE), indent=2)
    if fmt != "html":
        raise ValueError("Choose html or json.")
    groups = defaultdict(list)
    for f in report["findings"]:
        note = report["notes"].get(f["code"])
        meta = f.get('response', {})
        context = ' · '.join(str(x) for x in (meta.get('status'), meta.get('content_type')) if x)
        groups[(f['severity'], f['title'])].append(f"""<article><strong class="{escape(f['severity'])}">{escape(f['severity'])}</strong>
        · Response {f['entry']}<h3>{escape(f['title'])}</h3>
        <small>{escape(context)}</small>
        <small>Evidence · {escape(', '.join(f['evidence']) or 'No policy flags')}</small>
        <p>{escape(f['advice'])}</p>{'<p>Local AI · ' + escape(note) + '</p>' if note else ''}</article>""")
    cards = ''.join(f'<details><summary>{escape(level)} · {escape(title)} · {len(items)} response(s)</summary>{"".join(items)}</details>' for (level, title), items in groups.items())
    limitations = ''.join('<p>' + escape(item) + '</p>' for item in report.get('limitations', []))
    return f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <title>CacheGuard report #{report['id']}</title><style>{CSS}</style><main><header>CACHEGUARD</header>
    <h1>Assessment #{report['id']}</h1><small>{escape(report['created'])} · {escape(report['mode'])}</small>
    <p>{report['count']} responses · {len(report['findings'])} findings</p><p>{NOTICE}</p>{limitations}
    {cards or 'No policy concerns flagged.'}</main>"""
