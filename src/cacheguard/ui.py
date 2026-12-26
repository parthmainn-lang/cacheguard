import streamlit as st
from cacheguard.dashboard import LEVELS, filtered, summary
from cacheguard.reports import export, NOTICE
from cacheguard.storage import history

st.set_page_config(page_title="CacheGuard", layout="wide")
st.title("CacheGuard")
st.caption(NOTICE)
st.sidebar.button("Refresh history")
reports = history()
if not reports:
    st.info("Run a CLI assessment to see reports here.")
    st.stop()
report = st.sidebar.selectbox("Assessment history", reports, format_func=summary)
st.caption(f"{report['created']} · {report['mode']}")
for limitation in report.get("limitations", []):
    st.info(limitation)
for col, name in zip(st.columns(4), ["Responses", *LEVELS[1:]]):
    col.metric(name, report["count"] if name == "Responses" else len(filtered(report, name, "")))
level = st.sidebar.selectbox("Severity", LEVELS)
query = st.text_input("Search findings")
for fmt in ("html", "json"):
    st.sidebar.download_button("Full " + fmt.upper(), export(report, fmt),
                               f"report-{report['id']}.{fmt}", mime="text/html" if fmt == "html" else "application/json")
matches = filtered(report, level, query)
st.subheader(f"{len(matches)} matching findings")
groups = {}
for f in matches:
    groups.setdefault((f['severity'], f['title']), []).append(f)
for (severity, title), findings in groups.items():
    with st.expander(f"{severity} · {title} · {len(findings)} response(s)"):
        for f in findings:
            meta = f.get("response", {})
            context = " · ".join(str(x) for x in (meta.get("status"), meta.get("content_type")) if x)
            st.write(f"Response {f['entry']}" + (" · " + context if context else ""))
            st.text("Evidence · " + (", ".join(f["evidence"]) or "No policy flags"))
            st.write(f["advice"])
            if f["code"] in report["notes"]:
                st.text("Local AI · " + report["notes"][f["code"]])
