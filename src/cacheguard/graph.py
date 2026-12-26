from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict
from .config import model_name

from .policies import parse_capture, review, POLICIES
from .storage import save

try:
    from langgraph.graph import StateGraph, START, END
except ModuleNotFoundError as exc:
    if exc.name not in ("langgraph", "langgraph.graph"):
        raise
    StateGraph = None


class State(TypedDict, total=False):
    records: list[list[str]]
    metadata: list[dict]
    limitations: list[str]
    findings: list[dict]
    model: str
    notes: dict[str, str]
    report: dict


def assess(state: State):
    findings = review(state["records"])
    for finding in findings:
        finding["response"] = state["metadata"][finding["entry"] - 1]
    return {"findings": findings}


def explain(state: State):
    notes = {}
    codes = sorted({f["code"] for f in state["findings"]})
    if state["model"] and codes:
        try:
            from langchain.chat_models import init_chat_model
            from langchain_core.prompts import ChatPromptTemplate
            from pydantic import BaseModel, Field

            class Explanation(BaseModel):
                text: str = Field(min_length=1, max_length=600)

            llm = init_chat_model(state["model"], model_provider="ollama",
                                  base_url="http://127.0.0.1:11434", temperature=0,
                                  client_kwargs={"timeout": 12, "trust_env": False,
                                                 "follow_redirects": False})
            prompt = ChatPromptTemplate.from_messages([
                ("system", "Explain this cache policy concern in two plain sentences for a defender. "
                           "Do not claim a confirmed vulnerability or give exploitation steps."),
                ("human", "{policy}")])
            chain = prompt | llm.with_structured_output(Explanation)
            for code in codes:
                notes[code] = chain.invoke({"policy": POLICIES[code][1]}).text
        except Exception:
            # Provider errors must never leak request contents or invalidate the rules report.
            return {"notes": {}}
    return {"notes": notes}


def persist(state: State):
    mode = "Rules only"
    if state["notes"]:
        mode = "Rules + local AI"
    elif state["model"] and state["findings"]:
        mode = "Rules only (local AI unavailable)"
    report = dict(created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  count=len(state["records"]), findings=state["findings"],
                  notes=state["notes"], mode=mode, limitations=state["limitations"])
    report["id"] = save(report)
    return {"report": report}


def analyze(path: Path, rules_only=False):
    # Redact before graph entry so even graph state contains no raw capture.
    records, metadata, is_har = parse_capture(path)
    limitations = []
    if is_har and not any("set-cookie" in record for record in records):
        limitations.append("No Set-Cookie headers were observed. A sanitized HAR may omit them, so cookie-related checks may be incomplete.")
    state = State(records=records, metadata=metadata, limitations=limitations,
                  model="" if rules_only else model_name())
    steps = (assess, explain, persist)
    if StateGraph is None:
        for step in steps:
            state.update(step(state))
        return state["report"]
    graph = StateGraph(State)
    previous = START
    for step in steps:
        graph.add_node(step.__name__, step)
        graph.add_edge(previous, step.__name__)
        previous = step.__name__
    graph.add_edge(previous, END)
    return graph.compile().invoke(state)["report"]
