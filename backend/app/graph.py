"""LangGraph orchestration: URL and content analysis fan out in parallel from
START and join at the verdict node.

    START ──► analyze_url ─────┐
      └────► analyze_content ──┴─► compile_verdict ──► END
"""

from functools import lru_cache
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from app.agents.content_agent import ContentAnalysisAgent
from app.agents.url_agent import UrlAnalysisAgent
from app.agents.verdict_agent import VerdictAgent


class AnalysisState(TypedDict, total=False):
    url: str
    url_report: str
    content_report: str
    verdict: str
    confidence: float
    reasoning: str


@lru_cache(maxsize=1)
def get_agents() -> dict:
    return {
        "url": UrlAnalysisAgent(),
        "content": ContentAnalysisAgent(),
        "verdict": VerdictAgent(),
    }


def analyze_url_node(state: AnalysisState) -> dict:
    report = get_agents()["url"].run(f"Analyse this URL for phishing indicators: {state['url']}")
    return {"url_report": report}


def analyze_content_node(state: AnalysisState) -> dict:
    report = get_agents()["content"].run(f"Analyse the content of this page for phishing indicators: {state['url']}")
    return {"content_report": report}


def compile_verdict_node(state: AnalysisState) -> dict:
    verdict = get_agents()["verdict"].run(
        url=state["url"],
        url_report=state["url_report"],
        content_report=state["content_report"],
    )
    return {
        "verdict": verdict.verdict,
        "confidence": verdict.confidence,
        "reasoning": verdict.reasoning,
    }


@lru_cache(maxsize=1)
def get_graph():
    builder = StateGraph(AnalysisState)
    builder.add_node("analyze_url", analyze_url_node)
    builder.add_node("analyze_content", analyze_content_node)
    builder.add_node("compile_verdict", compile_verdict_node)

    builder.add_edge(START, "analyze_url")
    builder.add_edge(START, "analyze_content")
    builder.add_edge("analyze_url", "compile_verdict")
    builder.add_edge("analyze_content", "compile_verdict")
    builder.add_edge("compile_verdict", END)
    return builder.compile()


def run_analysis(url: str) -> AnalysisState:
    return get_graph().invoke({"url": url})
