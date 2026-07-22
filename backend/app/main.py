from urllib.parse import urlparse

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

from app.graph import run_analysis  # noqa: E402  (needs env vars loaded first)
from app.schemas import AnalyzeRequest, AnalyzeResponse  # noqa: E402

app = FastAPI(
    title="Phishing Detector API",
    description="Multi-agent phishing analysis of a URL and its page content",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # prototype: the chrome extension origin is not fixed yet
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    url = request.url.strip()
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=422, detail="URL must be a valid http(s) address")

    try:
        # the graph is synchronous (agents + tools block on I/O), keep the event loop free
        state = await run_in_threadpool(run_analysis, url)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"analysis failed: {exc}") from exc

    return AnalyzeResponse(
        url=url,
        verdict=state["verdict"],
        confidence=state["confidence"],
        reasoning=state["reasoning"],
        url_report=state["url_report"],
        content_report=state["content_report"],
    )
