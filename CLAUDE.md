# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A phishing detector: a Chrome extension (repo root, React + Vite) backed by a FastAPI server (`backend/`) that runs a LangGraph multi-agent pipeline to classify a URL as `likely_phishing` or `likely_safe` with reasoning.

## Commands

Frontend (repo root — Chrome MV3 extension via `@crxjs/vite-plugin`):
```bash
npm run dev        # vite dev server
npm run build      # builds the loadable extension into dist/
npm run lint       # eslint
```

Backend (`backend/`, managed with uv):
```bash
cd backend
cp .env.example .env                          # needs ANTHROPIC_API_KEY
uv sync
uv run uvicorn app.main:app --reload --port 8000
```
There is no test suite yet. Quick manual check: `curl -X POST localhost:8000/analyze -H 'Content-Type: application/json' -d '{"url": "https://example.com"}'` (and `GET /health`).

## Backend architecture

LangGraph `StateGraph` in `app/graph.py`; two analysis agents run in parallel in the same superstep, then join:

```
START ──► UrlAnalysisAgent ───────┐
  └─────► ContentAnalysisAgent ───┴──► VerdictAgent ──► response
```

- All agents subclass `BaseAgent` (`app/agents/base.py`), which owns the shared `ChatAnthropic` config (model from `PHISHING_DETECTOR_MODEL`, default `claude-sonnet-5`) and the `create_react_agent` run loop. `VerdictAgent` has no tools and overrides `run()` to use `with_structured_output(Verdict)`.
- Heuristics live in the agents' system prompts (URL length bands 54/75, the 67% anchor-discrepancy rule, SFH checks, etc.); tools in `app/tools/` return measured values, agents interpret them.
- Agents and the compiled graph are process-wide singletons via `lru_cache`; the graph is synchronous and `/analyze` runs it through `run_in_threadpool`.

### Fetch safety — do not bypass

Every network access during analysis must go through `app/tools/safe_fetch.py`: it resolves hostnames and refuses non-public addresses (SSRF guard, re-checked after redirects), caps downloads at 1.5 MB, accepts textual content types only, and never executes fetched content (static BeautifulSoup parsing only). New tools that touch the network must use `fetch_url` from this module, not raw httpx. Fetches are cached per-process (`lru_cache`) so multiple tools analyzing the same page hit the network once.

## Code style

The owner's style: plain functions almost everywhere; classes only when a base object shares config/behavior with subclasses (the agent hierarchy is the canonical example). Keep comments sparse — only for constraints the code can't express.
