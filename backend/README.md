# Phishing Detector — Backend

FastAPI server that runs a LangGraph multi-agent pipeline to classify a URL as
`likely_phishing` or `likely_safe`.

## Architecture

```
START ──► UrlAnalysisAgent ───────┐
  └─────► ContentAnalysisAgent ───┴──► VerdictAgent ──► response
```

- **UrlAnalysisAgent** — works on the URL string only: length heuristics,
  IP-as-hostname, hyphen/typosquatting signals, Shannon entropy (via tools in
  `app/tools/url_tools.py`).
- **ContentAnalysisAgent** — fetches and statically parses the page: anchor
  discrepancy (67% rule), external domains in meta/script/link tags, server
  form handler exploitation, abnormal iframes, and safe probing of suspicious
  links (`app/tools/content_tools.py`).
- **VerdictAgent** — compiles both reports into a structured verdict with
  confidence and plain-language reasoning.

Both analysis agents run in parallel; the verdict node joins their outputs.

### Safety

All network access goes through `app/tools/safe_fetch.py`, which only allows
http(s) to publicly-routable hosts (no SSRF into the local network), caps
downloads at 1.5 MB, accepts only textual content types, and treats fetched
content as inert text — nothing is executed, rendered, or written to disk.

## Running

```bash
cd backend
cp .env.example .env   # add your ANTHROPIC_API_KEY
uv sync
uv run uvicorn app.main:app --reload --port 8000
```

## API

```bash
curl -X POST http://localhost:8000/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url": "https://example.com/login"}'
```

Response:

```json
{
  "url": "...",
  "verdict": "likely_phishing",
  "confidence": 0.9,
  "reasoning": "...",
  "url_report": "...",
  "content_report": "..."
}
```
