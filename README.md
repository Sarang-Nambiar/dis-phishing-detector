# dis-phishing-detector

A Chrome extension that warns users about possible phishing attempts while browsing the web.

Open the extension on any page and the current URL is already filled into the input box —
just hit **Scan this page**. The URL is sent to a local FastAPI server, which runs a
**LangGraph multi-agent pipeline** over it and returns a verdict
(`likely_phishing` / `likely_safe`), a confidence score, a plain-language explanation,
and the two underlying specialist reports.

```
┌─────────────────────────┐        POST /analyze        ┌──────────────────────────┐
│  Chrome extension       │ ──────────────────────────► │  FastAPI  (backend/)     │
│  React 19 popup         │                             │                          │
│  • reads active tab URL │ ◄────────────────────────── │  LangGraph StateGraph    │
│  • renders the verdict  │   verdict + confidence +    │  + Claude agents         │
└─────────────────────────┘   reasoning + reports       └──────────────────────────┘
```

The repository is a monorepo: the **frontend** (Chrome MV3 extension) lives at the repo
root, the **backend** lives in [`backend/`](backend/README.md).

---

## Table of contents

- [How it works](#how-it-works)
- [What it looks for — detection factors](#what-it-looks-for--detection-factors)
- [Safety model](#safety-model)
- [Repository layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Running the backend](#running-the-backend)
- [Running the frontend](#running-the-frontend-chrome-extension)
- [Configuration](#configuration)
- [API reference](#api-reference)
- [Troubleshooting](#troubleshooting)

---

## How it works

The backend builds a LangGraph `StateGraph` (`backend/app/graph.py`). Two analysis
agents fan out from `START` and run **in parallel in the same superstep**; a verdict
node joins their outputs:

```
START ──► UrlAnalysisAgent ───────┐
  └─────► ContentAnalysisAgent ───┴──► VerdictAgent ──► response
```

| Agent | Sees | Tools | Produces |
|---|---|---|---|
| `UrlAnalysisAgent` | the URL string only, never the page | `extract_url_features`, `calculate_shannon_entropy` | `url_report` — findings + low/medium/high URL risk |
| `ContentAnalysisAgent` | the fetched, statically-parsed page | `fetch_page_html`, `analyze_anchors`, `analyze_resource_tags`, `analyze_forms`, `analyze_iframes`, `probe_linked_url` | `content_report` — page summary, findings + low/medium/high content risk |
| `VerdictAgent` | both reports (no tools, no network) | — | structured `Verdict`: verdict, confidence 0–1, reasoning |

**The tools measure, the agents judge.** The tools only return raw values — counts,
ratios, entropy. Every threshold and heuristic lives in the agents' system prompts, so
tuning detection means editing a prompt rather than rewriting parsing code.

---

## What it looks for — detection factors

### 1. URL-structure signals (`app/tools/url_tools.py`)

Computed from the URL string alone — no network access.

| Factor | What is measured | Why it matters |
|---|---|---|
| **URL length** | `url_length` + a band: `< 54` benign, `54–75` borderline, `> 75` suspicious | Long URLs push the real host out of the visible address bar and hide malicious subdomains/query strings. |
| **IP address as hostname** | `host_is_ip_address` (IPv4 or IPv6) | A raw IP instead of a registered domain is a strong indicator of throwaway phishing infrastructure. |
| **Registrable domain (eTLD+1)** | `registrable_domain`, with a multi-part public-suffix table (`co.uk`, `com.au`, `co.jp`, …) | Prevents `login.paypal.co.uk` and `evil.co.uk` from being treated as the same site. This is the baseline every "internal vs external" check compares against. |
| **Subdomain depth** | `subdomains`, `subdomain_depth` | Deep chains like `secure.login.paypal.attacker.com` fake a trusted brand in the leftmost labels. |
| **Hyphens in hostname** | `hyphens_in_hostname` | Classic typosquatting shape (`paypal-security-update.com`). Explicitly *not* damning on its own. |
| **Digits in hostname** | `digits_in_hostname` | Digit-padded lookalikes (`paypa1-login2.com`). |
| **Shannon entropy** | `hostname_entropy`, `full_url_entropy`, plus an on-demand `calculate_shannon_entropy` tool for any segment | `H(X) = -Σ P(x)·log₂P(x)`. Roughly **> 3.5–4.0** on a hostname suggests an algorithmically generated (DGA) domain; the prompt tells the agent to judge entropy relative to hostname length, since short hostnames naturally score lower. |
| **`@` symbol trick** | `has_at_symbol` | Everything before `@` in an authority is credentials, so `https://paypal.com@evil.tld` actually visits `evil.tld`. |
| **Punycode** | `uses_punycode` (`xn--`) | Homograph attacks using Unicode lookalike characters. |
| **Scheme / port / query length** | `uses_https`, `port`, `query_length` | Non-standard ports and huge query strings are supporting signals. |

The agent is also prompted to reason about **brand-in-the-wrong-place**: a brand name
appearing in a subdomain or path while the registrable domain is unrelated, lookalike
character swaps, and suspicious suffixes.

### 2. Page-content signals (`app/tools/content_tools.py`)

The page is fetched safely and parsed statically with BeautifulSoup.

| Factor | Tool | What is measured |
|---|---|---|
| **URL-of-anchor discrepancy (the 67 % rule)** | `analyze_anchors` | Every `<a>` is classified as `empty` (`#`/blank), `javascript:`, `mailto:`, `internal`, or `external`. Ratio = (empty + javascript + external) / total. A ratio **> 0.67** sets `exceeds_67_percent_threshold`. Phishers clone a brand's layout and leave the navigation pointing at the real brand's servers while only the credential form is theirs. The prompt requires a reasonable sample size — a page with a handful of anchors is not flagged on this rule alone. It also returns the top external domains linked, so the agent can compare them against the brand the page claims to be. |
| **Links in tags (template replication)** | `analyze_resource_tags` | Absolute URLs in `<script src>`, `<link href>` and `<meta content>` are bucketed internal vs external against the page's registrable domain, with an `external_ratio` and the external domain histogram. Legitimate sites serve most resources from their own domain or known CDNs; a wholesale clone pulls nearly everything from someone else's. |
| **Server Form Handler (SFH) exploitation** | `analyze_forms` | Each `<form>`'s `action` is classified the same way as anchors. `suspicious_handler` is set when the action is blank/`#`, `javascript:`, `mailto:`, or an external domain. Cross-referenced with `collects_password` and the full `input_types` list — *credential form + external/mailto/blank handler* is one of the strongest signals in the system. |
| **Abnormal iframe embedding** | `analyze_iframes` | Every `<iframe>`/`<frame>`: source domain, whether it is `external`, and `hidden_or_invisible` (width/height of `0` or `1`, `display:none`, `visibility:hidden`, `width:0`, `height:0`). Used to overlay a real login portal on an attacker-controlled page. |
| **Brand-vs-domain mismatch** | `fetch_page_html` | Raw HTML (truncated to 15 000 chars) so the agent can read the `<title>`, headings and logo alt text and ask: *what brand does this imitate, and does it match the domain?* |
| **Where suspicious links really go** | `probe_linked_url` | Follows redirects on a specific link/form action and returns only the final URL, final domain, `redirected` flag, status, content type, and `<title>`. The prompt limits this to the 3–4 most suspicious links. |

An unreachable page is reported as a **finding, not a failure** — the prompt says so
explicitly.

### 3. Verdict weighting (`app/agents/verdict_agent.py`)

The verdict agent is instructed to:

- Treat these as **strong** signals that outweigh several weak ones: a credential form
  posting to an external domain, a raw IP host, hidden external iframes over a login
  page, anchor discrepancy above 67 %.
- **Not** call a site phishing on weak signals alone — popular legitimate sites routinely
  trip long-URL and CDN-hosted-resource heuristics.
- Treat an unreachable page as inconclusive: lean on the URL analysis and say the
  assessment is limited.
- Write reasoning a non-technical user can follow — concrete signals in plain language,
  3–6 sentences.

Output is validated against the `Verdict` schema: `verdict ∈ {likely_phishing,
likely_safe}`, `confidence ∈ [0.0, 1.0]`, `reasoning: str`.

---

## Safety model

The analyser deliberately pulls content from sites suspected of being malicious, so
**every network access during an analysis goes through
`backend/app/tools/safe_fetch.py`**:

- **SSRF guard** — only `http`/`https`, and the hostname must resolve exclusively to
  publicly-routable IPs. Localhost, RFC1918, link-local and other non-global addresses
  are refused, so a hostile URL cannot make the backend probe the network it runs on.
  The check is **re-run on the final URL after redirects**, so a redirect cannot smuggle
  you into a private address.
- **Size cap** — downloads stop at 1.5 MB (`MAX_BYTES`), max 5 redirects, 10 s timeout
  (5 s connect).
- **Textual content only** — `text/html`, `application/xhtml+xml`, `text/plain`;
  anything else is rejected without downloading the body.
- **Content is inert** — parsed statically with BeautifulSoup. Nothing fetched is ever
  executed, rendered, written to disk, and no cookies are stored or sent. A neutral
  analysis User-Agent is used.
- **Per-process cache** — `fetch_url` is `lru_cache`d (64 entries), so the five content
  tools analysing one page hit the network once.

> If you add a tool that touches the network, it **must** use `fetch_url` from this
> module rather than raw `httpx`.

---

## Repository layout

```
.
├── manifest.json              # Chrome MV3 manifest (popup, icon, permissions)
├── vite.config.js             # Vite + React + @crxjs/vite-plugin
├── index.html                 # popup document
├── public/phishing-icon.png   # toolbar icon
├── src/
│   ├── main.jsx               # React root
│   ├── App.jsx                # state machine: idle → analyzing → done | error
│   ├── api.js                 # POST /analyze
│   ├── index.css              # dark theme tokens; popup is 360px wide
│   ├── pages/LandingPage/     # URL input + scan button + spinner
│   └── pages/AlertPage/       # verdict banner, confidence bar, markdown reports
└── backend/                   # FastAPI + LangGraph server (see backend/README.md)
    └── app/
        ├── main.py            # /health, /analyze
        ├── graph.py           # StateGraph wiring
        ├── schemas.py         # AnalyzeRequest, Verdict, AnalyzeResponse
        ├── agents/            # base, url_agent, content_agent, verdict_agent
        └── tools/             # url_tools, content_tools, safe_fetch
```

### Frontend behaviour

- On popup open, `App.jsx` reads the active tab via `chrome.tabs.query` and pre-fills
  the input. `chrome.tabs` is absent when the app runs as a plain web page
  (`npm run dev` in a browser tab), so it falls back to an empty, manually-editable
  field — you can develop the UI without loading the extension.
- Only `http(s)` tab URLs are pre-filled; `chrome://` and extension pages are ignored.
- `AlertPage` renders the verdict banner (⚠️ / ✅), a confidence bar, the reasoning, and
  the two specialist reports in collapsible `<details>` sections. All three are rendered
  as Markdown via `react-markdown`, since the agents write bulleted reports.

---

## Prerequisites

**Frontend**

| Requirement | Version | Notes |
|---|---|---|
| Node.js | **20.19+ or 22.12+** | required by Vite 8 |
| npm | 10+ | ships with Node |
| Google Chrome | any MV3-capable version | or another Chromium browser (Edge, Brave) |

**Backend** (the extension does nothing without it)

| Requirement | Version | Notes |
|---|---|---|
| Python | **3.12+** | |
| [uv](https://docs.astral.sh/uv/) | latest | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| Anthropic API key | — | from [console.anthropic.com](https://console.anthropic.com); the pipeline makes several Claude calls per analysis |

---

## Running the backend

Start this **first** — the popup has nothing to talk to otherwise.

```bash
cd backend
cp .env.example .env          # then edit it and add your ANTHROPIC_API_KEY
uv sync                       # creates .venv and installs dependencies
uv run uvicorn app.main:app --reload --port 8000
```

Verify it is up:

```bash
curl localhost:8000/health
# {"status":"ok"}
```

Interactive API docs are at <http://localhost:8000/docs>.

---

## Running the frontend (Chrome extension)

### 1. Install dependencies

```bash
npm install
```

### 2. Point the extension at your backend

```bash
cp .env.example .env
```

`.env` (git-ignored) holds a single variable:

```dotenv
BACKEND_API_BASE='http://localhost:8000'
```

Include the scheme — `src/api.js` builds `` `${BACKEND_API_BASE}/analyze` ``, and
without `http://` the browser treats it as a relative path.

> **Known issue.** `src/api.js` reads `process.env.BACKEND_API_BASE`, but Vite does not
> define `process.env` for browser code and `vite.config.js` declares no `define`
> mapping, so the variable compiles to `undefined` and the request goes to
> `undefined/analyze`. Until this is wired up, either add to `vite.config.js`
>
> ```js
> import { defineConfig, loadEnv } from "vite";
> // inside a defineConfig(({ mode }) => ({ ... })) callback:
> const env = loadEnv(mode, process.cwd(), "");
> define: {
>   "process.env.BACKEND_API_BASE": JSON.stringify(env.BACKEND_API_BASE),
> },
> ```
>
> or hardcode the base URL in `src/api.js`.

### 3. Build the extension

```bash
npm run build     # emits the loadable extension into dist/
```

For UI iteration, `npm run dev` runs the Vite dev server with HMR (the dev server binds
`0.0.0.0`). `@crxjs/vite-plugin` also writes a dev-mode `dist/` that you can load
unpacked and that hot-reloads — but note that in dev mode `dist/index.html` is a CRXJS
loader stub pointing at `localhost:5173`, so the Vite dev server must stay running.
For a self-contained build, use `npm run build`.

### 4. Load it into Chrome

1. Open `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the **`dist/`** folder (not the repo root).
4. Pin *dis-phishing-detector* from the puzzle-piece menu so the icon stays visible.

After every `npm run build`, click the **↻ reload** button on the extension card in
`chrome://extensions` to pick up the new bundle.

### 5. Use it

1. Navigate to any `http(s)` page.
2. Click the extension icon — the popup pre-fills the current tab's URL (editable).
3. Click **Scan this page**. Analysis typically takes **20–60 seconds**: two agents run
   parallel tool-calling loops, then the verdict agent runs.
4. Read the verdict, confidence bar and reasoning; expand **URL analysis report** or
   **Page content report** for the specialist findings. **Scan another URL** resets.

### 6. Lint

```bash
npm run lint
```

---

## Configuration

### Frontend

| Where | Key | Default | Purpose |
|---|---|---|---|
| `.env` | `BACKEND_API_BASE` | — | Scheme + host + port of the backend (see the known issue above). |
| `manifest.json` | `host_permissions` | `http://localhost:8000/*` | MV3 requires the backend origin to be listed here for the popup's `fetch` to be allowed. **If you change `BACKEND_API_BASE` to a different host or port, update this array to match and rebuild**, otherwise Chrome blocks the request. |
| `manifest.json` | `permissions` | `activeTab` | Lets the popup read the active tab's URL. |

### Backend

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | **Required.** |
| `PHISHING_DETECTOR_MODEL` | `claude-sonnet-5` | Model used by all three agents. |

CORS is currently `allow_origins=["*"]` (`backend/app/main.py`) because the extension's
origin (`chrome-extension://<id>`) is not fixed yet — tighten this before any
non-prototype deployment.

---

## API reference

### `GET /health`

```json
{ "status": "ok" }
```

### `POST /analyze`

```bash
curl -X POST http://localhost:8000/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url": "https://example.com/login"}'
```

A missing scheme is normalised to `http://`. A non-`http(s)` scheme or a missing
hostname returns **422**; a failure inside the graph returns **502**.

```json
{
  "url": "https://example.com/login",
  "verdict": "likely_phishing",
  "confidence": 0.9,
  "reasoning": "Plain-language explanation naming the strongest signals…",
  "url_report": "FINDINGS: …\nURL RISK ASSESSMENT: high — …",
  "content_report": "PAGE SUMMARY: …\nFINDINGS: …\nCONTENT RISK ASSESSMENT: high — …"
}
```

There is no test suite yet; the `curl` calls above are the quick manual check.

---

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `Analysis failed (HTTP 502)` | The backend reached the graph but an agent or the Anthropic call errored — check the uvicorn log. Usually a missing/invalid `ANTHROPIC_API_KEY`. |
| `Failed to fetch` / network error in the popup | Backend not running, or the backend origin is missing from `host_permissions` in `manifest.json`. |
| Request goes to `undefined/analyze` | The `BACKEND_API_BASE` known issue above. |
| `422 URL must be a valid http(s) address` | A `chrome://`, `file://` or otherwise non-http(s) URL was submitted. |
| Content report says the page could not be fetched | `safe_fetch` refused it: non-public host, non-textual content type, timeout, or a redirect into a private address. This is reported as a finding, and the verdict falls back to URL-only analysis. |
| Popup shows a stale UI after rebuilding | Reload the extension on `chrome://extensions`. |
| Blank popup loading `dist/` | You loaded a dev-mode build without the Vite dev server running — run `npm run build` for a standalone bundle. |
