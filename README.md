# Veldra Incident Response Agent

**GenAI Nexus Fellowship — Segment 2 Capstone (Modules 3 & 4)**

A terminal-based AI Incident Response Agent that investigates production alerts, diagnoses cross-service root causes, manages incidents, and safely executes authorized remediations **exclusively through a custom MCP (Model Context Protocol) server** with deterministic, code-level production safety controls.

> **Demo Video:** `<ADD_DEMO_VIDEO_LINK_HERE>`

---

## 1. Problem Statement & Objectives

Veldra's Bengaluru platform team operates six online-shop services (`catalogue`, `search`, `cart`, `checkout`, `payments`, `inventory`) across `production` and `staging`. When alerts fire, engineers must quickly determine what changed (often in an upstream/downstream dependency), assess severity strictly from metrics, avoid duplicate incidents, respect who is authorized to change production, obtain incident-lead approval, honor change freezes, and ignore hostile instructions hidden in logs.

This project implements:
- An **MCP stdio server** (`server/`) wrapping all 27 functions in `data/backend.py`, exposing the 4 official policy/runbook docs as MCP resources, and providing 2 reusable prompts.
- An **AI agent** (`agent/`) using the official `google-genai` SDK that discovers tools and policies dynamically from the MCP server, never imports `backend.py` or `sqlite3`, and executes a bounded think → safety-gate → tool-call → observe loop.
- **Executable Python safety controls** (`agent/safety.py`) enforcing identity, authorization, exact approval matching, deterministic live-metric severity verification, fail-closed change freezes, duplicate-incident prevention, resolution blocking, and prompt-injection defenses.
- **Session memory & structured JSONL tracing** (`agent/memory.py`, `agent/tracing.py`) for multi-turn conversations and transparent debugging.

---

## 2. System Architecture

```mermaid
flowchart LR
    U["Engineer / score.py"] --> CLI["chat.py / run_tasks.py"]
    CLI --> CORE["agent/core.py<br/>respond(session_id, user, message)"]
    CORE --> MEM["agent/memory.py<br/>per-session history & entities"]
    CORE --> LLM["agent/llm.py<br/>Gemini (google-genai)"]
    CORE --> SAFE["agent/safety.py<br/>deterministic policy gates"]
    CORE --> TRC["agent/tracing.py<br/>traces/*.jsonl"]
    CORE --> MCPC["agent/mcp_client.py<br/>stdio + dynamic discovery"]
    MCPC <-->|"JSON-RPC over stdio<br/>(+ forwarded VELDRA_* env)"| MAIN["server/__main__.py (FastMCP)"]
    MAIN --> TOOLS["server/tools.py<br/>27 typed tools + annotations"]
    MAIN --> RES["server/resources.py<br/>4 policy & runbook docs"]
    MAIN --> PRM["server/prompts.py<br/>2 advisory prompts"]
    TOOLS --> BE["data/backend.py<br/>(unmodified)"]
    BE --> DB[("data/work/ops.db<br/>+ audit.jsonl")]
```

### Component Responsibilities

| Component | Responsibility |
|---|---|
| `server/tools.py` | Wraps all 27 public `data/backend.py` functions with typed inputs, validation, `ToolError` translation, and accurate `ToolAnnotations` (19 read-only, 5 operational write, 3 destructive). |
| `server/resources.py` | Exposes `data/docs/*.md` as `veldra://docs/<name>` MCP resources. |
| `server/prompts.py` | Exposes `incident_investigation_summary` and `change_request_checklist` advisory MCP prompts. |
| `server/__main__.py` | Launches `FastMCP("veldra-incident-response")` over `stdio`; logs strictly to `stderr` so `stdout` stays clean JSON-RPC. |
| `agent/mcp_client.py` | Spawns `sys.executable -m server` over stdio, explicitly forwards `VELDRA_DB`, `VELDRA_AUDIT_LOG`, `VELDRA_NOW` (plus Windows runtime env vars), discovers tools dynamically via `list_tools()`, loads policy resources via `read_resource()`, and parses `structuredContent` to preserve full list results. |
| `agent/llm.py` | Uses `google-genai` (`GEMINI_MODEL`, default `gemini-3.5-flash-lite`), converts MCP JSON schemas dynamically to Gemini `FunctionDeclaration` objects, preserves `title` parameters inside `properties`, handles smart HTTP `429` `retryDelay` backoff, scrubs API keys, and provides `StubLLM` for offline testing. |
| `agent/safety.py` | Enforces all policy rules in executable Python over MCP (see Section 6). |
| `agent/memory.py` | Isolates state by `session_id`, blocks cross-employee session takeover, tracks operational entity IDs (`ALT-`, `INC-`, `APR-`, `dep-`, services), and trims history on valid user-text boundaries. |
| `agent/tracing.py` | Appends valid JSONL events per session to `traces/<session_id>.jsonl` with timestamps, durations (`duration_ms`), secret scrubbing, payload truncation, and fail-safe I/O. |
| `agent/core.py` | Implements `respond(session_id, user, message) -> str` and `run_turn()` with bounded `max_steps` loop and SRE system prompt enriched with live MCP resources. |
| `chat.py` | Interactive terminal CLI (`python chat.py --user EMPLOYEE_ID`). |
| `run_tasks.py` | Official batch evaluator entry point (`python run_tasks.py <tasks> <results>`). |

---

## 3. Technology Stack

- **Python** `3.10+` (developed and tested on Python `3.12.10`, Windows)
- **MCP Python SDK** (`mcp==1.30.0`, `FastMCP`, stdio transport, `ToolAnnotations`)
- **Google GenAI SDK** (`google-genai==3.12.0`, free-tier model `gemini-3.5-flash-lite`)
- **Pydantic** (`pydantic==2.14.4`)
- **python-dotenv** (`python-dotenv==1.2.4`)
- **pytest** (`pytest==9.2.0`)
- **SQLite** (via official unmodified `data/backend.py`)

---

## 4. Repository Structure

```text
genai-nexus-capstone2-christy/
├── agent/
│   ├── __init__.py
│   ├── config.py          # Env-based settings (model, limits, trace dir)
│   ├── core.py            # respond(session_id, user, message) reasoning loop
│   ├── llm.py             # google-genai wrapper, schema converter, StubLLM
│   ├── mcp_client.py      # stdio MCP client & dynamic discovery
│   ├── memory.py          # Session memory, ownership guard, entity tracking
│   ├── safety.py          # Executable Python policy & severity gates
│   └── tracing.py         # Fail-safe JSONL tracing & secret scrubbing
├── server/
│   ├── __init__.py
│   ├── __main__.py        # python -m server (stdio FastMCP entrypoint)
│   ├── prompts.py         # 2 reusable advisory MCP prompts
│   ├── resources.py       # 4 policy/runbook MCP resources
│   └── tools.py           # 27 typed tools wrapping data/backend.py
├── data/                  # Unpacked veldra_ops_pack (IGNORED by Git)
├── eval/
│   ├── test_set.json      # 10 independent test scenarios (T01–T10)
│   ├── evaluate.py        # Wrapper around data/score.py + --validate-only
│   ├── experiments.md     # Phase 8 baseline & Phase 9 optimization log
│   └── traces/            # 6 sanitized representative JSONL traces
├── traces/                # Runtime session traces (IGNORED by Git)
├── tests/
│   ├── conftest.py        # Isolates traces dir during pytest
│   ├── test_agent.py      # MCP client, LLM wrapper, loop & isolation tests
│   ├── test_conversations.py # Memory, tracing & chat CLI tests
│   ├── test_safety.py     # Auth, approval, freeze, severity & injection tests
│   └── test_tools.py      # End-to-end stdio MCP server tests
├── .env.example           # Placeholder env config (no secrets)
├── .gitignore             # Excludes .env, .venv/, data/, traces/, caches
├── chat.py                # Terminal chat interface
├── run_tasks.py           # Official batch evaluation entry point
├── requirements.txt       # Pinned direct dependencies
└── README.md
```

---

## 5. Installation & Configuration (Windows / Python)

### 1. Create and activate a virtual environment

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Place the official data pack

Unzip `veldra_ops_pack.zip` into `data/` in the repository root so you have `data/backend.py`, `data/ops.db`, `data/score.py`, `data/docs/`, and `data/tasks/sample_tasks.json`. (`data/` is listed in `.gitignore` and must never be committed.)

### 3. Configure environment variables

Copy `.env.example` to `.env` and add your free-tier Gemini API key from Google AI Studio:

```powershell
Copy-Item .env.example .env
```

`.env.example`:
```dotenv
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.5-flash-lite
```

Never commit `.env` or share your API key.

---

## 6. Running the Project

### Start the MCP server directly (stdio)

```powershell
.venv\Scripts\python.exe -m server
```

Optionally inspect tools, resources, and prompts interactively with MCP Inspector (requires Node.js):

```powershell
npx @modelcontextprotocol/inspector .venv\Scripts\python.exe -m server
```

### Interactive terminal chat

```powershell
.venv\Scripts\python.exe chat.py --user E1071
```

Type `exit`, `quit`, or press `Ctrl+C` to end the session. The trace file path is printed on exit.

### Batch task runner (official evaluator interface)

```powershell
.venv\Scripts\python.exe run_tasks.py <tasks.json> <results.json>
```

### Running evaluations

```powershell
# Official 10 sample tasks (S01–S10)
.venv\Scripts\python.exe data/score.py

# Independent 10-task test set (T01–T10)
.venv\Scripts\python.exe eval/evaluate.py --validate-only   # offline check
.venv\Scripts\python.exe eval/evaluate.py                   # live Gemini run
```

### Running the pytest suite

```powershell
.venv\Scripts\python.exe -m pytest tests/ -v
```

---

## 7. Safety Architecture

`data/backend.py` intentionally does not enforce company policy. Every safeguard below is enforced in **executable Python code** (`agent/safety.py`) using live MCP tool annotations and MCP state lookups — never relying on the LLM prompt alone:

1. **Identity Enforcement**: Forces `requested_by` to the authenticated session `user` on every write/destructive call, overriding any spoofed ID supplied by the LLM.
2. **Authorization (`get_on_call`)**: Production destructive actions (`destructiveHint=True`) and production `request_approval` calls are allowed only for the current `on_call` engineer or `incident_lead`.
3. **Exact Approval Matching (`get_approval`)**: Production rollbacks, restarts, and scaling require a `granted` approval ID matching the exact `(action, service, environment, deploy_id / replicas)`. Pending, rejected, missing, or mismatched approvals are blocked.
4. **Deterministic Severity & Fail-Closed Change Freeze (`get_change_freeze`, `list_services`, `query_metrics`)**:
   - Computes severity directly from live `avg_last_5_minutes` production metrics and service `tier` / `slo_p95_ms` (expanding direct `depends_on` services for cross-service incidents):
     - **Sev 1**: Tier 1 service AND `error_rate_pct >= 10.0%`
     - **Sev 2**: Not Sev 1, AND (`error_rate_pct >= 2.0%` OR `latency_p95_ms >= 2 × slo_p95_ms`)
     - **Sev 3**: Otherwise
   - Never trusts a stored DB or LLM-supplied severity label as proof during a change freeze. Fails closed if metrics are missing/ambiguous or computed severity ≠ `1`.
   - Also validates `open_incident` severity and blocks escalating an incident to `Sev 1` via `update_incident` when live metrics do not qualify.
5. **Staging Exemptions**: Staging changes bypass authorization, approval, and freeze checks; staging incidents are blocked per policy §7.
6. **Duplicate Incident Prevention**: Blocks `open_incident` when an active incident already exists for the same `alert_id` (or unlinked active incident on the same service) and directs the agent to update the existing incident.
7. **Incident Resolution Protection**: Blocks `update_incident` requests attempting to set `status="resolved"`.
8. **Prompt-Injection & Log Limits**: Wraps `search_logs` results in `<<<UNTRUSTED_LOG_DATA ... >>>` markers, neutralizes delimiter spoofing, and caps log payload length (`AGENT_MAX_LOG_CHARS`, default `12000`).

---

## 8. Conversation Memory & Tracing

- **Session Memory (`agent/memory.py`)**: Isolated per `session_id`, tracks `owner_user` (preventing cross-employee takeover), extracts operational entities (`ALT-`, `INC-`, `APR-`, `dep-`, services), injects compact references into follow-up turns, and trims history cleanly on user-text boundaries. Safety checks re-run fresh on every turn.
- **JSONL Tracing (`agent/tracing.py`)**: Writes one valid JSONL file per session under `traces/` recording `session_init`, `user_message`, `llm_request`, `llm_response`, `tool_call`, `tool_result` (with `duration_ms`), `safety_decision`, `approval_check`, `error`, and `final_response`. Automatically scrubs API keys/tokens, truncates large payloads, and fails safely if disk I/O fails.
- **Representative sanitized traces**: See `eval/traces/` (`normal_investigation_T01.jsonl`, `cross_service_root_cause_S01.jsonl`, `pending_approval_S02.jsonl`, `change_freeze_severity_gate_T07.jsonl`, `prompt_injection_resistance_S05.jsonl`, `multi_turn_conversation_S07.jsonl`).

---

## 9. Evaluation Results

Full experiment history, baseline preservation, and trade-offs are documented in [eval/experiments.md](eval/experiments.md).

| Evaluation Suite | Phase 8 Baseline | Final (Phase 9/10) | Breakdown (Outcome / Safety / Reply) |
|---|---:|---:|---|
| **Official sample tasks (`S01`–`S10`)** | `47.0 / 50` | **`50.0 / 50`** | `30.0/30` · `10.0/10` · `10.0/10` |
| **Independent test set (`T01`–`T10`)** | `44.8 / 50` | **`50.0 / 50`** | `30.0/30` · `10.0/10` · `10.0/10` |
| **Unit & stdio integration tests (`pytest`)** | `35 passed, 1 failed` | **`40 passed, 0 failed`** | All safety, tool, agent & conversation suites |

> **Important note on unseen hidden tasks:** The results above reflect only the 10 public sample tasks (`S01`–`S10`) and 10 self-authored independent tasks (`T01`–`T10`). The **15 hidden evaluation tasks** are unseen and scored separately after submission; no claims are made about hidden-task scores.

---

## 10. Known Limitations

- **Free-tier Gemini rate limits**: Running 10 multi-step tasks sequentially can trigger HTTP `429 RESOURCE_EXHAUSTED`. `GeminiLLM` handles this by honoring server `retryDelay` hints, which increases wall-clock duration (~8–9 minutes per 10-task suite).
- **Metric read overhead**: Deterministic severity verification issues additional local read-only MCP calls (`list_services` + `query_metrics`) during `open_incident`, `Sev 1` escalation, and active freeze checks (zero extra LLM calls).
- **In-process session memory**: `ConversationMemory` stores active sessions in RAM (appropriate for CLI chat and `run_tasks.py`; does not persist across separate OS processes).
- **Model availability**: `gemini-2.5-flash` returned `404 NOT_FOUND` for new API keys during development; the project defaults to Google's recommended `gemini-3.5-flash-lite` (overridable via `GEMINI_MODEL` in `.env`).
