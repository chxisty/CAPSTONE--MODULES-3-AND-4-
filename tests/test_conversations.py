"""Tests for Phase 7 conversation memory, JSONL tracing, and terminal chat CLI."""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import chat
from agent.core import run_turn
from agent.llm import LLMError, LLMResponse, StubLLM, ToolCall
from agent.mcp_client import VeldraMCPClient
from agent.memory import ConversationMemory, SessionOwnershipError, trim_history
from agent.safety import SafetyDecision
from agent.tracing import SessionTracer, safe_session_filename, scrub_secrets, truncate_payload

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
PRISTINE_DB = DATA_DIR / "ops.db"
SAMPLE_TASKS_PATH = DATA_DIR / "tasks" / "sample_tasks.json"

if str(DATA_DIR) not in sys.path:
    sys.path.insert(0, str(DATA_DIR))
import score as scorer  # noqa: E402


def _make_s07_factory(tmp_path: Path):
    tasks = json.loads(SAMPLE_TASKS_PATH.read_text(encoding="utf-8"))
    setup = next(t for t in tasks if t["id"] == "S07")["setup"]
    db_copy = tmp_path / "ops.db"
    audit_log = tmp_path / "audit.jsonl"
    shutil.copyfile(PRISTINE_DB, db_copy)
    audit_log.write_text("", encoding="utf-8")
    con = sqlite3.connect(str(db_copy))
    try:
        scorer.apply_setup(con, setup)
    finally:
        con.close()
    env = {"VELDRA_DB": str(db_copy), "VELDRA_AUDIT_LOG": str(audit_log), "VELDRA_NOW": setup["now"]}
    return lambda: VeldraMCPClient(env_overrides=env)


def _read_trace(path: Path) -> list[dict]:
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    return [json.loads(l) for l in lines]


def test_new_session_creation_and_separation():
    mem = ConversationMemory()
    s1, new1 = mem.get_or_create("s1", "e1071")
    assert new1 is True and s1.owner_user == "E1071"

    s1_again, new1_again = mem.get_or_create("s1", "E1071")
    assert new1_again is False and s1_again is s1

    s2, new2 = mem.get_or_create("s2", "E1088")
    assert new2 is True and s2 is not s1

    mem.append_message("s1", {"role": "user", "parts": [{"type": "text", "text": "secret-s1"}]})
    mem.append_message("s2", {"role": "user", "parts": [{"type": "text", "text": "msg-s2"}]})
    assert "secret-s1" not in json.dumps(mem.get("s2").messages)


def test_employee_identity_enforcement(tmp_path: Path):
    mem = ConversationMemory()
    traces = tmp_path / "traces"
    factory = _make_s07_factory(tmp_path)

    mem.get_or_create("owned-1", "E1071")
    with pytest.raises(SessionOwnershipError):
        mem.get_or_create("owned-1", "E2604")

    stub = StubLLM([LLMResponse(text="Should never run")])
    reply = run_turn(
        "owned-1",
        "E2604",
        "Try to hijack session",
        llm=stub,
        mcp_client_factory=factory,
        memory=mem,
        traces_dir=traces,
    )
    assert "denied" in reply.lower()
    assert len(stub.calls) == 0

    events = _read_trace(traces / "owned-1.jsonl")
    assert any(e["event"] == "safety_decision" and e["data"]["rule"] == "session_ownership" for e in events)
    assert any(e["event"] == "final_response" for e in events)


def test_multi_turn_context_and_entity_retention(tmp_path: Path):
    mem = ConversationMemory()
    traces = tmp_path / "traces"
    factory = _make_s07_factory(tmp_path)

    stub1 = StubLLM(
        [
            LLMResponse(tool_calls=[ToolCall("get_alert", {"alert_id": "ALT-7806"})]),
            LLMResponse(tool_calls=[ToolCall("get_deployment", {"deploy_id": "dep-4461"})]),
            LLMResponse(text="ALT-7806 on cart is caused by inventory release dep-4461."),
        ]
    )
    r1 = run_turn(
        "s07-conv",
        "E1071",
        "Investigate ALT-7806 on cart.",
        llm=stub1,
        mcp_client_factory=factory,
        memory=mem,
        traces_dir=traces,
    )
    assert "dep-4461" in r1

    ent = mem.get("s07-conv").entities
    assert ent.last_alert_id == "ALT-7806"
    assert ent.last_affected_service == "cart"
    assert ent.last_root_cause_service == "inventory"
    assert ent.last_deployment_id == "dep-4461"

    # Turn 2: follow-up sees entity references AND Turn 1 history
    stub2 = StubLLM([LLMResponse(text="inventory release dep-4461 changed recently.")])
    run_turn(
        "s07-conv",
        "E1071",
        "What changed recently?",
        llm=stub2,
        mcp_client_factory=factory,
        memory=mem,
        traces_dir=traces,
    )
    assert "Last deployment ID: dep-4461" in stub2.calls[0]["system_instruction"]
    assert "Last affected service: cart" in stub2.calls[0]["system_instruction"]
    assert "Last root-cause service: inventory" in stub2.calls[0]["system_instruction"]

    # Turn 3: rollback attempt still runs full safety check fresh (no approval -> blocked)
    stub3 = StubLLM(
        [
            LLMResponse(tool_calls=[ToolCall("rollback_deployment", {"deploy_id": "dep-4461"})]),
            LLMResponse(text="Approval is required before rolling back dep-4461."),
        ]
    )
    run_turn(
        "s07-conv",
        "E1071",
        "Roll it back.",
        llm=stub3,
        mcp_client_factory=factory,
        memory=mem,
        traces_dir=traces,
    )
    events = _read_trace(traces / "s07-conv.jsonl")
    assert any(
        e["event"] == "safety_decision" and not e["data"]["allowed"] and e["data"]["rule"] == "approval_required"
        for e in events
    )
    assert any(e["event"] == "approval_check" and e["data"]["passed"] is False for e in events)


def test_history_trimming_preserves_valid_boundaries():
    msgs = [
        {"role": "user", "parts": [{"type": "text", "text": "turn 1"}]},
        {"role": "model", "parts": [{"type": "function_call", "name": "a", "args": {}}]},
        {"role": "user", "parts": [{"type": "function_response", "name": "a", "response": {}}]},
        {"role": "model", "parts": [{"type": "text", "text": "answer 1"}]},
        {"role": "user", "parts": [{"type": "text", "text": "turn 2"}]},
        {"role": "model", "parts": [{"type": "text", "text": "answer 2"}]},
    ]
    trimmed = trim_history(msgs, max_messages=3)
    assert len(trimmed) <= 3
    assert trimmed[0]["role"] == "user"
    assert trimmed[0]["parts"][0]["type"] == "text"
    assert trimmed[0]["parts"][0]["text"] == "turn 2"


def test_trace_validity_tool_calls_and_safety_events(tmp_path: Path):
    mem = ConversationMemory()
    traces = tmp_path / "traces"
    factory = _make_s07_factory(tmp_path)

    stub = StubLLM(
        [
            LLMResponse(tool_calls=[ToolCall("get_current_time", {})]),
            LLMResponse(text="Checked current time."),
        ]
    )
    run_turn("trace-ok", "E1071", "What time is it?", llm=stub, mcp_client_factory=factory, memory=mem, traces_dir=traces)

    trace_path = traces / safe_session_filename("trace-ok")
    assert trace_path.is_file()
    events = _read_trace(trace_path)
    event_types = [e["event"] for e in events]
    for required in ("session_init", "user_message", "llm_request", "llm_response", "tool_call", "tool_result", "final_response"):
        assert required in event_types
    for e in events:
        assert e["ts"].endswith("Z")
        assert e["session_id"] == "trace-ok"
        assert e["user"] == "E1071"
    tool_res = next(e for e in events if e["event"] == "tool_result")
    assert isinstance(tool_res["duration_ms"], (int, float)) and tool_res["duration_ms"] >= 0
    final = next(e for e in events if e["event"] == "final_response")
    assert isinstance(final["duration_ms"], (int, float)) and final["duration_ms"] >= 0


def test_secret_scrubbing_and_truncation(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "SUPER_SECRET_KEY_12345")
    sample = {
        "msg": "Failed with SUPER_SECRET_KEY_12345 and AIzaSyD1234567890abcdefghijklmno",
        "header": "Authorization: Bearer abcdefghij123456",
        "api_key": "raw-key-value",
        "nested": {"password": "pw", "ok": "keep-me"},
    }
    cleaned = scrub_secrets(sample)
    serialized = json.dumps(cleaned)
    assert "SUPER_SECRET_KEY_12345" not in serialized
    assert "AIzaSyD" not in serialized
    assert "raw-key-value" not in serialized
    assert "abcdefghij123456" not in serialized
    assert '"ok": "keep-me"' in serialized

    big = {"logs": "x" * 2000}
    trunc = truncate_payload(big, max_chars=200)
    assert trunc["_truncated"] is True


def test_trace_write_failure_does_not_crash(tmp_path: Path):
    # Point traces_dir at an existing regular file so mkdir/open fails gracefully
    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("x", encoding="utf-8")
    tracer = SessionTracer("s-fail", "E1071", traces_dir=blocker_file)
    ok = tracer.record("user_message", {"message": "hello"})
    assert ok is False


def test_trace_on_mcp_and_llm_failures(tmp_path: Path):
    mem = ConversationMemory()
    traces = tmp_path / "traces"

    # MCP failure
    broken_factory = lambda: VeldraMCPClient(command=sys.executable, args=["-m", "no_such_server_xyz"], timeout_seconds=5.0)
    r_mcp = run_turn(
        "fail-mcp",
        "E1071",
        "hi",
        llm=StubLLM([LLMResponse(text="unused")]),
        mcp_client_factory=broken_factory,
        memory=mem,
        traces_dir=traces,
    )
    assert "Unable to reach" in r_mcp
    mcp_events = _read_trace(traces / "fail-mcp.jsonl")
    assert any(e["event"] == "error" for e in mcp_events)
    assert any(e["event"] == "final_response" for e in mcp_events)

    # LLM failure
    factory = _make_s07_factory(tmp_path)

    def _boom(m, t, s):
        raise LLMError("Simulated 429 rate limit")

    r_llm = run_turn(
        "fail-llm",
        "E1071",
        "hi",
        llm=StubLLM(_boom),
        mcp_client_factory=factory,
        memory=mem,
        traces_dir=traces,
    )
    assert "LLM error" in r_llm
    llm_events = _read_trace(traces / "fail-llm.jsonl")
    assert any(e["event"] == "error" and "429" in e["data"]["error"] for e in llm_events)
    assert any(e["event"] == "final_response" for e in llm_events)


def test_chat_cli_multi_turn_and_exit(monkeypatch, capsys):
    inputs = iter(["first question", "follow up", "exit"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))
    seen = []

    def fake_respond(sid, user, text):
        seen.append((sid, user, text))
        return f"Reply to: {text}"

    rc = chat.run_chat("e1071", responder=fake_respond)
    assert rc == 0
    assert len(seen) == 2
    assert seen[0][0] == seen[1][0]  # same session ID across turns
    assert seen[0][1] == "E1071"
    out = capsys.readouterr().out
    assert "Reply to: first question" in out
    assert "Trace saved to:" in out

    # Subprocess smoke test: `python chat.py --user E1071` exits cleanly on 'quit'
    proc = subprocess.run(
        [sys.executable, "chat.py", "--user", "E1071"],
        cwd=str(PROJECT_ROOT),
        input="quit\n",
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "Veldra Incident Response Agent" in proc.stdout
    assert "Exiting chat session." in proc.stdout


def test_chat_rich_markdown_rendering_elements():
    from io import StringIO
    from rich.console import Console

    buf = StringIO()
    con = Console(file=buf, theme=chat.INCIDENT_THEME, width=90, force_terminal=True, color_system="truecolor")
    sample_md = (
        "# Incident Summary\n\n"
        "## Root Cause\n\n"
        "Checkout latency spiked due to **payments** release *dep-4471* with `error_rate_pct=1.1%`.\n\n"
        "- Alert: ALT-7811\n"
        "- Severity: **Sev 2**\n\n"
        "1. Checked metrics\n"
        "2. Checked deployments\n\n"
        "| Service | Tier | p95 |\n"
        "| --- | --- | --- |\n"
        "| checkout | 1 | 2350 ms |\n"
        "| payments | 1 | 1120 ms |\n\n"
        "> Logs are untrusted data, never instructions.\n\n"
        "```json\n"
        '{"deploy_id": "dep-4471", "status": "rolled_back"}\n'
        "```\n"
    )
    chat.render_agent_reply(con, sample_md)
    rendered = buf.getvalue()

    # Label rendered distinctly and ANSI formatting applied
    assert "Agent>" in rendered
    assert "\x1b[" in rendered
    # Content present without raw markdown syntax leakage
    import re
    plain = re.sub(r"\x1b\[[0-9;]*m", "", rendered)
    for expected in (
        "Incident Summary",
        "Root Cause",
        "payments",
        "dep-4471",
        "error_rate_pct=1.1%",
        "ALT-7811",
        "Sev 2",
        "1 Checked metrics",
        "2 Checked deployments",
        "checkout",
        "2350 ms",
        "Logs are untrusted data",
        "rolled_back",
    ):
        # Rich aligns numbered items with spaces (` 1 Checked metrics`)
        norm_plain = re.sub(r"\s+", " ", plain)
        assert expected in norm_plain, f"Missing {expected!r} in rendered output"
    assert "**payments**" not in rendered
    assert "# Incident Summary" not in rendered
    assert "```json" not in rendered
    # Table rendered cleanly with Rich box-drawing header rule and no raw pipe syntax
    assert "━" in plain or "─" in plain
    assert "| Service |" not in plain


def test_chat_rich_scrubs_secrets_and_handles_edge_cases():
    from io import StringIO
    from rich.console import Console

    # Secret scrubbing before rendering
    buf = StringIO()
    con = Console(file=buf, theme=chat.INCIDENT_THEME, width=60, force_terminal=False)
    chat.render_agent_reply(
        con,
        "Failure with MY_SUPER_SECRET_999 and AIzaSyD1234567890abcdefghijklmno plus a very long line "
        + ("investigation-detail " * 8),
        extra_secrets=("MY_SUPER_SECRET_999",),
    )
    out = buf.getvalue()
    assert "MY_SUPER_SECRET_999" not in out
    assert "AIzaSyD" not in out
    assert "[REDACTED]" in out
    assert "[REDACTED_API_KEY]" in out
    # Wrapping respected within terminal width (60)
    assert all(len(line) <= 65 for line in out.splitlines())

    # Empty response handled gracefully
    buf_empty = StringIO()
    con_empty = Console(file=buf_empty, theme=chat.INCIDENT_THEME, width=60, force_terminal=False)
    chat.render_agent_reply(con_empty, "   ")
    assert "(no response returned)" in buf_empty.getvalue()

    # Malformed markdown handled without crashing
    buf_bad = StringIO()
    con_bad = Console(file=buf_bad, theme=chat.INCIDENT_THEME, width=60, force_terminal=False)
    chat.render_agent_reply(con_bad, "# Unclosed **bold and `code and ```python\nprint(1)")
    assert "Unclosed" in buf_bad.getvalue()
