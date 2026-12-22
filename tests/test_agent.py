"""Tests for the Phase 5 AI Agent (MCP client, LLM wrapper, and reasoning loop).

All MCP tests run against an isolated temporary copy of `data/ops.db` via VELDRA_DB
and VELDRA_AUDIT_LOG. No live Gemini API key is required or fabricated here.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.core import reset_session, respond, run_turn
from agent.llm import (
    GeminiLLM,
    LLMError,
    LLMResponse,
    StubLLM,
    ToolCall,
    _scrub_secret,
    is_daily_quota_exhausted,
    mcp_tools_to_gemini_declarations,
    parse_retry_delay_seconds,
    parse_function_call_args,
    parse_gemini_response,
)
from agent.mcp_client import (
    FORWARDED_ENV_VARS,
    MCPClientError,
    ToolSpec,
    VeldraMCPClient,
    build_server_env,
    parse_tool_result,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRISTINE_DB = PROJECT_ROOT / "data" / "ops.db"


def _make_isolated_factory(tmp_path: Path):
    db_copy = tmp_path / "ops.db"
    audit_log = tmp_path / "audit.jsonl"
    if not db_copy.exists():
        shutil.copyfile(PRISTINE_DB, db_copy)
        audit_log.write_text("", encoding="utf-8")

    env_overrides = {
        "VELDRA_DB": str(db_copy),
        "VELDRA_AUDIT_LOG": str(audit_log),
        "VELDRA_NOW": "2026-12-19T23:50:00Z",
    }

    def factory() -> VeldraMCPClient:
        return VeldraMCPClient(env_overrides=env_overrides)

    return factory, db_copy, audit_log


def test_agent_never_imports_backend_or_sqlite():
    agent_dir = PROJECT_ROOT / "agent"
    for py_file in agent_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "import backend" not in text, f"{py_file.name} imports backend"
        assert "from backend" not in text, f"{py_file.name} imports backend"
        assert "import sqlite3" not in text, f"{py_file.name} imports sqlite3"


def test_build_server_env_forwards_evaluator_vars(monkeypatch):
    monkeypatch.setenv("VELDRA_DB", "/tmp/eval/ops.db")
    monkeypatch.setenv("VELDRA_AUDIT_LOG", "/tmp/eval/audit.jsonl")
    monkeypatch.setenv("VELDRA_NOW", "2026-12-18T02:16:00Z")
    monkeypatch.setenv("SECRET_SHOULD_NOT_LEAK", "do-not-forward")
    monkeypatch.setenv("GEMINI_API_KEY", "never-forward-to-server")

    env = build_server_env()
    assert env["VELDRA_DB"] == "/tmp/eval/ops.db"
    assert env["VELDRA_AUDIT_LOG"] == "/tmp/eval/audit.jsonl"
    assert env["VELDRA_NOW"] == "2026-12-18T02:16:00Z"
    assert env["PYTHONIOENCODING"]
    assert "SECRET_SHOULD_NOT_LEAK" not in env
    assert "GEMINI_API_KEY" not in env
    for required in ("VELDRA_DB", "VELDRA_AUDIT_LOG", "VELDRA_NOW", "PATH", "SYSTEMROOT", "TEMP", "TMP", "PATHEXT", "PYTHONIOENCODING"):
        assert required in FORWARDED_ENV_VARS


def test_structured_content_and_fallback_parsing():
    # FastMCP list[dict] via structuredContent preserves ALL items
    r1 = SimpleNamespace(
        isError=False,
        structuredContent={"result": [{"service": "cart"}, {"service": "checkout"}]},
        content=[SimpleNamespace(text='{"service": "cart"}'), SimpleNamespace(text='{"service": "checkout"}')],
    )
    parsed1 = parse_tool_result("list_services", r1)
    assert not parsed1.is_error
    assert len(parsed1.data) == 2
    assert parsed1.to_llm_dict() == {"result": [{"service": "cart"}, {"service": "checkout"}]}

    # Empty list preserved
    r2 = SimpleNamespace(isError=False, structuredContent={"result": []}, content=[])
    parsed2 = parse_tool_result("search_logs", r2)
    assert parsed2.data == []

    # Fallback when structuredContent is absent preserves multiple TextContent items
    r3 = SimpleNamespace(
        isError=False,
        structuredContent=None,
        content=[SimpleNamespace(text='{"a": 1}'), SimpleNamespace(text='{"a": 2}')],
    )
    parsed3 = parse_tool_result("custom", r3)
    assert parsed3.data == [{"a": 1}, {"a": 2}]

    # Error result
    r4 = SimpleNamespace(isError=True, structuredContent=None, content=[SimpleNamespace(text="boom")])
    parsed4 = parse_tool_result("get_alert", r4)
    assert parsed4.is_error
    assert parsed4.to_llm_dict() == {"error": "boom"}


def test_mcp_client_init_discovery_resources_and_call(tmp_path: Path):
    factory, _, audit_log = _make_isolated_factory(tmp_path)

    async def _run():
        async with factory() as client:
            assert len(client.tools) == 27
            assert client.tools["list_services"].read_only is True
            assert client.tools["list_services"].destructive is False
            assert client.tools["open_incident"].read_only is False
            assert client.tools["open_incident"].destructive is False
            assert client.tools["rollback_deployment"].destructive is True

            docs = await client.load_policy_docs()
            assert len(docs) == 4
            assert "veldra://docs/production_change_policy" in docs
            assert "change freeze" in docs["veldra://docs/production_change_policy"].lower()

            res = await client.call_tool("list_services", {"environment": "production"})
            assert not res.is_error
            assert isinstance(res.data, list) and len(res.data) == 6

            err = await client.call_tool("get_alert", {"alert_id": "ALT-9999"})
            assert err.is_error
            assert "No alert" in err.raw_text

    asyncio.run(_run())
    lines = audit_log.read_text(encoding="utf-8").splitlines()
    assert any("list_services" in line for line in lines)


def test_dynamic_schema_conversion():
    spec = ToolSpec(
        name="query_metrics",
        description="Query service metrics",
        input_schema={
            "type": "object",
            "title": "query_metricsArguments",
            "properties": {
                "title": {"type": "string", "title": "Title"},
                "service": {"type": "string", "title": "Service"},
                "query": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None, "title": "Query"},
            },
            "required": ["title", "service"],
        },
        read_only=True,
    )
    decls = mcp_tools_to_gemini_declarations([spec])
    assert len(decls) == 1
    d = decls[0]
    assert d.name == "query_metrics"
    assert d.description == "Query service metrics"
    assert "title" not in d.parameters_json_schema
    assert "title" not in d.parameters_json_schema["properties"]["service"]
    assert "title" in d.parameters_json_schema["properties"]
    assert "title" not in d.parameters_json_schema["properties"]["title"]
    assert d.parameters_json_schema["required"] == ["title", "service"]


def test_function_call_arg_and_gemini_response_parsing():
    assert parse_function_call_args(None) == ({}, None)
    assert parse_function_call_args({"service": "cart"}) == ({"service": "cart"}, None)
    assert parse_function_call_args('{"service": "payments"}') == ({"service": "payments"}, None)

    args, err = parse_function_call_args("{not valid json")
    assert args == {} and err and "Malformed JSON" in err

    args2, err2 = parse_function_call_args("[1, 2, 3]")
    assert args2 == {} and err2 and "JSON object" in err2

    fake_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                finish_reason="STOP",
                content=SimpleNamespace(
                    parts=[
                        SimpleNamespace(thought=True, text="internal thinking", function_call=None),
                        SimpleNamespace(thought=False, text="Checking metrics now.", function_call=None),
                        SimpleNamespace(
                            thought=False,
                            text=None,
                            function_call=SimpleNamespace(name="get_on_call", args={}, id="call-1"),
                        ),
                    ]
                ),
            )
        ]
    )
    parsed = parse_gemini_response(fake_response)
    assert parsed.text == "Checking metrics now."
    assert len(parsed.tool_calls) == 1
    assert parsed.tool_calls[0].name == "get_on_call"
    assert parsed.tool_calls[0].arguments == {}
    assert parsed.tool_calls[0].call_id == "call-1"

    empty_resp = SimpleNamespace(candidates=[])
    assert parse_gemini_response(empty_resp).finish_reason == "NO_CANDIDATES"


def test_secret_scrubbing_and_missing_api_key(monkeypatch):
    assert _scrub_secret("bad key sk-secret-123 failed", "sk-secret-123") == "bad key [REDACTED] failed"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    # Prevent load_dotenv() from reloading the developer's real local .env key during unit tests.
    monkeypatch.setattr("agent.config.load_dotenv", lambda *args, **kwargs: False)
    with pytest.raises((LLMError, RuntimeError)):
        GeminiLLM(api_key="", model="gemini-3.5-flash-lite")

    # respond() handles missing API key gracefully without crashing
    reset_session()
    msg = respond("no-key-session", "E1071", "hello")
    assert "GEMINI_API_KEY" in msg or "Configuration error" in msg


def test_multi_iteration_tool_loop_and_resource_injection(tmp_path: Path):
    reset_session()
    factory, _, _ = _make_isolated_factory(tmp_path)

    stub = StubLLM(
        [
            LLMResponse(
                tool_calls=[
                    ToolCall(name="get_current_time", arguments={}),
                    ToolCall(name="list_services", arguments={"environment": "production"}),
                ]
            ),
            LLMResponse(
                tool_calls=[
                    ToolCall(name="get_change_freeze", arguments={}),
                ]
            ),
            LLMResponse(text="Found 6 production services; checked current time and freeze status."),
        ]
    )

    reply = run_turn(
        "multi-step-1",
        "E1071",
        "Check current time, production services, and freeze status.",
        llm=stub,
        mcp_client_factory=factory,
    )
    assert "6 production services" in reply
    assert len(stub.calls) == 3
    # Verify dynamic tool discovery passed all 27 tools to the LLM
    assert len(stub.calls[0]["tool_names"]) == 27
    # Verify official MCP policy docs were injected into system prompt
    assert "veldra://docs/incident_severity_and_response_policy" in stub.calls[0]["system_instruction"]
    assert "veldra://docs/production_change_policy" in stub.calls[0]["system_instruction"]
    # Verify complete list of 6 services reached the LLM in turn 2
    turn2_parts = stub.calls[1]["messages"][-1]["parts"]
    services_resp = next(p for p in turn2_parts if p["name"] == "list_services")["response"]
    assert len(services_resp["result"]) == 6


def test_malformed_tool_call_and_unknown_tool_handled(tmp_path: Path):
    reset_session()
    factory, _, _ = _make_isolated_factory(tmp_path)

    stub = StubLLM(
        [
            LLMResponse(
                tool_calls=[
                    ToolCall(name="list_services", arguments={}, parse_error="Malformed JSON tool arguments"),
                    ToolCall(name="nonexistent_tool", arguments={}),
                ]
            ),
            LLMResponse(text="Recovered from invalid tool calls."),
        ]
    )
    reply = run_turn("bad-args-1", "E1071", "Test invalid calls", llm=stub, mcp_client_factory=factory)
    assert "Recovered" in reply
    parts = stub.calls[1]["messages"][-1]["parts"]
    assert "Malformed JSON" in parts[0]["response"]["error"]
    assert "Unknown tool" in parts[1]["response"]["error"]


def test_max_iteration_limit(tmp_path: Path):
    reset_session()
    factory, _, _ = _make_isolated_factory(tmp_path)

    # Always requests a tool call -> must stop cleanly at max_steps=3
    stub = StubLLM(lambda m, t, s: LLMResponse(tool_calls=[ToolCall(name="get_current_time", arguments={})]))
    reply = run_turn("loop-limit", "E1071", "Loop forever", llm=stub, mcp_client_factory=factory, max_steps=3)
    assert "maximum tool-call iteration limit (3)" in reply
    assert len(stub.calls) == 3


def test_mcp_connection_failure():
    reset_session()

    def broken_factory():
        return VeldraMCPClient(command=sys.executable, args=["-m", "server_does_not_exist"], timeout_seconds=5.0)

    stub = StubLLM([LLMResponse(text="Should not be called")])
    reply = run_turn("broken-mcp", "E1071", "Hello", llm=stub, mcp_client_factory=broken_factory)
    assert "Unable to reach the operations MCP server" in reply
    assert len(stub.calls) == 0


def test_empty_llm_response(tmp_path: Path):
    reset_session()
    factory, _, _ = _make_isolated_factory(tmp_path)

    stub = StubLLM([LLMResponse(text="", tool_calls=[])])
    reply = run_turn("empty-llm", "E1071", "Hello", llm=stub, mcp_client_factory=factory)
    assert "empty response" in reply.lower()


def test_session_separation(tmp_path: Path):
    reset_session()
    factory, _, _ = _make_isolated_factory(tmp_path)

    stub_a1 = StubLLM([LLMResponse(text="Remembered secret token ALPHA-99.")])
    stub_a2 = StubLLM([LLMResponse(text="You mentioned ALPHA-99 earlier.")])
    stub_b1 = StubLLM([LLMResponse(text="Fresh session B.")])

    run_turn("session_A", "E1071", "Remember ALPHA-99", llm=stub_a1, mcp_client_factory=factory)
    run_turn("session_A", "E1071", "What did I say?", llm=stub_a2, mcp_client_factory=factory)
    run_turn("session_B", "E1088", "Hello from B", llm=stub_b1, mcp_client_factory=factory)

    # session_A turn 2 sees turn 1
    a2_text = json.dumps(stub_a2.calls[0]["messages"])
    assert "ALPHA-99" in a2_text
    assert "E1071" in a2_text

    # session_B does NOT see session_A
    b1_text = json.dumps(stub_b1.calls[0]["messages"])
    assert "ALPHA-99" not in b1_text
    assert "E1071" not in b1_text
    assert "E1088" in b1_text


def _make_fake_429(message: str, code: int = 429):
    from google.genai import errors as genai_errors

    class _FakeClientError(genai_errors.ClientError):
        def __init__(self, msg: str, status: int):
            Exception.__init__(self, msg)
            self.code = status
            self.message = msg

    return _FakeClientError(message, code)


def _make_fake_503(message: str):
    from google.genai import errors as genai_errors

    class _FakeServerError(genai_errors.ServerError):
        def __init__(self, msg: str):
            Exception.__init__(self, msg)
            self.code = 503
            self.message = msg

    return _FakeServerError(message)


def test_retry_delay_and_daily_quota_helpers():
    daily_msg = (
        "429 RESOURCE_EXHAUSTED GenerateRequestsPerDayPerProjectPerModel-FreeTier "
        "Please retry in 17h23m17.08s. 'retryDelay': '62597s'"
    )
    assert is_daily_quota_exhausted(daily_msg) is True
    assert parse_retry_delay_seconds(daily_msg) == 62597.0

    hms_only = "Please retry in 2m30.5s."
    assert is_daily_quota_exhausted(hms_only) is False
    assert parse_retry_delay_seconds(hms_only) == pytest.approx(150.5)

    short_msg = "Rate limit hit. Please retry in 12s."
    assert is_daily_quota_exhausted(short_msg) is False
    assert parse_retry_delay_seconds(short_msg) == 12.0


def test_gemini_429_daily_quota_fails_fast_without_sleeping(monkeypatch):
    sleeps = []
    monkeypatch.setattr("agent.llm.time.sleep", lambda s: sleeps.append(s))

    llm = GeminiLLM(api_key="test-key-xyz-999", model="gemini-3.5-flash-lite", max_retries=5)
    calls = {"n": 0}

    def _raise_daily(*args, **kwargs):
        calls["n"] += 1
        raise _make_fake_429(
            "429 RESOURCE_EXHAUSTED test-key-xyz-999 quotaId: GenerateRequestsPerDayPerProjectPerModel-FreeTier "
            "'retryDelay': '62597s'"
        )

    monkeypatch.setattr(llm._client.models, "generate_content", _raise_daily)
    with pytest.raises(LLMError) as exc_info:
        llm.generate([{"role": "user", "parts": [{"type": "text", "text": "hi"}]}], [], "sys")
    msg = str(exc_info.value)
    assert "daily free-tier quota exhausted" in msg.lower()
    assert "62597" in msg
    assert "test-key-xyz-999" not in msg
    assert calls["n"] == 1
    assert sleeps == []


def test_gemini_429_long_retry_delay_fails_fast_without_sleeping(monkeypatch):
    sleeps = []
    monkeypatch.setattr("agent.llm.time.sleep", lambda s: sleeps.append(s))

    llm = GeminiLLM(api_key="test-key-abc", model="gemini-3.5-flash-lite", max_retries=5)
    calls = {"n": 0}

    def _raise_long(*args, **kwargs):
        calls["n"] += 1
        raise _make_fake_429("429 temporary throttle. Please retry in 3m30s.")

    monkeypatch.setattr(llm._client.models, "generate_content", _raise_long)
    with pytest.raises(LLMError) as exc_info:
        llm.generate([{"role": "user", "parts": [{"type": "text", "text": "hi"}]}], [], "sys")
    assert "long retry delay" in str(exc_info.value).lower()
    assert "210s" in str(exc_info.value)
    assert calls["n"] == 1
    assert sleeps == []


def test_gemini_429_short_delay_and_503_still_retry(monkeypatch):
    sleeps = []
    monkeypatch.setattr("agent.llm.time.sleep", lambda s: sleeps.append(s))

    ok_resp = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                finish_reason="STOP",
                content=SimpleNamespace(parts=[SimpleNamespace(thought=False, text="recovered", function_call=None)]),
            )
        ]
    )

    llm = GeminiLLM(api_key="test-key-short", model="gemini-3.5-flash-lite", max_retries=3, retry_base_seconds=4.0)
    seq = [
        _make_fake_429("429 short limit. Please retry in 8s."),
        _make_fake_503("503 UNAVAILABLE temporary spike"),
        ok_resp,
    ]

    def _flaky(*args, **kwargs):
        item = seq.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(llm._client.models, "generate_content", _flaky)
    resp = llm.generate([{"role": "user", "parts": [{"type": "text", "text": "hi"}]}], [], "sys")
    assert resp.text == "recovered"
    assert sleeps == [10.0, 8.0]  # 8s + 2s buffer for 429; 4.0 * (2**1) = 8.0 for 503 at attempt 1
