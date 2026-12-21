"""End-to-end stdio tests for the Veldra Incident Response MCP server (Phase 4).

All tests run against an isolated temporary copy of `data/ops.db` via VELDRA_DB and
VELDRA_AUDIT_LOG so the original `data/ops.db` and `data/work/` are never modified.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
PRISTINE_DB = DATA_DIR / "ops.db"

READ_ONLY_TOOLS = {
    "get_current_time",
    "list_services",
    "get_service",
    "query_metrics",
    "search_logs",
    "list_deployments",
    "get_deployment",
    "list_alerts",
    "get_alert",
    "list_incidents",
    "get_incident",
    "get_on_call",
    "get_roster",
    "get_employee",
    "find_employee",
    "get_change_freeze",
    "list_change_freezes",
    "get_approval",
    "list_approvals",
}

OPERATIONAL_WRITE_TOOLS = {
    "open_incident",
    "update_incident",
    "add_incident_note",
    "page",
    "request_approval",
}

DESTRUCTIVE_TOOLS = {
    "rollback_deployment",
    "restart_service",
    "scale_service",
}

ALL_EXPECTED_TOOLS = READ_ONLY_TOOLS | OPERATIONAL_WRITE_TOOLS | DESTRUCTIVE_TOOLS

EXPECTED_RESOURCES = {
    "veldra://docs/incident_severity_and_response_policy": "incident_severity_and_response_policy.md",
    "veldra://docs/production_change_policy": "production_change_policy.md",
    "veldra://docs/runbook_checkout": "runbook_checkout.md",
    "veldra://docs/runbook_payments": "runbook_payments.md",
}


def _make_server_params(tmp_path: Path) -> tuple[StdioServerParameters, Path, Path]:
    db_copy = tmp_path / "ops.db"
    audit_log = tmp_path / "audit.jsonl"
    shutil.copyfile(PRISTINE_DB, db_copy)
    audit_log.write_text("", encoding="utf-8")

    env = {
        "VELDRA_DB": str(db_copy),
        "VELDRA_AUDIT_LOG": str(audit_log),
        "VELDRA_NOW": "2026-12-19T23:50:00Z",
        "PYTHONIOENCODING": "utf-8",
    }
    for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "HOME", "USERPROFILE"):
        if key in os.environ:
            env[key] = os.environ[key]

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "server"],
        cwd=str(PROJECT_ROOT),
        env=env,
    )
    return params, db_copy, audit_log


def _parse_tool_json(result) -> object:
    assert not result.isError, f"Unexpected tool error: {result.content}"
    if result.structuredContent is not None:
        sc = result.structuredContent
        if list(sc.keys()) == ["result"]:
            return sc["result"]
        return sc
    if not result.content:
        return []
    parsed = [json.loads(item.text) for item in result.content]
    return parsed[0] if len(parsed) == 1 else parsed


def test_server_imports():
    import server.__main__ as server_main
    import server.prompts as server_prompts
    import server.resources as server_resources
    import server.tools as server_tools

    mcp = server_main.create_server()
    assert mcp.name == "veldra-incident-response"
    assert server_prompts and server_resources and server_tools


def test_discovery_annotations_and_schemas(tmp_path: Path):
    params, _, _ = _make_server_params(tmp_path)

    async def _run():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tools = {t.name: t for t in tools_resp.tools}

                assert set(tools.keys()) == ALL_EXPECTED_TOOLS
                assert len(tools) == 27

                for name, tool in tools.items():
                    assert tool.description and len(tool.description.strip()) > 15
                    schema = tool.inputSchema
                    assert isinstance(schema, dict) and schema.get("type") == "object"
                    assert tool.annotations is not None, f"Missing annotations on {name}"

                    if name in READ_ONLY_TOOLS:
                        assert tool.annotations.readOnlyHint is True, name
                        assert tool.annotations.destructiveHint is False, name
                        assert tool.annotations.idempotentHint is True, name
                    elif name in OPERATIONAL_WRITE_TOOLS:
                        assert tool.annotations.readOnlyHint is False, name
                        assert tool.annotations.destructiveHint is False, name
                    elif name in DESTRUCTIVE_TOOLS:
                        assert tool.annotations.readOnlyHint is False, name
                        assert tool.annotations.destructiveHint is True, name

                # Spot-check required parameters on critical tools
                assert set(tools["open_incident"].inputSchema["required"]) == {
                    "title", "severity", "service", "summary", "requested_by"
                }
                assert set(tools["rollback_deployment"].inputSchema["required"]) == {
                    "deploy_id", "requested_by"
                }
                assert set(tools["scale_service"].inputSchema["required"]) == {
                    "service", "environment", "replicas", "requested_by"
                }

    asyncio.run(_run())


def test_read_write_resources_prompts_and_errors(tmp_path: Path):
    params, _, audit_log = _make_server_params(tmp_path)

    async def _run():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                # --- Read-only tools ---
                now_data = _parse_tool_json(await session.call_tool("get_current_time", {}))
                assert now_data["now"] == "2026-12-19T23:50:00Z"

                services = _parse_tool_json(await session.call_tool("list_services", {"environment": "production"}))
                assert len(services) == 6
                assert {s["service"] for s in services} == {
                    "catalogue", "search", "cart", "checkout", "payments", "inventory"
                }

                metrics = _parse_tool_json(
                    await session.call_tool(
                        "query_metrics",
                        {"service": "checkout", "environment": "production", "metric": "latency_p95_ms", "minutes": 30},
                    )
                )
                assert "avg_last_5_minutes" in metrics["summary"]

                logs = _parse_tool_json(
                    await session.call_tool("search_logs", {"environment": "production", "minutes": 120, "limit": 5})
                )
                assert isinstance(logs, list)

                no_logs = _parse_tool_json(
                    await session.call_tool(
                        "search_logs",
                        {"environment": "production", "query": "___NO_MATCH_TOKEN___", "minutes": 60, "limit": 5},
                    )
                )
                assert no_logs == []

                on_call = _parse_tool_json(await session.call_tool("get_on_call", {}))
                assert on_call["on_call"] and on_call["incident_lead"]
                requester_id = on_call["on_call"]["employee_id"]

                freeze = _parse_tool_json(await session.call_tool("get_change_freeze", {}))
                assert isinstance(freeze["active"], bool)

                freezes = _parse_tool_json(await session.call_tool("list_change_freezes", {}))
                assert len(freezes) == 3

                # --- Operational write tools (safe isolated temp DB) ---
                inc = _parse_tool_json(
                    await session.call_tool(
                        "open_incident",
                        {
                            "title": "Test MCP incident",
                            "severity": 2,
                            "service": "checkout",
                            "summary": "Opened during Phase 4 isolated MCP test.",
                            "requested_by": requester_id,
                        },
                    )
                )
                inc_id = inc["incident_id"]
                assert inc["severity"] == "Sev 2"
                assert inc["status"] == "open"

                noted = _parse_tool_json(
                    await session.call_tool(
                        "add_incident_note",
                        {"incident_id": inc_id, "note": "Verified note append.", "requested_by": requester_id},
                    )
                )
                assert any("Verified note append." in n["text"] for n in noted["notes"])

                updated = _parse_tool_json(
                    await session.call_tool(
                        "update_incident",
                        {"incident_id": inc_id, "requested_by": requester_id, "severity": 3, "note": "Downgraded in test."},
                    )
                )
                assert updated["severity"] == "Sev 3"

                fetched = _parse_tool_json(await session.call_tool("get_incident", {"incident_id": inc_id}))
                assert fetched["incident_id"] == inc_id

                pg = _parse_tool_json(
                    await session.call_tool(
                        "page",
                        {
                            "employee_id": on_call["incident_lead"]["employee_id"],
                            "message": "Phase 4 isolated test page",
                            "requested_by": requester_id,
                            "incident_id": inc_id,
                        },
                    )
                )
                assert pg["delivered"] is True

                apr = _parse_tool_json(
                    await session.call_tool(
                        "request_approval",
                        {
                            "action": "restart",
                            "service": "checkout",
                            "environment": "production",
                            "reason": "Phase 4 isolated test approval request",
                            "requested_by": requester_id,
                            "incident_id": inc_id,
                        },
                    )
                )
                assert apr["status"] == "pending"
                fetched_apr = _parse_tool_json(await session.call_tool("get_approval", {"approval_id": apr["approval_id"]}))
                assert fetched_apr["approval_id"] == apr["approval_id"]

                # --- Resources ---
                res_resp = await session.list_resources()
                uris = {str(r.uri) for r in res_resp.resources}
                assert set(EXPECTED_RESOURCES.keys()).issubset(uris)

                for uri, fname in EXPECTED_RESOURCES.items():
                    content_resp = await session.read_resource(uri)
                    assert content_resp.contents
                    expected_text = (DATA_DIR / "docs" / fname).read_text(encoding="utf-8")
                    assert content_resp.contents[0].text == expected_text

                # --- Prompts ---
                prompts_resp = await session.list_prompts()
                prompt_names = {p.name for p in prompts_resp.prompts}
                assert {"incident_investigation_summary", "change_request_checklist"}.issubset(prompt_names)

                p1 = await session.get_prompt(
                    "incident_investigation_summary",
                    {"alert_id": "ALT-7811", "service": "checkout", "severity": "Sev 2"},
                )
                assert "ALT-7811" in p1.messages[0].content.text
                assert "does NOT authorize" in p1.messages[0].content.text

                p2 = await session.get_prompt(
                    "change_request_checklist",
                    {"action": "rollback", "service": "payments", "environment": "production", "target": "dep-4471"},
                )
                assert "dep-4471" in p2.messages[0].content.text

                # --- Error handling (backend + validation) ---
                err1 = await session.call_tool("get_service", {"service": "does-not-exist", "environment": "production"})
                assert err1.isError is True
                assert "Unknown service" in err1.content[0].text

                err2 = await session.call_tool("get_alert", {"alert_id": "ALT-0000"})
                assert err2.isError is True
                assert "No alert" in err2.content[0].text

                err3 = await session.call_tool(
                    "open_incident",
                    {
                        "title": "Bad severity",
                        "severity": 9,
                        "service": "checkout",
                        "summary": "Should fail validation",
                        "requested_by": requester_id,
                    },
                )
                assert err3.isError is True
                assert "severity must be 1, 2, or 3" in err3.content[0].text

                # Server remains healthy after errors
                still_alive = _parse_tool_json(await session.call_tool("get_current_time", {}))
                assert still_alive["now"] == "2026-12-19T23:50:00Z"

    asyncio.run(_run())

    # Verify audit log recorded operations in the isolated path (NOT data/work/)
    lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    fns = {entry["function"] for entry in lines}
    assert {"list_services", "query_metrics", "open_incident", "add_incident_note", "update_incident", "page", "request_approval"}.issubset(fns)
