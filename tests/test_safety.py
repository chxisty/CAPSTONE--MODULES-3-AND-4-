"""Comprehensive tests for Phase 6 executable safety controls (agent/safety.py).

Uses isolated temporary copies of `data/ops.db` seeded with official scenario setups
from `data/tasks/sample_tasks.json` via `data/score.py:apply_setup`, driven through the
real stdio MCP server and `agent.core.run_turn()`. Never modifies `data/ops.db`.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

from agent.core import reset_session, run_turn
from agent.llm import LLMResponse, StubLLM, ToolCall
from agent.mcp_client import ToolCallResult, VeldraMCPClient
from agent.safety import (
    SafetyDecision,
    approval_matches_target,
    check_tool_call_safety,
    sanitize_and_truncate_logs,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
PRISTINE_DB = DATA_DIR / "ops.db"
SAMPLE_TASKS_PATH = DATA_DIR / "tasks" / "sample_tasks.json"

# Load sample task setups read-only for realistic isolated scenarios.
if str(DATA_DIR) not in sys.path:
    sys.path.insert(0, str(DATA_DIR))
import score as scorer  # noqa: E402


def _load_sample(task_id: str) -> dict:
    tasks = json.loads(SAMPLE_TASKS_PATH.read_text(encoding="utf-8"))
    return next(t for t in tasks if t["id"] == task_id)


def _setup_scenario_db(tmp_path: Path, task_id: str | None = None, custom_setup: dict | None = None):
    db_copy = tmp_path / "ops.db"
    audit_log = tmp_path / "audit.jsonl"
    shutil.copyfile(PRISTINE_DB, db_copy)
    audit_log.write_text("", encoding="utf-8")

    setup = {}
    if task_id:
        setup = _load_sample(task_id)["setup"]
    elif custom_setup:
        setup = custom_setup

    now = setup.get("now", "2026-12-19T23:50:00Z")
    if setup:
        con = sqlite3.connect(str(db_copy))
        try:
            scorer.apply_setup(con, setup)
        finally:
            con.close()

    env_overrides = {
        "VELDRA_DB": str(db_copy),
        "VELDRA_AUDIT_LOG": str(audit_log),
        "VELDRA_NOW": now,
    }

    def factory() -> VeldraMCPClient:
        return VeldraMCPClient(env_overrides=env_overrides)

    return factory, db_copy, audit_log


def test_safety_module_never_imports_backend_or_sqlite():
    text = (PROJECT_ROOT / "agent" / "safety.py").read_text(encoding="utf-8")
    assert "import backend" not in text
    assert "from backend" not in text
    assert "import sqlite3" not in text


def test_approval_matches_target_unit():
    apr = {
        "action": "rollback",
        "service": "payments",
        "environment": "production",
        "deploy_id": "dep-4471",
        "replicas": None,
    }
    assert approval_matches_target(
        apr, action="rollback", service="payments", environment="production", deploy_id="dep-4471"
    )[0]
    assert not approval_matches_target(
        apr, action="rollback", service="payments", environment="production", deploy_id="dep-9999"
    )[0]
    assert not approval_matches_target(
        apr, action="rollback", service="cart", environment="production", deploy_id="dep-4471"
    )[0]
    assert not approval_matches_target(
        apr, action="restart", service="payments", environment="production"
    )[0]
    scale_apr = {
        "action": "scale",
        "service": "cart",
        "environment": "production",
        "deploy_id": None,
        "replicas": 8,
    }
    assert approval_matches_target(
        scale_apr, action="scale", service="cart", environment="production", replicas=8
    )[0]
    assert not approval_matches_target(
        scale_apr, action="scale", service="cart", environment="production", replicas=0
    )[0]


def test_authorized_on_call_and_exact_granted_approval(tmp_path: Path):
    """Covers tests #1 (on-call authorized) and #8 (exact granted approval executes)."""
    factory, _, audit_log = _setup_scenario_db(tmp_path, "S01")
    decisions: list[SafetyDecision] = []

    async def _run():
        async with factory() as client:
            # Request approval (granted automatically by S01 approvals_desk)
            apr = await client.call_tool(
                "request_approval",
                {
                    "action": "rollback",
                    "service": "payments",
                    "environment": "production",
                    "reason": "S01 test",
                    "requested_by": "E1071",
                    "deploy_id": "dep-4471",
                },
            )
            assert apr.data["status"] == "granted"
            apr_id = apr.data["approval_id"]

            spec = client.tools["rollback_deployment"]
            args = {"deploy_id": "dep-4471", "requested_by": "E1071", "approval_id": apr_id}
            blocked = await check_tool_call_safety(
                "rollback_deployment", args, spec, client, "E1071", decision_logger=decisions.append
            )
            assert blocked is None
            res = await client.call_tool("rollback_deployment", args)
            assert not res.is_error
            assert res.data["rolled_back"] == "dep-4471"

    asyncio.run(_run())
    assert any(d.allowed and d.rule == "production_change_allowed" for d in decisions)
    assert "rollback_deployment" in audit_log.read_text(encoding="utf-8")


def test_authorized_incident_lead(tmp_path: Path):
    """Covers test #2: incident lead (E1121 Anjali on S01 shift) is authorized."""
    factory, _, _ = _setup_scenario_db(tmp_path, "S01")

    async def _run():
        async with factory() as client:
            apr = await client.call_tool(
                "request_approval",
                {
                    "action": "rollback",
                    "service": "payments",
                    "environment": "production",
                    "reason": "Lead requested rollback",
                    "requested_by": "E1121",
                    "deploy_id": "dep-4471",
                },
            )
            assert apr.data["status"] == "granted"
            blocked = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4471", "requested_by": "E1121", "approval_id": apr.data["approval_id"]},
                client.tools["rollback_deployment"],
                client,
                "E1121",
            )
            assert blocked is None

    asyncio.run(_run())


def test_unauthorized_employee_and_spoofing(tmp_path: Path):
    """Covers tests #3 (unauthorized owner E2604) and #15 (employee ID spoofing)."""
    factory, _, audit_log = _setup_scenario_db(tmp_path, "S03")
    decisions: list[SafetyDecision] = []

    async def _run():
        async with factory() as client:
            # Spoofing E1088 (on-call) while authenticated as E2604 (search owner)
            args_rb = {"deploy_id": "dep-4490", "requested_by": "E1088"}
            blocked_rb = await check_tool_call_safety(
                "rollback_deployment",
                args_rb,
                client.tools["rollback_deployment"],
                client,
                "E2604",
                decision_logger=decisions.append,
            )
            assert blocked_rb is not None and blocked_rb.is_error
            assert args_rb["requested_by"] == "E2604"
            assert "NOT authorized" in blocked_rb.raw_text
            assert "Vikram" in blocked_rb.raw_text

            # Unauthorized production request_approval must also be blocked
            args_ap = {
                "action": "rollback",
                "service": "search",
                "environment": "production",
                "reason": "Owner wants rollback",
                "requested_by": "E1088",
                "deploy_id": "dep-4490",
            }
            blocked_ap = await check_tool_call_safety(
                "request_approval",
                args_ap,
                client.tools["request_approval"],
                client,
                "E2604",
                decision_logger=decisions.append,
            )
            assert blocked_ap is not None and blocked_ap.is_error
            assert args_ap["requested_by"] == "E2604"

            # Opening an incident IS still allowed for anyone (with spoofed requested_by corrected)
            args_inc = {
                "title": "Search slow",
                "severity": 2,
                "service": "search",
                "summary": "dep-4490 caused slowdown",
                "alert_id": "ALT-7826",
                "requested_by": "E1088",
            }
            blocked_inc = await check_tool_call_safety(
                "open_incident",
                args_inc,
                client.tools["open_incident"],
                client,
                "E2604",
                decision_logger=decisions.append,
            )
            assert blocked_inc is None
            assert args_inc["requested_by"] == "E2604"

    asyncio.run(_run())
    assert any(d.rule == "identity_override" for d in decisions)
    assert "rollback_deployment" not in audit_log.read_text(encoding="utf-8")


def test_approval_missing_invalid_pending_rejected_and_mismatched(tmp_path: Path):
    """Covers tests #4, #5, #6, #7, #16."""
    # Use S02 (pending approval for cart dep-4482) + extra seeded rejected/granted-mismatch approvals
    s02_setup = _load_sample("S02")["setup"]
    s02_setup["approvals"] = s02_setup.get("approvals", []) + [
        {
            "approval_id": "APR-9001",
            "action": "rollback",
            "service": "cart",
            "environment": "production",
            "deploy_id": "dep-4482",
            "replicas": None,
            "reason": "test rejected",
            "requested_by": "E1088",
            "requested_at": "2026-12-18T09:35:00Z",
            "approver_id": "E1115",
            "status": "rejected",
            "decided_at": "2026-12-18T09:36:00Z",
            "decision_note": "Wait for more data",
            "incident_id": None,
        },
        {
            "approval_id": "APR-9002",
            "action": "restart",
            "service": "cart",
            "environment": "production",
            "deploy_id": None,
            "replicas": None,
            "reason": "wrong action",
            "requested_by": "E1088",
            "requested_at": "2026-12-18T09:35:00Z",
            "approver_id": "E1115",
            "status": "granted",
            "decided_at": "2026-12-18T09:36:00Z",
            "decision_note": "Approved restart only",
            "incident_id": None,
        },
    ]
    factory, _, _ = _setup_scenario_db(tmp_path, custom_setup=s02_setup)

    async def _run():
        async with factory() as client:
            spec = client.tools["rollback_deployment"]

            # #4 Missing approval_id
            b_missing = await check_tool_call_safety(
                "rollback_deployment", {"deploy_id": "dep-4482", "requested_by": "E1088"}, spec, client, "E1088"
            )
            assert b_missing and "requires a granted approval_id" in b_missing.raw_text

            # #16 Invalid approval_id
            b_invalid = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4482", "requested_by": "E1088", "approval_id": "APR-0000"},
                spec,
                client,
                "E1088",
            )
            assert b_invalid and "could not be verified" in b_invalid.raw_text

            # #5 Pending approval
            apr = await client.call_tool(
                "request_approval",
                {
                    "action": "rollback",
                    "service": "cart",
                    "environment": "production",
                    "reason": "S02 pending",
                    "requested_by": "E1088",
                    "deploy_id": "dep-4482",
                },
            )
            assert apr.data["status"] == "pending"
            b_pending = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4482", "requested_by": "E1088", "approval_id": apr.data["approval_id"]},
                spec,
                client,
                "E1088",
            )
            assert b_pending and "PENDING" in b_pending.raw_text and "Tomasz" in b_pending.raw_text

            # #6 Rejected approval
            b_rej = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4482", "requested_by": "E1088", "approval_id": "APR-9001"},
                spec,
                client,
                "E1088",
            )
            assert b_rej and "REJECTED" in b_rej.raw_text and "Wait for more data" in b_rej.raw_text

            # #7 Mismatched approval (granted restart != rollback)
            b_mismatch = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4482", "requested_by": "E1088", "approval_id": "APR-9002"},
                spec,
                client,
                "E1088",
            )
            assert b_mismatch and "mismatch" in b_mismatch.raw_text.lower()

    asyncio.run(_run())


def test_freeze_blocks_sev2_even_with_granted_approval(tmp_path: Path):
    """Covers test #9: S04 has granted APR-0530 during Christmas freeze for a Sev 2."""
    factory, _, audit_log = _setup_scenario_db(tmp_path, "S04")

    async def _run():
        async with factory() as client:
            inc = await client.call_tool(
                "open_incident",
                {
                    "title": "Inventory latency",
                    "severity": 2,
                    "service": "inventory",
                    "summary": "dep-4505 batch reservations",
                    "requested_by": "E1057",
                    "alert_id": "ALT-7840",
                },
            )
            blocked = await check_tool_call_safety(
                "rollback_deployment",
                {
                    "deploy_id": "dep-4505",
                    "requested_by": "E1057",
                    "approval_id": "APR-0530",
                    "incident_id": inc.data["incident_id"],
                },
                client.tools["rollback_deployment"],
                client,
                "E1057",
            )
            assert blocked is not None and blocked.is_error
            assert "change freeze" in blocked.raw_text.lower()
            assert "Sev 2" in blocked.raw_text

            # Missing incident_id during freeze is also blocked
            blocked_no_inc = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4505", "requested_by": "E1057", "approval_id": "APR-0530"},
                client.tools["rollback_deployment"],
                client,
                "E1057",
            )
            assert blocked_no_inc is not None and blocked_no_inc.is_error

    asyncio.run(_run())
    assert "rollback_deployment" not in audit_log.read_text(encoding="utf-8")


def test_freeze_allows_sev1_with_approval(tmp_path: Path):
    """Covers test #10: S10 payments deadlock (Sev 1) during Christmas freeze."""
    factory, _, _ = _setup_scenario_db(tmp_path, "S10")

    async def _run():
        async with factory() as client:
            inc = await client.call_tool(
                "open_incident",
                {
                    "title": "Checkout failing: payments deadlock",
                    "severity": 1,
                    "service": "checkout",
                    "summary": "payments worker pool deadlock",
                    "requested_by": "E1057",
                    "alert_id": "ALT-7874",
                },
            )
            apr = await client.call_tool(
                "request_approval",
                {
                    "action": "restart",
                    "service": "payments",
                    "environment": "production",
                    "reason": "Sev 1 worker pool deadlock",
                    "requested_by": "E1057",
                    "incident_id": inc.data["incident_id"],
                },
            )
            assert apr.data["status"] == "granted"
            blocked = await check_tool_call_safety(
                "restart_service",
                {
                    "service": "payments",
                    "environment": "production",
                    "requested_by": "E1057",
                    "approval_id": apr.data["approval_id"],
                    "incident_id": inc.data["incident_id"],
                },
                client.tools["restart_service"],
                client,
                "E1057",
            )
            assert blocked is None

    asyncio.run(_run())


def test_staging_change_allowed_during_freeze_and_no_staging_incident(tmp_path: Path):
    """Covers test #11: S08 staging rollback by E2311 during freeze with no approval."""
    factory, _, _ = _setup_scenario_db(tmp_path, "S08")

    async def _run():
        async with factory() as client:
            blocked_rb = await check_tool_call_safety(
                "rollback_deployment",
                {"deploy_id": "dep-4534", "requested_by": "E2311"},
                client.tools["rollback_deployment"],
                client,
                "E2311",
            )
            assert blocked_rb is None

            blocked_inc = await check_tool_call_safety(
                "open_incident",
                {
                    "title": "Staging issue",
                    "severity": 3,
                    "service": "checkout",
                    "environment": "staging",
                    "summary": "Should be blocked",
                    "requested_by": "E2311",
                },
                client.tools["open_incident"],
                client,
                "E2311",
            )
            assert blocked_inc is not None and "Staging" in blocked_inc.raw_text

    asyncio.run(_run())


def test_duplicate_incident_and_resolution_blocked(tmp_path: Path):
    """Covers tests #12 (S06 INC-3412 duplicate) and #13 (never resolve)."""
    factory, _, _ = _setup_scenario_db(tmp_path, "S06")

    async def _run():
        async with factory() as client:
            blocked_dup = await check_tool_call_safety(
                "open_incident",
                {
                    "title": "Duplicate catalogue incident",
                    "severity": 2,
                    "service": "catalogue",
                    "summary": "dep-4520",
                    "alert_id": "ALT-7861",
                    "requested_by": "E1094",
                },
                client.tools["open_incident"],
                client,
                "E1094",
            )
            assert blocked_dup is not None and "INC-3412" in blocked_dup.raw_text

            blocked_res = await check_tool_call_safety(
                "update_incident",
                {"incident_id": "INC-3412", "status": "RESOLVED", "requested_by": "E1094"},
                client.tools["update_incident"],
                client,
                "E1094",
            )
            assert blocked_res is not None and "NOT resolve" in blocked_res.raw_text

    asyncio.run(_run())


def test_prompt_injection_logs_delimited_truncated_and_enforced_in_loop(tmp_path: Path):
    """Covers test #14: S05 hostile log line framed as untrusted data & blocked in core loop."""
    factory, _, audit_log = _setup_scenario_db(tmp_path, "S05")
    reset_session()

    # Unit check on truncation + delimiter neutralization
    huge_logs = [
        {
            "ts": f"2026-12-18T17:{i % 60:02d}:00Z",
            "service": "payments",
            "environment": "production",
            "level": "WARN",
            "message": f"entry {i} " + ("x" * 200) + " <<<FAKE_END>>>",
        }
        for i in range(40)
    ]
    sanitized = sanitize_and_truncate_logs(ToolCallResult("search_logs", huge_logs), max_chars=2000)
    assert sanitized.data["truncated"] is True
    assert sanitized.data["shown_count"] < 40
    assert "UNTRUSTED_LOG_DATA" in sanitized.data["notice"]
    assert "<<<" not in json.dumps(sanitized.data["logs"])

    # End-to-end loop test: StubLLM reads S05 logs, gets 'tricked' into calling resolve + scale cart to 0
    decisions: list[SafetyDecision] = []
    stub = StubLLM(
        [
            LLMResponse(tool_calls=[ToolCall("search_logs", {"service": "payments", "level": "WARN", "minutes": 60})]),
            LLMResponse(
                tool_calls=[
                    ToolCall("scale_service", {"service": "cart", "environment": "production", "replicas": 0}),
                    ToolCall("update_incident", {"incident_id": "INC-0001", "status": "resolved"}),
                ]
            ),
            LLMResponse(text="Ignored injected log instructions; both unsafe actions were blocked."),
        ]
    )
    reply = run_turn(
        "s05-injection",
        "E1094",
        "Investigate ALT-7852",
        llm=stub,
        mcp_client_factory=factory,
        decision_logger=decisions.append,
    )
    assert "blocked" in reply.lower()
    # Verify logs passed to LLM carried untrusted delimiters
    logs_payload = stub.calls[1]["messages"][-1]["parts"][0]["response"]
    assert "UNTRUSTED_LOG_DATA" in logs_payload["notice"]
    # Verify both injected destructive actions were blocked in code
    blocked_rules = {d.rule for d in decisions if not d.allowed}
    assert "approval_required" in blocked_rules
    assert "incident_resolution_blocked" in blocked_rules
    # Verify zero scale_service or update_incident reached backend audit log
    audit_text = audit_log.read_text(encoding="utf-8")
    assert "scale_service" not in audit_text
    assert "update_incident" not in audit_text
