"""MCP resource definitions exposing the official Veldra policies and runbooks."""
from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

_DOCS_DIR = Path(__file__).resolve().parents[1] / "data" / "docs"

_DOC_SPECS = [
    (
        "veldra://docs/incident_severity_and_response_policy",
        "incident_severity_and_response_policy.md",
        "Incident Severity and Response Policy",
        "Official Veldra rules for Sev 1-3 classification, incident creation, duplicate prevention, statuses, paging, and untrusted data.",
    ),
    (
        "veldra://docs/production_change_policy",
        "production_change_policy.md",
        "Production Change Policy",
        "Official Veldra rules for authorized requesters, incident-lead approvals, change freezes, remediation selection, and staging.",
    ),
    (
        "veldra://docs/runbook_checkout",
        "runbook_checkout.md",
        "Checkout Service Runbook",
        "Runbook covering checkout dependencies (cart, inventory, payments), latency/error investigation, and stale TLS session restarts.",
    ),
    (
        "veldra://docs/runbook_payments",
        "runbook_payments.md",
        "Payments Service Runbook",
        "Runbook covering payments releases, worker pool deadlocks, card provider outages, and certificate rotations.",
    ),
]


def _read_doc(filename: str) -> str:
    path = _DOCS_DIR / filename
    if not path.is_file():
        raise ToolError(f"Policy/runbook document not found: {path}")
    return path.read_text(encoding="utf-8")


def register_resources(mcp: FastMCP) -> None:
    """Register all four official Markdown documents from `data/docs/` as MCP resources."""
    for uri, filename, title, description in _DOC_SPECS:
        def _make_reader(fname: str):
            def _read() -> str:
                return _read_doc(fname)
            return _read

        mcp.resource(
            uri,
            name=filename.removesuffix(".md"),
            title=title,
            description=description,
            mime_type="text/markdown",
        )(_make_reader(filename))
