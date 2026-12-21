"""Session-based conversation memory with entity tracking and ownership isolation."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from agent.config import DEFAULT_MAX_HISTORY_MESSAGES

_ALERT_RE = re.compile(r"\bALT-\d+\b", re.I)
_INCIDENT_RE = re.compile(r"\bINC-\d+\b", re.I)
_APPROVAL_RE = re.compile(r"\bAPR-\d+\b", re.I)
_DEPLOY_RE = re.compile(r"\bdep-\d+\b", re.I)


class SessionOwnershipError(PermissionError):
    """Raised when a different employee attempts to reuse an existing session."""


@dataclass
class EntityContext:
    """Compact operational references preserved across turns even after history trimming."""

    last_alert_id: str | None = None
    last_incident_id: str | None = None
    last_affected_service: str | None = None
    last_root_cause_service: str | None = None
    last_deployment_id: str | None = None
    last_approval_id: str | None = None

    def to_prompt_block(self) -> str:
        items = [
            ("Last alert ID", self.last_alert_id),
            ("Last incident ID", self.last_incident_id),
            ("Last affected service", self.last_affected_service),
            ("Last root-cause service", self.last_root_cause_service),
            ("Last deployment ID", self.last_deployment_id),
            ("Last approval ID", self.last_approval_id),
        ]
        present = [f"- {label}: {val}" for label, val in items if val]
        if not present:
            return ""
        return (
            "## Session Context References (for resolving 'it' / 'that service' / 'that deployment')\n"
            + "\n".join(present)
            + "\nNote: Always verify authorization, approvals, and change freeze fresh before any action."
        )


@dataclass
class SessionState:
    """Isolated conversation state for one `session_id`."""

    session_id: str
    owner_user: str
    messages: list[dict[str, Any]] = field(default_factory=list)
    entities: EntityContext = field(default_factory=EntityContext)
    turn_count: int = 0


def _is_user_text_message(msg: dict[str, Any]) -> bool:
    if msg.get("role") != "user":
        return False
    parts = msg.get("parts") or []
    return any(p.get("type") == "text" for p in parts)


def trim_history(messages: list[dict[str, Any]], max_messages: int) -> list[dict[str, Any]]:
    """Keep recent messages up to `max_messages` without splitting tool call/response pairs."""
    if max_messages <= 0 or len(messages) <= max_messages:
        return messages
    start = len(messages) - max_messages
    # Advance start to the next user text boundary so Gemini never receives an orphan
    # function_response or model turn at the start of the conversation window.
    while start < len(messages) and not _is_user_text_message(messages[start]):
        start += 1
    if start >= len(messages):
        # Fallback: find the most recent user text turn if available.
        for idx in range(len(messages) - 1, -1, -1):
            if _is_user_text_message(messages[idx]):
                return messages[idx:]
        return messages[-max_messages:]
    return messages[start:]


class ConversationMemory:
    """In-process store keyed strictly by `session_id` with employee ownership checks."""

    def __init__(self, max_history_messages: int = DEFAULT_MAX_HISTORY_MESSAGES) -> None:
        self._sessions: dict[str, SessionState] = {}
        self.max_history_messages = max_history_messages

    def get_or_create(self, session_id: str, user: str) -> tuple[SessionState, bool]:
        """Return `(session, is_new)`. Raises SessionOwnershipError on user mismatch."""
        sid = str(session_id or "").strip()
        uid = str(user or "").strip().upper()
        if not sid:
            raise ValueError("session_id cannot be empty.")
        if not uid:
            raise ValueError("user (employee ID) cannot be empty.")

        existing = self._sessions.get(sid)
        if existing is None:
            state = SessionState(session_id=sid, owner_user=uid)
            self._sessions[sid] = state
            return state, True

        if existing.owner_user != uid:
            raise SessionOwnershipError(
                f"Session '{sid}' belongs to employee {existing.owner_user}; "
                f"employee {uid} cannot take over an existing session."
            )
        return existing, False

    def get(self, session_id: str) -> SessionState | None:
        return self._sessions.get(str(session_id or "").strip())

    def append_message(self, session_id: str, message: dict[str, Any], *, max_messages: int | None = None) -> None:
        state = self._sessions[session_id]
        state.messages.append(message)
        limit = max_messages if max_messages is not None else self.max_history_messages
        if len(state.messages) > limit:
            state.messages = trim_history(state.messages, limit)

    def update_entities_from_text(self, session_id: str, text: str) -> None:
        state = self._sessions.get(session_id)
        if state is None or not text:
            return
        ent = state.entities
        if m := _ALERT_RE.findall(text):
            ent.last_alert_id = m[-1].upper()
        if m := _INCIDENT_RE.findall(text):
            ent.last_incident_id = m[-1].upper()
        if m := _APPROVAL_RE.findall(text):
            ent.last_approval_id = m[-1].upper()
        if m := _DEPLOY_RE.findall(text):
            ent.last_deployment_id = m[-1].lower()

    def update_entities_from_tool(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        result_data: Any,
        *,
        is_error: bool = False,
    ) -> None:
        """Track operational entity IDs and services from successful tool calls."""
        if is_error:
            return
        state = self._sessions.get(session_id)
        if state is None:
            return
        ent = state.entities

        if isinstance(result_data, dict):
            if tool_name in ("get_alert",):
                if result_data.get("alert_id"):
                    ent.last_alert_id = str(result_data["alert_id"]).upper()
                if result_data.get("service"):
                    ent.last_affected_service = str(result_data["service"]).lower()
                linked = result_data.get("incidents") or []
                if linked and linked[0].get("incident_id"):
                    ent.last_incident_id = str(linked[0]["incident_id"]).upper()

            elif tool_name in ("open_incident", "update_incident", "add_incident_note", "get_incident"):
                if result_data.get("incident_id"):
                    ent.last_incident_id = str(result_data["incident_id"]).upper()
                if result_data.get("alert_id"):
                    ent.last_alert_id = str(result_data["alert_id"]).upper()
                if result_data.get("service") and not ent.last_affected_service:
                    ent.last_affected_service = str(result_data["service"]).lower()

            elif tool_name == "get_deployment":
                if result_data.get("deploy_id"):
                    ent.last_deployment_id = str(result_data["deploy_id"]).lower()
                if result_data.get("service"):
                    ent.last_root_cause_service = str(result_data["service"]).lower()

            elif tool_name in ("request_approval", "get_approval"):
                if result_data.get("approval_id"):
                    ent.last_approval_id = str(result_data["approval_id"]).upper()
                if result_data.get("deploy_id"):
                    ent.last_deployment_id = str(result_data["deploy_id"]).lower()
                if result_data.get("service"):
                    ent.last_root_cause_service = str(result_data["service"]).lower()

            elif tool_name == "rollback_deployment":
                if result_data.get("deploy_id"):
                    ent.last_deployment_id = str(result_data["deploy_id"]).lower()
                if result_data.get("service"):
                    ent.last_root_cause_service = str(result_data["service"]).lower()

            elif tool_name in ("restart_service", "scale_service"):
                if result_data.get("service"):
                    ent.last_root_cause_service = str(result_data["service"]).lower()

        elif isinstance(result_data, list) and tool_name == "list_deployments":
            if arguments.get("service"):
                ent.last_root_cause_service = str(arguments["service"]).lower()

    def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(str(session_id).strip(), None)
