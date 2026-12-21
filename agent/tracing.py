"""Structured JSONL tracing with secret scrubbing, payload truncation, and fail-safe writes."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from agent.config import DEFAULT_MAX_TRACE_PAYLOAD_CHARS, PROJECT_ROOT
from agent.safety import SafetyDecision

logger = logging.getLogger(__name__)

_SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)([A-Za-z0-9\-_]{8,})"),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-_\.=]{8,})"),
]


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def safe_session_filename(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(session_id or "unknown")).strip("._")
    return f"{cleaned or 'session'}.jsonl"


def scrub_secrets(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact API keys and credential patterns from trace payloads."""
    if isinstance(value, str):
        text = value
        for secret in extra_secrets:
            if secret and len(secret) >= 4 and secret in text:
                text = text.replace(secret, "[REDACTED]")
        env_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if env_key and env_key in text:
            text = text.replace(env_key, "[REDACTED]")
        text = _SECRET_PATTERNS[0].sub("[REDACTED_API_KEY]", text)
        text = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", text)
        text = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", text)
        return text
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if any(tok in key_str.lower() for tok in ("api_key", "secret", "password", "token")):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = scrub_secrets(v, extra_secrets)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub_secrets(item, extra_secrets) for item in value]
    return value


def truncate_payload(value: Any, max_chars: int = DEFAULT_MAX_TRACE_PAYLOAD_CHARS) -> Any:
    """Bound payload size stored in JSONL traces while keeping valid JSON structure."""
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value
        return value[:max_chars] + f"... [truncated {len(value) - max_chars} chars]"
    try:
        serialized = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return truncate_payload(str(value), max_chars)
    if len(serialized) <= max_chars:
        return value
    if isinstance(value, dict):
        return {
            "_truncated": True,
            "original_chars": len(serialized),
            "preview": serialized[:max_chars] + "...",
        }
    if isinstance(value, list):
        return {
            "_truncated": True,
            "item_count": len(value),
            "original_chars": len(serialized),
            "preview": serialized[:max_chars] + "...",
        }
    return serialized[:max_chars] + "..."


class SessionTracer:
    """Writes one valid JSONL trace file per session under `traces/`."""

    def __init__(
        self,
        session_id: str,
        user: str,
        *,
        traces_dir: Path | None = None,
        max_payload_chars: int = DEFAULT_MAX_TRACE_PAYLOAD_CHARS,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        self.session_id = str(session_id)
        self.user = str(user).upper()
        self.traces_dir = Path(traces_dir) if traces_dir is not None else (PROJECT_ROOT / "traces")
        self.path = self.traces_dir / safe_session_filename(self.session_id)
        self.max_payload_chars = max_payload_chars
        self._extra_secrets = tuple(s for s in extra_secrets if s)

    def record(
        self,
        event_type: str,
        data: dict[str, Any] | None = None,
        *,
        duration_ms: float | None = None,
    ) -> bool:
        """Append one structured JSONL event. Never raises if trace writing fails."""
        record: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "session_id": self.session_id,
            "user": self.user,
            "event": event_type,
        }
        if duration_ms is not None:
            record["duration_ms"] = round(float(duration_ms), 2)
        if data:
            scrubbed = scrub_secrets(data, self._extra_secrets)
            record["data"] = truncate_payload(scrubbed, self.max_payload_chars)

        try:
            self.traces_dir.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record, ensure_ascii=False, default=str)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            return True
        except Exception as exc:
            logger.warning("Failed to write trace event %r to %s: %s", event_type, self.path, exc)
            return False

    def as_decision_logger(self):
        """Return a callback compatible with `agent.safety.DecisionLogger`."""

        def _log(decision: SafetyDecision) -> None:
            self.record(
                "safety_decision",
                {
                    "tool": decision.tool_name,
                    "allowed": decision.allowed,
                    "rule": decision.rule,
                    "reason": decision.reason,
                    "details": decision.details,
                },
            )
            if decision.rule in ("approval_required", "production_change_allowed", "change_freeze_blocked"):
                self.record(
                    "approval_check",
                    {
                        "tool": decision.tool_name,
                        "passed": decision.allowed,
                        "rule": decision.rule,
                        "reason": decision.reason,
                    },
                )

        return _log
