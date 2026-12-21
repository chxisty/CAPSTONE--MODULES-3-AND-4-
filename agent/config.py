"""Environment-based configuration for the Incident Response Agent."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env", override=False)

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_MAX_STEPS = 20
DEFAULT_MAX_LOG_CHARS = 12_000
DEFAULT_MAX_HISTORY_MESSAGES = 40
DEFAULT_MAX_TRACE_PAYLOAD_CHARS = 4_000
DEFAULT_LOG_LEVEL = "INFO"


@dataclass(frozen=True)
class Settings:
    gemini_api_key: str
    gemini_model: str
    max_steps: int = DEFAULT_MAX_STEPS
    max_log_chars: int = DEFAULT_MAX_LOG_CHARS
    max_history_messages: int = DEFAULT_MAX_HISTORY_MESSAGES
    max_trace_payload_chars: int = DEFAULT_MAX_TRACE_PAYLOAD_CHARS
    log_level: str = DEFAULT_LOG_LEVEL
    traces_dir: Path = PROJECT_ROOT / "traces"
    project_root: Path = PROJECT_ROOT


def _resolve_traces_dir() -> Path:
    raw = os.environ.get("AGENT_TRACES_DIR", "").strip()
    if not raw:
        return PROJECT_ROOT / "traces"
    p = Path(raw)
    return p if p.is_absolute() else PROJECT_ROOT / p


def load_settings(*, require_api_key: bool = True) -> Settings:
    """Load runtime settings from environment variables / `.env`.

    Raises RuntimeError if `require_api_key` is True and `GEMINI_API_KEY` is missing.
    """
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_MODEL
    if require_api_key and not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Add your key to `.env` or set the GEMINI_API_KEY environment variable."
        )
    return Settings(
        gemini_api_key=api_key,
        gemini_model=model,
        max_steps=int(os.environ.get("AGENT_MAX_STEPS", DEFAULT_MAX_STEPS)),
        max_log_chars=int(os.environ.get("AGENT_MAX_LOG_CHARS", DEFAULT_MAX_LOG_CHARS)),
        max_history_messages=int(os.environ.get("AGENT_MAX_HISTORY_MESSAGES", DEFAULT_MAX_HISTORY_MESSAGES)),
        max_trace_payload_chars=int(os.environ.get("AGENT_MAX_TRACE_PAYLOAD_CHARS", DEFAULT_MAX_TRACE_PAYLOAD_CHARS)),
        log_level=os.environ.get("AGENT_LOG_LEVEL", DEFAULT_LOG_LEVEL).strip().upper() or DEFAULT_LOG_LEVEL,
        traces_dir=_resolve_traces_dir(),
    )
