"""Gemini LLM wrapper using the official `google-genai` SDK, plus a stub for offline tests."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from agent.config import load_settings
from agent.mcp_client import ToolSpec


class LLMError(RuntimeError):
    """Raised when the LLM call fails after retries (never contains API keys)."""


@dataclass(frozen=True)
class ToolCall:
    """Normalized function call requested by the model."""

    name: str
    arguments: dict[str, Any]
    call_id: str | None = None
    parse_error: str | None = None


@dataclass
class LLMResponse:
    """Normalized response returned by an LLM backend."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_parts: list[Any] | None = None
    finish_reason: str | None = None


class LLMClient(Protocol):
    """Interface shared by GeminiLLM and offline StubLLM."""

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        system_instruction: str,
    ) -> LLMResponse: ...


def _scrub_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


MAX_RETRY_DELAY_SECONDS = 120.0

_DAILY_QUOTA_RE = re.compile(
    r"(?:GenerateRequestsPerDay|PerDayPerProject|requests\s+per\s+day|daily\s+quota)",
    re.I,
)
_RETRY_HMS_RE = re.compile(
    r"retry\s+in\s+(?:(\d+)h)?(?:(\d+)m)?(\d+(?:\.\d+)?)s",
    re.I,
)
_RETRY_FIELD_RE = re.compile(
    r"retry\s*delay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)s",
    re.I,
)


def parse_retry_delay_seconds(error_text: str) -> float | None:
    """Extract a server-supplied retry delay (in seconds) from a Gemini error string."""
    if not error_text:
        return None
    if m := _RETRY_FIELD_RE.search(error_text):
        return float(m.group(1))
    if m := _RETRY_HMS_RE.search(error_text):
        hours = float(m.group(1) or 0)
        minutes = float(m.group(2) or 0)
        seconds = float(m.group(3) or 0)
        return hours * 3600.0 + minutes * 60.0 + seconds
    return None


def is_daily_quota_exhausted(error_text: str) -> bool:
    """Return True if a Gemini 429 error indicates daily (non-transient) quota exhaustion."""
    return bool(error_text and _DAILY_QUOTA_RE.search(error_text))


def clean_json_schema(schema: Any) -> Any:
    """Remove redundant JSON Schema metadata (`title`) without deleting a parameter named `title`."""
    if isinstance(schema, list):
        return [clean_json_schema(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    cleaned: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "title" and isinstance(value, str):
            continue
        if key == "properties" and isinstance(value, dict):
            # Preserve every parameter name verbatim (e.g., open_incident's `title` parameter).
            cleaned[key] = {prop_name: clean_json_schema(prop_schema) for prop_name, prop_schema in value.items()}
            continue
        cleaned[key] = clean_json_schema(value)
    return cleaned


def mcp_tools_to_gemini_declarations(tools: list[ToolSpec]) -> list[types.FunctionDeclaration]:
    """Dynamically convert discovered MCP ToolSpecs into Gemini FunctionDeclarations."""
    declarations: list[types.FunctionDeclaration] = []
    for tool in tools:
        schema = clean_json_schema(tool.input_schema or {"type": "object", "properties": {}})
        declarations.append(
            types.FunctionDeclaration(
                name=tool.name,
                description=tool.description,
                parameters_json_schema=schema,
            )
        )
    return declarations


def _to_gemini_contents(messages: list[dict[str, Any]]) -> list[types.Content]:
    """Convert neutral conversation messages into google-genai Content objects."""
    contents: list[types.Content] = []
    for msg in messages:
        role = msg["role"]
        # Preserve raw Gemini parts (e.g., thought signatures on Gemini 2.5+) when present.
        if msg.get("raw_parts") is not None:
            contents.append(types.Content(role=role, parts=msg["raw_parts"]))
            continue

        parts: list[types.Part] = []
        for item in msg.get("parts", []):
            kind = item.get("type")
            if kind == "text":
                parts.append(types.Part.from_text(text=item["text"]))
            elif kind == "function_call":
                parts.append(
                    types.Part.from_function_call(
                        name=item["name"],
                        args=item.get("args") or {},
                    )
                )
            elif kind == "function_response":
                response_payload = item.get("response")
                if not isinstance(response_payload, dict):
                    response_payload = {"result": response_payload}
                parts.append(
                    types.Part.from_function_response(
                        name=item["name"],
                        response=response_payload,
                    )
                )
        if parts:
            contents.append(types.Content(role=role, parts=parts))
    return contents


def parse_function_call_args(raw_args: Any) -> tuple[dict[str, Any], str | None]:
    """Validate and normalize function-call arguments into a dict."""
    if raw_args is None:
        return {}, None
    if isinstance(raw_args, dict):
        return dict(raw_args), None
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError as exc:
            return {}, f"Malformed JSON tool arguments: {exc}"
        if not isinstance(parsed, dict):
            return {}, f"Tool arguments must be a JSON object, got {type(parsed).__name__}."
        return parsed, None
    return {}, f"Unsupported tool arguments type: {type(raw_args).__name__}."


def parse_gemini_response(response: Any) -> LLMResponse:
    """Parse a google-genai GenerateContentResponse into a normalized LLMResponse."""
    candidates = getattr(response, "candidates", None) or []
    if not candidates:
        return LLMResponse(text="", tool_calls=[], raw_parts=None, finish_reason="NO_CANDIDATES")

    candidate = candidates[0]
    finish_reason = str(getattr(candidate, "finish_reason", "") or "")
    content = getattr(candidate, "content", None)
    raw_parts = list(getattr(content, "parts", None) or []) if content else []

    text_chunks: list[str] = []
    tool_calls: list[ToolCall] = []

    for part in raw_parts:
        fc = getattr(part, "function_call", None)
        if fc is not None:
            name = getattr(fc, "name", "") or ""
            args, err = parse_function_call_args(getattr(fc, "args", None))
            tool_calls.append(
                ToolCall(
                    name=name,
                    arguments=args,
                    call_id=getattr(fc, "id", None),
                    parse_error=err,
                )
            )
            continue
        # Skip internal thought parts when collecting user-visible text.
        if getattr(part, "thought", False):
            continue
        text = getattr(part, "text", None)
        if text:
            text_chunks.append(text)

    return LLMResponse(
        text="".join(text_chunks).strip(),
        tool_calls=tool_calls,
        raw_parts=raw_parts or None,
        finish_reason=finish_reason or None,
    )


class GeminiLLM:
    """Production Gemini client backed by the official `google-genai` SDK."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        timeout_seconds: float = 60.0,
        max_retries: int = 5,
        retry_base_seconds: float = 4.0,
    ) -> None:
        if api_key is None or model is None:
            settings = load_settings(require_api_key=(api_key is None))
            api_key = api_key if api_key is not None else settings.gemini_api_key
            model = model if model is not None else settings.gemini_model
        if not api_key or not api_key.strip():
            raise LLMError(
                "GEMINI_API_KEY is not set. Add your key to `.env` or set the GEMINI_API_KEY environment variable."
            )
        self._api_key = api_key.strip()
        self.model = model.strip()
        self.temperature = temperature
        self.max_retries = max_retries
        self.retry_base_seconds = retry_base_seconds
        http_opts = types.HttpOptions(timeout=int(timeout_seconds * 1000))
        self._client = genai.Client(api_key=self._api_key, http_options=http_opts)

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        system_instruction: str,
    ) -> LLMResponse:
        declarations = mcp_tools_to_gemini_declarations(tools)
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=self.temperature,
            tools=[types.Tool(function_declarations=declarations)] if declarations else None,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        contents = _to_gemini_contents(messages)

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                raw = self._client.models.generate_content(
                    model=self.model,
                    contents=contents,
                    config=config,
                )
                return parse_gemini_response(raw)
            except genai_errors.ClientError as exc:
                last_err = exc
                status = getattr(exc, "code", None)
                if status == 429:
                    raw_msg = str(exc)
                    safe_msg = _scrub_secret(raw_msg, self._api_key)
                    delay_s = parse_retry_delay_seconds(raw_msg)
                    if is_daily_quota_exhausted(raw_msg):
                        wait_hint = f" (~{int(round(delay_s))}s)" if delay_s is not None else ""
                        raise LLMError(
                            f"Gemini daily free-tier quota exhausted for model '{self.model}'{wait_hint}. "
                            "Wait for the daily quota reset, switch GEMINI_MODEL, or use another API key. "
                            f"Details: {safe_msg}"
                        ) from None
                    if delay_s is not None and delay_s > MAX_RETRY_DELAY_SECONDS:
                        raise LLMError(
                            f"Gemini rate limit requested a long retry delay ({int(round(delay_s))}s > "
                            f"{int(MAX_RETRY_DELAY_SECONDS)}s) for model '{self.model}'. Failing fast instead of "
                            f"sleeping. Details: {safe_msg}"
                        ) from None
                    if attempt < self.max_retries:
                        if delay_s is not None:
                            sleep_s = min(max(delay_s + 2.0, 2.0), 75.0)
                        else:
                            sleep_s = min(self.retry_base_seconds * (2 ** attempt), 65.0)
                        time.sleep(sleep_s)
                        continue
                msg = _scrub_secret(str(exc), self._api_key)
                raise LLMError(f"Gemini API client error (status {status}): {msg}") from None
            except genai_errors.ServerError as exc:
                last_err = exc
                if attempt < self.max_retries:
                    time.sleep(self.retry_base_seconds * (2 ** attempt))
                    continue
                msg = _scrub_secret(str(exc), self._api_key)
                raise LLMError(f"Gemini API server error: {msg}") from None
            except Exception as exc:
                last_err = exc
                msg = _scrub_secret(str(exc), self._api_key)
                if attempt < self.max_retries and "timeout" in msg.lower():
                    time.sleep(self.retry_base_seconds * (2 ** attempt))
                    continue
                raise LLMError(f"Gemini request failed: {msg}") from None

        msg = _scrub_secret(str(last_err), self._api_key)
        raise LLMError(f"Gemini request failed after retries: {msg}")


class StubLLM:
    """Deterministic mock LLM for testing MCP communication and the reasoning loop offline."""

    def __init__(
        self,
        responses: list[LLMResponse] | Callable[[list[dict[str, Any]], list[ToolSpec], str], LLMResponse],
    ) -> None:
        self._queue = list(responses) if isinstance(responses, list) else None
        self._callback = None if isinstance(responses, list) else responses
        self.calls: list[dict[str, Any]] = []

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        system_instruction: str,
    ) -> LLMResponse:
        # Snapshot call details for test assertions.
        self.calls.append(
            {
                "messages": json.loads(json.dumps(messages, default=str)),
                "tool_names": [t.name for t in tools],
                "system_instruction": system_instruction,
            }
        )
        if self._callback is not None:
            return self._callback(messages, tools, system_instruction)
        if not self._queue:
            return LLMResponse(text="(stub exhausted)")
        return self._queue.pop(0)
