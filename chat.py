#!/usr/bin/env python3
"""Terminal chat interface for the Veldra Incident Response Agent.

Usage:
    python chat.py --user E1071
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
import uuid

from agent.config import load_settings
from agent.core import respond
from agent.tracing import safe_session_filename, scrub_secrets

EXIT_COMMANDS = {"exit", "quit", ":q", "q"}


def generate_session_id(user: str) -> str:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = uuid.uuid4().hex[:6]
    return f"chat-{user.strip().upper()}-{stamp}-{suffix}"


def run_chat(user: str, *, session_id: str | None = None, responder=respond) -> int:
    """Run the interactive multi-turn terminal chat loop."""
    employee_id = str(user or "").strip().upper()
    if not employee_id:
        print("Error: --user EMPLOYEE_ID is required and cannot be empty.", file=sys.stderr)
        return 2

    settings = load_settings(require_api_key=False)
    sid = session_id or generate_session_id(employee_id)
    trace_file = settings.traces_dir / safe_session_filename(sid)

    print("Veldra Incident Response Agent (terminal chat)")
    print(f"Employee : {employee_id}")
    print(f"Session  : {sid}")
    print(f"Model    : {settings.gemini_model}")
    print("Type 'exit' or 'quit' (or press Ctrl+C) to end the session.\n")

    if not settings.gemini_api_key:
        print(
            "Warning: GEMINI_API_KEY is not set in `.env`. Messages will return a configuration error "
            "until a valid key is added.\n"
        )

    while True:
        try:
            text = input(f"{employee_id}> ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting chat session.")
            break

        if not text:
            continue
        if text.lower() in EXIT_COMMANDS:
            print("Exiting chat session.")
            break

        try:
            reply = responder(sid, employee_id, text)
            print(f"\nAgent>\n{scrub_secrets(reply)}\n")
        except KeyboardInterrupt:
            print("\nTurn interrupted. Exiting chat session.")
            break
        except Exception as exc:
            safe_err = scrub_secrets(str(exc), (settings.gemini_api_key,))
            print(f"\nError: {safe_err}\n", file=sys.stderr)

    print(f"Trace saved to: {trace_file}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chat with the Veldra Incident Response Agent.")
    parser.add_argument("--user", required=True, help="Authenticated employee ID (e.g., E1071).")
    parser.add_argument("--session", default=None, help="Optional custom session ID.")
    args = parser.parse_args(argv)
    return run_chat(args.user, session_id=args.session)


if __name__ == "__main__":
    raise SystemExit(main())
