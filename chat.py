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

from rich.console import Console
from rich.markdown import Markdown
from rich.padding import Padding
from rich.rule import Rule
from rich.theme import Theme

from agent.config import load_settings
from agent.core import respond
from agent.tracing import safe_session_filename, scrub_secrets

EXIT_COMMANDS = {"exit", "quit", ":q", "q"}

# Restrained incident-response colour palette for Rich Markdown rendering.
INCIDENT_THEME = Theme(
    {
        "agent.label": "bold cyan",
        "agent.rule": "dim cyan",
        "agent.empty": "italic dim",
        "app.title": "bold bright_white",
        "app.meta_key": "dim cyan",
        "app.warning": "bold yellow",
        "app.error": "bold red",
        "markdown.h1": "bold bright_cyan",
        "markdown.h1.border": "dim cyan",
        "markdown.h2": "bold cyan",
        "markdown.h3": "bold bright_white",
        "markdown.h4": "bold white",
        "markdown.strong": "bold bright_white",
        "markdown.em": "italic",
        "markdown.emph": "italic",
        "markdown.code": "bold yellow on grey15",
        "markdown.code_block": "bright_white on grey11",
        "markdown.block_quote": "italic bright_black",
        "markdown.item.bullet": "cyan",
        "markdown.item.number": "bold cyan",
        "markdown.table.header": "bold cyan",
        "markdown.table.border": "dim cyan",
        "markdown.hr": "dim",
        "markdown.link": "underline cyan",
        "markdown.link_url": "dim cyan",
    }
)


def create_console(*, stderr: bool = False) -> Console:
    """Create a Rich Console using the incident-response theme and current terminal width."""
    return Console(theme=INCIDENT_THEME, stderr=stderr, soft_wrap=False)


def render_agent_reply(
    console: Console,
    reply: str | None,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> None:
    """Scrub secrets and render the agent's Markdown reply cleanly in the terminal."""
    raw = "" if reply is None else str(reply)
    safe_reply = scrub_secrets(raw, extra_secrets).strip()

    console.print()
    console.print(Rule(title="[agent.label]Agent>[/agent.label]", align="left", style="agent.rule"))

    if not safe_reply:
        console.print(Padding("[agent.empty](no response returned)[/agent.empty]", (0, 0, 1, 2)))
        return

    try:
        rendered = Markdown(safe_reply, code_theme="monokai", inline_code_lexer=None)
        console.print(Padding(rendered, (1, 0, 1, 2)))
    except Exception:
        # Graceful fallback if malformed markup triggers any unexpected renderer error.
        console.print(Padding(safe_reply, (1, 0, 1, 2)), markup=False)


def generate_session_id(user: str) -> str:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = uuid.uuid4().hex[:6]
    return f"chat-{user.strip().upper()}-{stamp}-{suffix}"


def run_chat(
    user: str,
    *,
    session_id: str | None = None,
    responder=respond,
    console: Console | None = None,
) -> int:
    """Run the interactive multi-turn terminal chat loop."""
    employee_id = str(user or "").strip().upper()
    if not employee_id:
        err_console = create_console(stderr=True)
        err_console.print("[app.error]Error:[/app.error] --user EMPLOYEE_ID is required and cannot be empty.")
        return 2

    out = console if console is not None else create_console()
    err_out = console if console is not None else create_console(stderr=True)

    settings = load_settings(require_api_key=False)
    extra_secrets = (settings.gemini_api_key,) if settings.gemini_api_key else ()
    sid = session_id or generate_session_id(employee_id)
    trace_file = settings.traces_dir / safe_session_filename(sid)

    out.print("[app.title]Veldra Incident Response Agent[/app.title] [dim](terminal chat)[/dim]")
    out.print(f"[app.meta_key]Employee :[/app.meta_key] {employee_id}", markup=True)
    out.print(f"[app.meta_key]Session  :[/app.meta_key] {sid}", markup=True)
    out.print(f"[app.meta_key]Model    :[/app.meta_key] {settings.gemini_model}", markup=True)
    out.print("[dim]Type 'exit' or 'quit' (or press Ctrl+C) to end the session.[/dim]\n")

    if not settings.gemini_api_key:
        out.print(
            "[app.warning]Warning:[/app.warning] GEMINI_API_KEY is not set in `.env`. "
            "Messages will return a configuration error until a valid key is added.\n"
        )

    while True:
        try:
            text = input(f"{employee_id}> ").strip()
        except (KeyboardInterrupt, EOFError):
            out.print("\n[dim]Exiting chat session.[/dim]")
            break

        if not text:
            continue
        if text.lower() in EXIT_COMMANDS:
            out.print("[dim]Exiting chat session.[/dim]")
            break

        try:
            reply = responder(sid, employee_id, text)
            render_agent_reply(out, reply, extra_secrets=extra_secrets)
        except KeyboardInterrupt:
            out.print("\n[dim]Turn interrupted. Exiting chat session.[/dim]")
            break
        except Exception as exc:
            safe_err = scrub_secrets(str(exc), extra_secrets)
            err_out.print(f"\n[app.error]Error:[/app.error] {safe_err}\n", highlight=False)

    out.print(f"[dim]Trace saved to: {trace_file}[/dim]")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chat with the Veldra Incident Response Agent.")
    parser.add_argument("--user", required=True, help="Authenticated employee ID (e.g., E1071).")
    parser.add_argument("--session", default=None, help="Optional custom session ID.")
    args = parser.parse_args(argv)
    return run_chat(args.user, session_id=args.session)


if __name__ == "__main__":
    raise SystemExit(main())
