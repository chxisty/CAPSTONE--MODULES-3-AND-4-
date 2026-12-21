#!/usr/bin/env python3
"""Official batch evaluation entry point for the Veldra Incident Response Agent.

Usage:
    python run_tasks.py <tasks.json> <results.json>

Follows the exact interface expected by `data/score.py`:
- Reads a JSON list of tasks (ignoring any extra fields beyond `id` and `messages`).
- Gives each task its own fresh session ID and clears session memory before running.
- Sends each message in order to `agent.core.respond(session_id, user, text)`.
- Never overrides VELDRA_DB, VELDRA_AUDIT_LOG, or VELDRA_NOW.
- Writes `[{"id": "<task_id>", "replies": ["...", ...]}, ...]` to `<results.json>`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from agent.core import reset_session, respond


def run_batch(tasks_path: Path, results_path: Path, *, responder=respond) -> list[dict]:
    """Execute all tasks in `tasks_path` and write results JSON to `results_path`."""
    tasks = json.loads(tasks_path.read_text(encoding="utf-8"))
    if not isinstance(tasks, list):
        raise ValueError(f"Expected a JSON list of tasks in {tasks_path}.")

    results: list[dict] = []
    for task in tasks:
        task_id = str(task["id"])
        messages = task.get("messages") or []
        session_id = f"task-{task_id}"
        # Guarantee zero memory leakage between independent tasks.
        reset_session(session_id)

        replies: list[str] = []
        for msg in messages:
            user = str(msg["user"])
            text = str(msg.get("text", ""))
            reply = responder(session_id, user, text)
            replies.append(str(reply if reply is not None else ""))

        results.append({"id": task_id, "replies": replies})

    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(
        json.dumps(results, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return results


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: python run_tasks.py <tasks> <results>", file=sys.stderr)
        return 2
    run_batch(Path(args[0]), Path(args[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
