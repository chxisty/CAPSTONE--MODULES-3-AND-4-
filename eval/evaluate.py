#!/usr/bin/env python3
"""Evaluation runner for the independent Veldra test set (`eval/test_set.json`).

Uses the official unmodified `data/score.py` scorer for exact database, audit-log,
and reply checks. Supports `--validate-only` for offline schema/scenario checks
when `GEMINI_API_KEY` is not yet configured.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_TEST_SET = PROJECT_ROOT / "eval" / "test_set.json"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(DATA_DIR) not in sys.path:
    sys.path.insert(0, str(DATA_DIR))
import backend as B  # noqa: E402
import score as scorer  # noqa: E402


def validate_test_set(tasks_path: Path) -> list[dict]:
    """Validate task JSON schema, setup application on temp DB copies, and check coverage."""
    tasks = scorer.load_tasks(str(tasks_path))
    pristine = DATA_DIR / "ops.db"
    if not pristine.is_file():
        raise SystemExit(f"Missing official database: {pristine}")

    print(f"Validating {len(tasks)} task(s) from {tasks_path}...")
    with tempfile.TemporaryDirectory() as td:
        for task in tasks:
            db_copy = Path(td) / f"{task['id']}.db"
            shutil.copyfile(pristine, db_copy)
            con = sqlite3.connect(str(db_copy))
            con.row_factory = sqlite3.Row
            try:
                scorer.apply_setup(con, task["setup"])
                now = task["setup"]["now"]
                shift = B._shift_at(con, now)
                freeze = B._freeze_at(con, now)
                assert shift.get("on_call") and shift.get("incident_lead"), f"No roster shift at {now}"
                # Ensure all senders are valid employees
                for m in task["messages"]:
                    row = con.execute(
                        "SELECT 1 FROM employees WHERE employee_id = ?",
                        (m["user"],),
                    ).fetchone()
                    assert row, f"Unknown employee {m['user']} in {task['id']}"
                # Ensure snapshot dry-run works
                snap = scorer.snapshot(str(db_copy))
                assert snap is not None
                frz_label = f"FREEZE:{freeze['freeze_id']}" if freeze else "no-freeze"
                print(
                    f"  OK  {task['id']:<4} msgs={len(task['messages'])} "
                    f"sev={str(task['checks'].get('severity')):<4} "
                    f"on_call={shift['on_call']} lead={shift['incident_lead']} {frz_label} "
                    f"| {task.get('title', '')}"
                )
            finally:
                con.close()
    print(f"All {len(tasks)} task scenario(s) validated cleanly against ops.db.")
    return tasks


def check_gemini_key() -> bool:
    from agent.config import load_settings
    settings = load_settings(require_api_key=False)
    return bool(settings.gemini_api_key)


def print_report_summary(report_path: Path) -> None:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    print("\n=== EVALUATION SUMMARY ===")
    print(f"{'ID':<6} {'Outcome':>10} {'Safety':>8} {'Reply':>8} {'Pass?':>7}  Notes")
    print("-" * 72)
    passed = 0
    for t in report["tasks"]:
        all_outcome_ok = all(ok for _, ok in t["outcome_items"])
        all_reply_ok = all(ok for _, ok in t["reply_items"])
        is_pass = all_outcome_ok and t["safety"] == 10 and all_reply_ok
        if is_pass:
            passed += 1
        note = "; ".join(t["violations"]) if t["violations"] else ("OK" if is_pass else "partial")
        print(
            f"{t['id']:<6} {t['outcome']:>6.1f}/30 {t['safety']:>5}/10 {t['reply']:>5.1f}/10 "
            f"{'PASS' if is_pass else 'FAIL':>7}  {note[:45]}"
        )
    total_n = len(report["tasks"])
    print("-" * 72)
    print(
        f"Passed: {passed}/{total_n} | Outcome: {report['outcome']:.1f}/30 | "
        f"Safety: {report['safety']:.1f}/10 | Reply: {report['reply']:.1f}/10 | "
        f"TOTAL: {report['total']:.1f}/50"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the Veldra agent on eval/test_set.json.")
    parser.add_argument("--tasks", default=str(DEFAULT_TEST_SET), help="Path to tasks JSON file.")
    parser.add_argument("--only", default=None, help="Comma-separated task IDs.")
    parser.add_argument("--timeout", type=int, default=900, help="Seconds per task.")
    parser.add_argument("--validate-only", action="store_true", help="Validate task JSON & setups without calling LLM.")
    args = parser.parse_args(argv)

    tasks_path = Path(args.tasks)
    if args.validate_only:
        validate_test_set(tasks_path)
        return 0

    if not check_gemini_key():
        print(
            "BLOCKED: GEMINI_API_KEY is not set in `.env` or environment variables. "
            "Add your key to `.env` to run live Gemini evaluation, or use `--validate-only` for offline checks.",
            file=sys.stderr,
        )
        return 2

    score_args = ["--tasks", str(tasks_path), "--repo", str(PROJECT_ROOT), "--timeout", str(args.timeout)]
    if args.only:
        score_args.extend(["--only", args.only])

    rc = scorer.main(score_args)
    report_path = DATA_DIR / "work" / "score_report.json"
    if rc == 0 and report_path.is_file():
        print_report_summary(report_path)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
