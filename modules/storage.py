"""Local SQLite + JSON storage and report generation.

Every check/scrape result can be stored locally; ``generate_report``
turns the stored history into a readable Markdown report. All data
stays on the device — nothing is uploaded anywhere.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from core.config import SETTINGS
from utils.output import export_json, export_markdown, utc_now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or SETTINGS.db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def save_result(kind: str, target: str, payload: dict[str, Any],
                db_path: Path | None = None) -> int:
    """Insert one result row; return its row id."""
    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            "INSERT INTO results (kind, target, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (kind, target, json.dumps(payload, ensure_ascii=False), utc_now_iso()),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def list_results(kind: str | None = None, limit: int = 50,
                 db_path: Path | None = None) -> list[dict[str, Any]]:
    """Return stored results, newest first."""
    conn = _connect(db_path)
    try:
        if kind:
            rows = conn.execute(
                "SELECT id, kind, target, payload, created_at FROM results "
                "WHERE kind = ? ORDER BY id DESC LIMIT ?",
                (kind, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, kind, target, payload, created_at FROM results "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    finally:
        conn.close()
    return [
        {
            "id": r[0], "kind": r[1], "target": r[2],
            "payload": json.loads(r[3]), "created_at": r[4],
        }
        for r in rows
    ]


def export_all_json(path: Path | None = None,
                    db_path: Path | None = None) -> Path:
    """Dump every stored result to a JSON file; return the path."""
    path = path or (SETTINGS.export_dir / "all_results.json")
    results = list_results(limit=1000, db_path=db_path)
    return export_json({"exported_at": utc_now_iso(), "results": results}, path)


def generate_report(path: Path | None = None,
                    db_path: Path | None = None) -> Path:
    """Build a Markdown report from the stored results."""
    path = path or (SETTINGS.export_dir / "report.md")
    results = list_results(limit=200, db_path=db_path)
    counts: dict[str, int] = {}
    for item in results:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    sections: dict[str, Any] = {
        "Summary": {
            "Total stored results": len(results),
            "By type": ", ".join(f"{k}: {v}" for k, v in counts.items()) or "none yet",
        },
        "Latest results": [
            f"#{item['id']} [{item['kind']}] {item['target']} — {item['created_at']}"
            for item in results[:30]
        ],
    }
    return export_markdown("NetDevBot-CLI Report", sections, path)
