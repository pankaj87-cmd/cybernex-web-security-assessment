"""SQLite persistence for imported or manually assessed reports."""

import json
import sqlite3
from datetime import datetime, timezone


def connect(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize(database_path: str) -> None:
    with connect(database_path) as connection:
        connection.execute("""CREATE TABLE IF NOT EXISTS assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            assessment_name TEXT NOT NULL,
            target_url TEXT NOT NULL,
            source TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            score INTEGER NOT NULL,
            findings_json TEXT NOT NULL
        )""")


def save_assessment(database_path: str, assessment_name: str, target_url: str,
                    source: str, risk_level: str, score: int, findings: list) -> int:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect(database_path) as connection:
        cursor = connection.execute(
            "INSERT INTO assessments (created_at, assessment_name, target_url, source, risk_level, score, findings_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (created_at, assessment_name[:120], target_url, source, risk_level, score,
             json.dumps(findings, ensure_ascii=True)),
        )
        return int(cursor.lastrowid)


def get_assessment(database_path: str, assessment_id: int):
    with connect(database_path) as connection:
        row = connection.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
    return dict(row) if row else None


def list_assessments(database_path: str, limit: int = 20) -> list:
    with connect(database_path) as connection:
        rows = connection.execute(
            "SELECT id, created_at, assessment_name, target_url, source, risk_level, score, findings_json FROM assessments ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]
