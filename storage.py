from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import psycopg2


DEFAULT_DB_PATH = Path("scans.db")


def get_db_backend() -> str:
    db_url = os.getenv("DATABASE_URL", "").strip()
    if db_url.startswith("postgres"):
        return "postgres"
    return "sqlite"


def _get_postgres_connection():
    db_url = os.getenv("DATABASE_URL", "").strip()
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is not set for PostgreSQL backend.")
    return psycopg2.connect(db_url)


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    backend = get_db_backend()
    if backend == "postgres":
        with _get_postgres_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id SERIAL PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        source_name TEXT NOT NULL,
                        sender TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        risk_level TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        is_phishing INTEGER NOT NULL,
                        findings_json TEXT NOT NULL
                    )
                    """
                )
            conn.commit()
        return

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                source_name TEXT NOT NULL,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                verdict TEXT NOT NULL,
                is_phishing INTEGER NOT NULL,
                findings_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan(source_name: str, result: dict, db_path: Path = DEFAULT_DB_PATH) -> int:
    init_db(db_path)

    timestamp_utc = datetime.now(timezone.utc).isoformat()
    findings_json = json.dumps(result.get("findings", []), ensure_ascii=False)
    sender = result.get("sender", "Unknown")
    subject = result.get("subject", "(No subject)")
    risk_score = int(result.get("risk_score", 0))
    risk_level = result.get("risk_level", "LOW")
    verdict = result.get("verdict", "LIKELY SAFE / LOW RISK")
    is_phishing = 1 if result.get("is_phishing") else 0

    if get_db_backend() == "postgres":
        with _get_postgres_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO scan_history (
                        timestamp_utc,
                        source_name,
                        sender,
                        subject,
                        risk_score,
                        risk_level,
                        verdict,
                        is_phishing,
                        findings_json
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        timestamp_utc,
                        source_name,
                        sender,
                        subject,
                        risk_score,
                        risk_level,
                        verdict,
                        is_phishing,
                        findings_json,
                    ),
                )
                inserted_id = cur.fetchone()[0]
            conn.commit()
        return int(inserted_id)

    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                timestamp_utc,
                source_name,
                sender,
                subject,
                risk_score,
                risk_level,
                verdict,
                is_phishing,
                findings_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp_utc,
                source_name,
                sender,
                subject,
                risk_score,
                risk_level,
                verdict,
                is_phishing,
                findings_json,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def list_scans(limit: int = 20, db_path: Path = DEFAULT_DB_PATH) -> list[dict]:
    init_db(db_path)

    if get_db_backend() == "postgres":
        with _get_postgres_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        id,
                        timestamp_utc,
                        source_name,
                        sender,
                        subject,
                        risk_score,
                        risk_level,
                        verdict,
                        is_phishing,
                        findings_json
                    FROM scan_history
                    ORDER BY id DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
                rows = cur.fetchall()

        records: list[dict] = []
        for row in rows:
            (
                scan_id,
                timestamp_utc,
                source_name,
                sender,
                subject,
                risk_score,
                risk_level,
                verdict,
                is_phishing,
                findings_json,
            ) = row
            try:
                findings = json.loads(findings_json)
            except json.JSONDecodeError:
                findings = []

            records.append(
                {
                    "id": scan_id,
                    "timestamp_utc": timestamp_utc,
                    "source_name": source_name,
                    "sender": sender,
                    "subject": subject,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "verdict": verdict,
                    "is_phishing": bool(is_phishing),
                    "findings": findings,
                }
            )
        return records

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT
                id,
                timestamp_utc,
                source_name,
                sender,
                subject,
                risk_score,
                risk_level,
                verdict,
                is_phishing,
                findings_json
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    records = []
    for row in rows:
        try:
            findings = json.loads(row["findings_json"])
        except json.JSONDecodeError:
            findings = []

        records.append(
            {
                "id": row["id"],
                "timestamp_utc": row["timestamp_utc"],
                "source_name": row["source_name"],
                "sender": row["sender"],
                "subject": row["subject"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "verdict": row["verdict"],
                "is_phishing": bool(row["is_phishing"]),
                "findings": findings,
            }
        )
    return records