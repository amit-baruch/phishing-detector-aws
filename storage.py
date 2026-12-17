from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import psycopg2


def _get_postgres_connection():
    '''Establishes and returns a connection to the PostgreSQL database'''

    db_url = os.getenv("DATABASE_URL", "").strip()
    # If DATABASE_URL is not set, raise an error to indicate that the PostgreSQL backend cannot be used.
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is not set for PostgreSQL backend.")
    return psycopg2.connect(db_url)


def init_db() -> None:
    '''Initializes the PostgreSQL database by creating the scan_history table if it does not exist.'''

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
                    findings_json TEXT NOT NULL
                )
                """
            )
        conn.commit()


def save_scan(source_name: str, result: dict) -> int:
    '''Saves the scan result to the PostgreSQL database and returns the inserted record ID.'''

    init_db()

    timestamp_utc = datetime.now(timezone.utc).isoformat()
    findings_json = json.dumps(result.get("findings", []), ensure_ascii=False)
    sender = result.get("sender", "Unknown")
    subject = result.get("subject", "(No subject)")
    risk_score = int(result.get("risk_score", 0))
    risk_level = result.get("risk_level", "LOW")
    verdict = result.get("verdict", "LIKELY SAFE / LOW RISK")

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
                    findings_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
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
                    findings_json,
                ),
            )
            inserted_id = cur.fetchone()[0]
        conn.commit()
    return int(inserted_id)


def list_scans(limit: int = 20) -> list[dict]:
    '''Retrieves the most recent scan records from the PostgreSQL database, limited by the specified number.'''

    init_db()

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
            findings_json,
        ) = row

        # if findings_json is not valid JSON, default to an empty list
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
                "findings": findings,
            }
        )
    return records