from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

import psycopg2
import redis

logger = logging.getLogger("phishing-app.storage")

CACHE_KEY_PREFIX = "phishing:scans:limit:"
CACHE_TTL_SECONDS = int(os.getenv("REDIS_TTL_SECONDS", "60"))


def _get_postgres_connection():
    """Establishes and returns a connection to the PostgreSQL database."""
    db_url = os.getenv("DATABASE_URL", "").strip()
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is not set for PostgreSQL backend.")
    return psycopg2.connect(db_url)


def _get_redis_client() -> redis.Redis | None:
    """Returns a Redis client if configured, or None to fall back to PostgreSQL."""
    redis_url = os.getenv("REDIS_URL", "").strip()
    redis_host = os.getenv("REDIS_HOST", "").strip()
    redis_port = int(os.getenv("REDIS_PORT", "6379"))

    if not redis_url and not redis_host:
        return None

    try:
        if redis_url:
            client = redis.Redis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
        else:
            client = redis.Redis(
                host=redis_host,
                port=redis_port,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
        client.ping()
        return client
    except redis.RedisError as exc:
        logger.warning("Redis unavailable, falling back to PostgreSQL: %s", exc)
        return None


def _invalidate_scans_cache() -> None:
    """Deletes cached scan list entries after a new scan is saved."""
    client = _get_redis_client()
    if not client:
        return

    try:
        keys = list(client.scan_iter(match=f"{CACHE_KEY_PREFIX}*"))
        if keys:
            client.delete(*keys)
            logger.info("Invalidated %d Redis cache key(s).", len(keys))
    except redis.RedisError as exc:
        logger.warning("Failed to invalidate Redis cache: %s", exc)


def init_db() -> None:
    """Initializes the PostgreSQL database by creating the scan_history table if it does not exist."""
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
    """Saves the scan result to the PostgreSQL database, invalidates cache, and returns the ID."""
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

    _invalidate_scans_cache()
    return int(inserted_id)


def list_scans(limit: int = 20) -> list[dict]:
    """Retrieves recent scan records using Redis cache-aside with PostgreSQL fallback."""
    cache_key = f"{CACHE_KEY_PREFIX}{limit}"
    client = _get_redis_client()

    if client:
        try:
            cached = client.get(cache_key)
            if cached is not None:
                logger.info("Cache HIT for key '%s'", cache_key)
                return json.loads(cached)
            logger.info("Cache MISS for key '%s'", cache_key)
        except (redis.RedisError, json.JSONDecodeError) as exc:
            logger.warning("Redis read failed for '%s': %s", cache_key, exc)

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

    if client:
        try:
            client.setex(cache_key, CACHE_TTL_SECONDS, json.dumps(records, ensure_ascii=False))
        except redis.RedisError as exc:
            logger.warning("Redis write failed for '%s': %s", cache_key, exc)

    return records