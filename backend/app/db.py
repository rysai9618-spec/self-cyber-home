from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS_PREV_HASH = "0" * 64
VALID_SURFACES = {"search", "browse", "view", "ai", "system"}
VALID_SEVERITIES = {"low", "medium", "high"}
VALID_ACTIONS = {"allow", "warn", "redact", "block"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def get_db_path() -> Path:
    override = os.getenv("CYBER_HOME_DB_PATH")
    if override:
        return Path(override).resolve()
    return (Path(__file__).resolve().parent.parent / "data" / "cyber_home.db").resolve()


@contextmanager
def get_conn(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    target = db_path or get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def hash_payload(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_entry_hash(
    timestamp: str,
    event_type: str,
    actor: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    material = f"{timestamp}|{event_type}|{actor}|{payload_hash}|{prev_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_audit_log(
    conn: sqlite3.Connection,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row["entry_hash"] if row else GENESIS_PREV_HASH
    ts = utc_now_iso()
    p_hash = hash_payload(payload)
    e_hash = compute_entry_hash(
        timestamp=ts,
        event_type=event_type,
        actor=actor,
        payload_hash=p_hash,
        prev_hash=prev_hash,
    )
    cur = conn.execute(
        """
        INSERT INTO audit_logs (timestamp, event_type, actor, payload_hash, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (ts, event_type, actor, p_hash, prev_hash, e_hash),
    )
    return {
        "id": cur.lastrowid,
        "timestamp": ts,
        "event_type": event_type,
        "actor": actor,
        "payload_hash": p_hash,
        "prev_hash": prev_hash,
        "entry_hash": e_hash,
    }


def init_db(db_path: Path | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS guard_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                surface TEXT NOT NULL CHECK (surface IN ('search', 'browse', 'view', 'ai', 'system')),
                severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
                action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'redact', 'block')),
                summary TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                redacted_preview TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            """
        )

        existing = conn.execute("SELECT id, enabled FROM guard_state WHERE id = 1").fetchone()
        if existing is None:
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO guard_state (id, enabled, updated_at) VALUES (1, 1, ?)",
                (now,),
            )

        audit_count = conn.execute("SELECT COUNT(*) AS cnt FROM audit_logs").fetchone()["cnt"]
        if audit_count == 0:
            append_audit_log(
                conn,
                event_type="SYSTEM_INIT",
                actor="system",
                payload={"bind": "127.0.0.1:8000", "guard_enabled": True},
            )


def get_guard_state(db_path: Path | None = None) -> dict[str, Any]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT enabled, updated_at FROM guard_state WHERE id = 1").fetchone()
        return {
            "enabled": bool(row["enabled"]),
            "updated_at": row["updated_at"],
        }


def toggle_guard_state(
    enabled: bool | None = None,
    actor: str = "dashboard",
    db_path: Path | None = None,
) -> dict[str, Any]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT enabled FROM guard_state WHERE id = 1").fetchone()
        prev_enabled = bool(row["enabled"])
        next_enabled = (not prev_enabled) if enabled is None else bool(enabled)
        now = utc_now_iso()

        conn.execute(
            "UPDATE guard_state SET enabled = ?, updated_at = ? WHERE id = 1",
            (1 if next_enabled else 0, now),
        )

        state_word = "ON" if next_enabled else "OFF"
        conn.execute(
            """
            INSERT INTO events (timestamp, surface, severity, action, summary, reason_code, redacted_preview)
            VALUES (?, 'system', ?, ?, ?, ?, ?)
            """,
            (
                now,
                "low" if next_enabled else "medium",
                "allow" if next_enabled else "warn",
                f"Guard toggled {state_word} by {actor}",
                "GUARD_ENABLED" if next_enabled else "GUARD_DISABLED",
                f"GUARD={state_word}",
            ),
        )

        append_audit_log(
            conn,
            event_type="GUARD_TOGGLE",
            actor=actor,
            payload={"previous": prev_enabled, "enabled": next_enabled},
        )

        return {"enabled": next_enabled, "updated_at": now}


def log_security_event(
    *,
    surface: str,
    severity: str,
    action: str,
    summary: str,
    reason_code: str,
    redacted_preview: str,
    event_type: str,
    actor: str,
    audit_payload: dict[str, Any],
    db_path: Path | None = None,
) -> None:
    norm_surface = surface if surface in VALID_SURFACES else "ai"
    norm_severity = severity if severity in VALID_SEVERITIES else "low"
    norm_action = action if action in VALID_ACTIONS else "allow"
    now = utc_now_iso()

    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO events (timestamp, surface, severity, action, summary, reason_code, redacted_preview)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                norm_surface,
                norm_severity,
                norm_action,
                summary,
                reason_code,
                redacted_preview[:240],
            ),
        )
        append_audit_log(
            conn,
            event_type=event_type,
            actor=actor,
            payload=audit_payload,
        )


def list_recent_events(limit: int = 50, db_path: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        event_rows = conn.execute(
            """
            SELECT id, timestamp, surface, severity, action, summary, reason_code, redacted_preview
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        audit_rows = conn.execute(
            """
            SELECT id, timestamp, event_type, actor, payload_hash, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        return {
            "events": [dict(r) for r in event_rows],
            "audit_logs": [dict(r) for r in audit_rows],
        }


def verify_chain(db_path: Path | None = None) -> dict[str, Any]:
    init_db(db_path)
    checked_at = utc_now_iso()
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, event_type, actor, payload_hash, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id ASC
            """
        ).fetchall()

    if not rows:
        return {
            "valid": True,
            "status": "Verified",
            "total_entries": 0,
            "head_hash": None,
            "broken_at_id": None,
            "reason": None,
            "checked_at": checked_at,
        }

    expected_prev = GENESIS_PREV_HASH
    expected_id = 1

    for row in rows:
        row_id = row["id"]
        if row_id != expected_id:
            return {
                "valid": False,
                "status": "Tampered",
                "total_entries": len(rows),
                "head_hash": rows[-1]["entry_hash"],
                "broken_at_id": row_id,
                "reason": f"Deleted or out-of-sequence audit row before id={row_id} (expected id={expected_id}).",
                "checked_at": checked_at,
            }

        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "status": "Tampered",
                "total_entries": len(rows),
                "head_hash": rows[-1]["entry_hash"],
                "broken_at_id": row_id,
                "reason": f"prev_hash mismatch at audit_logs.id={row_id}.",
                "checked_at": checked_at,
            }

        recomputed = compute_entry_hash(
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            actor=row["actor"],
            payload_hash=row["payload_hash"],
            prev_hash=row["prev_hash"],
        )
        if recomputed != row["entry_hash"]:
            return {
                "valid": False,
                "status": "Tampered",
                "total_entries": len(rows),
                "head_hash": rows[-1]["entry_hash"],
                "broken_at_id": row_id,
                "reason": f"entry_hash SHA-256 mismatch at audit_logs.id={row_id}.",
                "checked_at": checked_at,
            }

        expected_prev = row["entry_hash"]
        expected_id += 1

    return {
        "valid": True,
        "status": "Verified",
        "total_entries": len(rows),
        "head_hash": rows[-1]["entry_hash"],
        "broken_at_id": None,
        "reason": None,
        "checked_at": checked_at,
    }
