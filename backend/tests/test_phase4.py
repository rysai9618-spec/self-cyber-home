from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.guardrails import check_text_guardrails
from app.main import app


@pytest.fixture()
def phase4_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    test_db = tmp_path / "phase4_cyber_home.db"
    downloads_dir = tmp_path / "Downloads"
    downloads_dir.mkdir()
    ignore_file = tmp_path / ".guardignore"

    monkeypatch.setenv("CYBER_HOME_DB_PATH", str(test_db))
    monkeypatch.setenv("CYBER_HOME_DOWNLOADS_DIR", str(downloads_dir))
    monkeypatch.setenv("CYBER_HOME_GUARDIGNORE_PATH", str(ignore_file))

    with TestClient(app) as client:
        yield client, test_db, downloads_dir, ignore_file


def test_downloads_deduplication_skips_duplicate_flagged_events(phase4_client):
    api, db_path, downloads_dir, _ = phase4_client

    (downloads_dir / "installer.exe").write_bytes(b"MZ-unchanged-binary-bytes")

    # First scan logs DOWNLOADS_FLAGGED once
    first = api.get("/api/downloads/recent?limit=10&log=true").json()
    assert first["risky_count"] == 1
    assert first["deduplicated"] == 0

    conn = sqlite3.connect(str(db_path))
    flagged_after_first = conn.execute(
        "SELECT COUNT(*) FROM events WHERE reason_code = 'DOWNLOADS_FLAGGED'"
    ).fetchone()[0]
    audit_after_first = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    conn.close()
    assert flagged_after_first == 1

    # Second scan of identical file deduplicates and does NOT add duplicate rows
    second = api.get("/api/downloads/recent?limit=10&log=true").json()
    assert second["risky_count"] == 1
    assert second["deduplicated"] == 1

    conn = sqlite3.connect(str(db_path))
    flagged_after_second = conn.execute(
        "SELECT COUNT(*) FROM events WHERE reason_code = 'DOWNLOADS_FLAGGED'"
    ).fetchone()[0]
    audit_after_second = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    conn.close()
    assert flagged_after_second == 1
    assert audit_after_second == audit_after_first


def test_high_entropy_token_detection_and_hex_hash_ignored(phase4_client):
    _api, _db, _dl, _ig = phase4_client

    unknown_secret = "Xq9mK2pL7vR4zT8wN1bC6yF3jH5dG0sA9eU2"
    res = check_text_guardrails(f"header {unknown_secret}")
    assert res["risk_level"] == "high"
    assert res["action"] == "redact"
    assert "DLP_HIGH_ENTROPY_TOKEN" in res["reason_codes"]
    assert unknown_secret not in res["redacted_text"]

    # Pure SHA-256 hex digest should NOT be flagged as a secret
    sha256_hex = "f029f0b2dec35edc609c7f48d0b784e14ba1c5954af678dd7e48dab9a8278d44"
    hex_res = check_text_guardrails(f"checksum={sha256_hex}")
    assert "DLP_HIGH_ENTROPY_TOKEN" not in hex_res["reason_codes"]
    assert hex_res["risk_level"] == "low"


def test_guardignore_allowlist_skips_matching_entries(phase4_client):
    _api, _db, _dl, ignore_file = phase4_client

    dummy_token = "Xq9mK2pL7vR4zT8wN1bC6yF3jH5dG0sA9eU2"
    ignore_file.write_text(f"# test allowlist\n{dummy_token}\n", encoding="utf-8")

    res = check_text_guardrails(f"fixture={dummy_token}")
    assert res["risk_level"] == "low"
    assert res["action"] == "allow"
    assert res["reason_codes"] == []
