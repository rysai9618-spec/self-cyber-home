from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture()
def phase2_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    test_db = tmp_path / "phase2_cyber_home.db"
    downloads_dir = tmp_path / "Downloads"
    downloads_dir.mkdir()
    repos_root = tmp_path / "repos"
    repos_root.mkdir()

    monkeypatch.setenv("CYBER_HOME_DB_PATH", str(test_db))
    monkeypatch.setenv("CYBER_HOME_DOWNLOADS_DIR", str(downloads_dir))
    monkeypatch.setenv("CYBER_HOME_ALLOWED_ROOTS", str(repos_root))

    with TestClient(app) as client:
        yield client, test_db, downloads_dir, repos_root


def test_downloads_guard_detects_risky_extensions_and_hashes(phase2_client):
    api, db_path, downloads_dir, _ = phase2_client

    safe_file = downloads_dir / "notes.txt"
    safe_file.write_text("hello world", encoding="utf-8")

    risky_file = downloads_dir / "invoice.pdf.exe"
    risky_bytes = b"MZ-dummy-non-executable-test-bytes"
    risky_file.write_bytes(risky_bytes)
    expected_sha256 = hashlib.sha256(risky_bytes).hexdigest()

    ps_file = downloads_dir / "setup.ps1"
    ps_file.write_text("Write-Host 'test'", encoding="utf-8")

    resp = api.get("/api/downloads/recent?limit=10&log=true")
    assert resp.status_code == 200
    data = resp.json()
    assert data["guard_enabled"] is True
    assert data["available"] is True
    assert data["total_scanned"] == 3
    assert data["risky_count"] == 2

    by_name = {f["filename"]: f for f in data["files"]}
    assert by_name["notes.txt"]["risk_level"] == "low"
    assert by_name["invoice.pdf.exe"]["risk_level"] == "high"
    assert by_name["invoice.pdf.exe"]["sha256"] == expected_sha256
    assert any("DOUBLE_EXTENSION" in r for r in by_name["invoice.pdf.exe"]["reasons"])
    assert by_name["setup.ps1"]["risk_level"] == "high"

    # Full raw directory path must NOT be stored inside SQLite
    conn = sqlite3.connect(str(db_path))
    dump_text = "\n".join(conn.iterdump())
    conn.close()
    assert str(downloads_dir) not in dump_text

    # Hash chain stays valid
    verify = api.get("/api/audit/verify").json()
    assert verify["valid"] is True


def test_downloads_guard_gated_when_off(phase2_client):
    api, _, downloads_dir, _ = phase2_client
    (downloads_dir / "tool.msi").write_bytes(b"fake-msi")

    api.post("/api/guard/toggle", json={"enabled": False, "actor": "test"})
    resp = api.get("/api/downloads/recent?limit=10&log=true")
    assert resp.status_code == 200
    data = resp.json()
    assert data["guard_enabled"] is False
    assert data["files"] == []


def test_repo_hygiene_rejects_system_and_disallowed_paths(phase2_client):
    api, _, _, _ = phase2_client

    for blocked in (r"C:\Windows", r"C:\Program Files", r"C:\\"):
        resp = api.post("/api/scan/repo", json={"path": blocked})
        assert resp.status_code == 403
        assert "denied" in resp.json()["detail"].lower()


def test_repo_hygiene_detects_exposed_env_and_secrets_without_leaking_raw(phase2_client):
    api, db_path, _, repos_root = phase2_client

    repo = repos_root / "my-app"
    repo.mkdir()
    fake_secret = "sk-proj-RepoLeakTestKey9876543210abcdef"
    (repo / ".env").write_text(f"OPENAI_API_KEY={fake_secret}\n", encoding="utf-8")
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")

    resp = api.post("/api/scan/repo", json={"path": str(repo)})
    assert resp.status_code == 200
    data = resp.json()

    assert data["guard_enabled"] is True
    assert data["folder_name"] == "my-app"
    assert data["risk_level"] == "high"
    assert ".env" in data["env_files_found"]
    assert data["env_gitignored"] is False
    assert any(item["file"] == ".env" and "DLP_OPENAI_KEY" in item["reason_codes"] for item in data["secret_findings"])

    # Raw secret must NEVER be stored inside SQLite
    conn = sqlite3.connect(str(db_path))
    dump_text = "\n".join(conn.iterdump())
    conn.close()
    assert fake_secret not in dump_text


def test_repo_hygiene_clean_repo_and_guard_off(phase2_client):
    api, _, _, repos_root = phase2_client

    clean_repo = repos_root / "clean-app"
    clean_repo.mkdir()
    (clean_repo / ".gitignore").write_text(".env\nnode_modules/\n", encoding="utf-8")
    (clean_repo / ".env.example").write_text("OPENAI_API_KEY=\n", encoding="utf-8")
    (clean_repo / "main.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    resp = api.post("/api/scan/repo", json={"path": str(clean_repo)})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "low"
    assert data["env_gitignored"] is True
    assert data["env_files_found"] == []
    assert data["secret_findings"] == []

    # When GUARD is OFF, scan does nothing
    api.post("/api/guard/toggle", json={"enabled": False, "actor": "test"})
    off_resp = api.post("/api/scan/repo", json={"path": str(clean_repo)})
    assert off_resp.status_code == 200
    assert off_resp.json()["guard_enabled"] is False
    assert off_resp.json()["files_scanned"] == 0


def test_double_extension_tuning_ignores_versioned_installers(phase2_client):
    api, _, downloads_dir, _ = phase2_client

    (downloads_dir / "python-3.11.9-amd64.exe").write_bytes(b"installer")
    (downloads_dir / "report.docx.ps1").write_text("Write-Host 'bad'", encoding="utf-8")
    (downloads_dir / "photo.jpg.bat").write_text("@echo off", encoding="utf-8")
    (downloads_dir / "bundle.zip.exe").write_bytes(b"disguised")

    resp = api.get("/api/downloads/recent?limit=10&log=false")
    assert resp.status_code == 200
    by_name = {f["filename"]: f for f in resp.json()["files"]}

    # Versioned installer is flagged for .exe, NOT for DOUBLE_EXTENSION
    assert any("RISKY_EXTENSION" in r for r in by_name["python-3.11.9-amd64.exe"]["reasons"])
    assert not any("DOUBLE_EXTENSION" in r for r in by_name["python-3.11.9-amd64.exe"]["reasons"])

    # Genuine document/image/archive-to-executable disguises DO trigger DOUBLE_EXTENSION
    for disguised in ("report.docx.ps1", "photo.jpg.bat", "bundle.zip.exe"):
        assert any("DOUBLE_EXTENSION" in r for r in by_name[disguised]["reasons"])
        assert by_name[disguised]["risk_level"] == "high"
