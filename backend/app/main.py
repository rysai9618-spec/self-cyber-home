from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .db import (
    get_guard_state,
    init_db,
    list_recent_events,
    log_security_event,
    toggle_guard_state,
    verify_chain,
)
from .guardrails import check_text_guardrails, check_url_guardrails
from .telemetry import collect_system_snapshot
from .watcher import (
    get_recently_logged_download_hashes,
    scan_recent_downloads,
    scan_repo_hygiene,
)

LOOPBACK_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}


class GuardTogglePayload(BaseModel):
    enabled: bool | None = None
    actor: str = Field(default="dashboard", max_length=32)


class TextCheckPayload(BaseModel):
    text: str = Field(..., max_length=100_000)
    surface: Literal["search", "browse", "view", "ai", "system"] = "ai"


class UrlCheckPayload(BaseModel):
    url: str = Field(..., max_length=4096)


class RepoScanPayload(BaseModel):
    path: str = Field(..., max_length=1024)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Self Cyber Home",
    version="1.0.0",
    description="Local-first personal cybersecurity guardrail & coach (loopback-only).",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(http://(localhost|127\.0\.0\.1):5173|chrome-extension://[a-zA-Z0-9_-]+)$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def enforce_loopback(request: Request, call_next):
    client_host = request.client.host if request.client else "127.0.0.1"
    if client_host not in LOOPBACK_CLIENTS:
        return JSONResponse(
            status_code=403,
            content={"detail": "Loopback-only server (127.0.0.1). Non-local traffic rejected."},
        )
    return await call_next(request)


@app.get("/api/health")
def api_health():
    state = get_guard_state()
    return {
        "status": "ok",
        "bind": "127.0.0.1:8000",
        "guard_enabled": state["enabled"],
    }


@app.get("/api/guard/status")
def api_guard_status():
    return get_guard_state()


@app.post("/api/guard/toggle")
def api_guard_toggle(payload: GuardTogglePayload | None = None):
    req = payload or GuardTogglePayload()
    return toggle_guard_state(enabled=req.enabled, actor=req.actor)


@app.post("/api/check/text")
def api_check_text(payload: TextCheckPayload):
    state = get_guard_state()
    if not state["enabled"]:
        return {
            "guard_enabled": False,
            "risk_level": "low",
            "action": "allow",
            "detections": [],
            "redacted_text": payload.text,
            "reason_codes": ["GUARD_DISABLED"],
        }

    result = check_text_guardrails(payload.text)
    codes = result["reason_codes"]
    primary_code = ",".join(codes) if codes else "CLEAN"
    summary = (
        f"[{payload.surface.upper()}] {result['action'].upper()} ({result['risk_level']} risk): {', '.join(codes)}"
        if codes
        else f"[{payload.surface.upper()}] Clean text verified"
    )

    # Store ONLY redacted_text preview and sanitized metadata — never raw secrets
    log_security_event(
        surface=payload.surface,
        severity=result["risk_level"],
        action=result["action"],
        summary=summary,
        reason_code=primary_code,
        redacted_preview=result["redacted_text"],
        event_type="TEXT_CHECK",
        actor=payload.surface,
        audit_payload={
            "surface": payload.surface,
            "risk_level": result["risk_level"],
            "action": result["action"],
            "reason_codes": codes,
            "detection_count": len(result["detections"]),
        },
    )

    return {
        "guard_enabled": True,
        **result,
    }


@app.post("/api/check/url")
def api_check_url(payload: UrlCheckPayload):
    state = get_guard_state()
    if not state["enabled"]:
        return {
            "guard_enabled": False,
            "risk_level": "low",
            "action": "allow",
            "reasons": ["GUARD_DISABLED: Guard is currently turned OFF"],
            "reason_codes": ["GUARD_DISABLED"],
        }

    result = check_url_guardrails(payload.url)
    parsed = urlsplit(payload.url if "://" in payload.url else f"http://{payload.url}")
    safe_url_preview = f"{parsed.scheme}://{parsed.hostname or 'invalid'}{parsed.path or ''}"[:180]
    codes = result["reason_codes"]
    primary_code = ",".join(codes) if codes else "CLEAN_URL"
    summary = (
        f"[BROWSE] {result['action'].upper()} ({result['risk_level']} risk) on {safe_url_preview}"
        if codes
        else f"[BROWSE] Safe URL verified: {safe_url_preview}"
    )

    log_security_event(
        surface="browse",
        severity=result["risk_level"],
        action=result["action"],
        summary=summary,
        reason_code=primary_code,
        redacted_preview=safe_url_preview,
        event_type="URL_CHECK",
        actor="browse",
        audit_payload={
            "target": safe_url_preview,
            "risk_level": result["risk_level"],
            "action": result["action"],
            "reason_codes": codes,
        },
    )

    return {
        "guard_enabled": True,
        "risk_level": result["risk_level"],
        "action": result["action"],
        "reasons": result["reasons"],
        "reason_codes": codes,
    }


@app.get("/api/system/snapshot")
def api_system_snapshot():
    return collect_system_snapshot()


@app.get("/api/events")
def api_recent_events(limit: int = Query(default=50, ge=1, le=200)):
    return list_recent_events(limit=limit)


@app.get("/api/audit/verify")
def api_audit_verify():
    return verify_chain()


@app.get("/api/downloads/recent")
def api_downloads_recent(
    limit: int = Query(default=15, ge=1, le=50),
    log: bool = Query(default=True),
):
    state = get_guard_state()
    if not state["enabled"]:
        return {
            "guard_enabled": False,
            "folder_label": "Downloads",
            "available": False,
            "total_scanned": 0,
            "risky_count": 0,
            "files": [],
        }

    scan = scan_recent_downloads(limit=limit, include_hash=True)
    deduplicated = 0
    if log:
        seen_prefixes = get_recently_logged_download_hashes(limit=50)
        risky_files = [f for f in scan["files"] if f["risk_level"] in ("medium", "high")]
        new_risky_files = []
        for f in risky_files:
            prefix = (f["sha256"] or "")[:10]
            if prefix and prefix in seen_prefixes:
                deduplicated += 1
            else:
                new_risky_files.append(f)

        # Log only when there are new risky hashes (or clean scan with no prior flagged duplicates)
        should_log = bool(new_risky_files) or (not risky_files)
        if should_log:
            risky_items = [
                {"ext": f["extension"], "risk": f["risk_level"], "sha256_prefix": (f["sha256"] or "")[:12]}
                for f in new_risky_files
            ]
            severity = (
                "high"
                if any(f["risk_level"] == "high" for f in new_risky_files)
                else ("medium" if new_risky_files else "low")
            )
            action = "warn" if new_risky_files else "allow"
            summary = (
                f"[DOWNLOADS] Scanned {scan['total_scanned']} file(s): {len(new_risky_files)} new flagged"
                + (f" ({deduplicated} deduplicated)" if deduplicated else "")
                if scan["available"]
                else "[DOWNLOADS] Downloads folder unavailable"
            )
            preview = (
                ", ".join(
                    f"{f['filename']} [{(f['sha256'] or 'no-hash')[:10]}]"
                    for f in new_risky_files[:3]
                )
                or f"{scan['total_scanned']} clean file(s)"
            )
            log_security_event(
                surface="view",
                severity=severity,
                action=action,
                summary=summary,
                reason_code="DOWNLOADS_FLAGGED" if new_risky_files else "DOWNLOADS_CLEAN",
                redacted_preview=preview,
                event_type="DOWNLOADS_SCAN",
                actor="downloads_guard",
                audit_payload={
                    "total_scanned": scan["total_scanned"],
                    "risky_count": len(new_risky_files),
                    "deduplicated": deduplicated,
                    "risky_hashes": [item["sha256_prefix"] for item in risky_items],
                },
            )

    return {
        "guard_enabled": True,
        "deduplicated": deduplicated,
        **scan,
    }


@app.post("/api/scan/repo")
def api_scan_repo(payload: RepoScanPayload):
    state = get_guard_state()
    if not state["enabled"]:
        return {
            "guard_enabled": False,
            "folder_name": "",
            "files_scanned": 0,
            "truncated": False,
            "risk_level": "low",
            "env_files_found": [],
            "env_gitignored": False,
            "secret_findings": [],
            "total_findings": 0,
        }

    result, err = scan_repo_hygiene(payload.path)
    if err or result is None:
        return JSONResponse(status_code=403, content={"detail": err or "Folder rejected by allowlist."})

    action = "warn" if result["risk_level"] in ("medium", "high") else "allow"
    codes = sorted({c for item in result["secret_findings"] for c in item["reason_codes"]})
    if result["env_files_found"] and not result["env_gitignored"]:
        codes.append("ENV_EXPOSED")

    reason_code = ",".join(codes) if codes else "REPO_CLEAN"
    summary = (
        f"[REPO] Scanned {result['files_scanned']} file(s) in '{result['folder_name']}': "
        f"{result['total_findings']} hygiene issue(s)"
    )

    log_security_event(
        surface="view",
        severity=result["risk_level"],
        action=action,
        summary=summary,
        reason_code=reason_code,
        redacted_preview=f"folder={result['folder_name']}, env={len(result['env_files_found'])}, secret_files={len(result['secret_findings'])}",
        event_type="REPO_HYGIENE_SCAN",
        actor="repo_guard",
        audit_payload={
            "folder_name": result["folder_name"],
            "files_scanned": result["files_scanned"],
            "env_count": len(result["env_files_found"]),
            "env_gitignored": result["env_gitignored"],
            "secret_files_count": len(result["secret_findings"]),
            "reason_codes": codes,
        },
    )

    return {
        "guard_enabled": True,
        **result,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
