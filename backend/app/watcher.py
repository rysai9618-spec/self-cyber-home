from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import get_conn
from .guardrails import check_text_guardrails

RISKY_DOWNLOAD_EXTENSIONS = {
    ".exe",
    ".msi",
    ".ps1",
    ".vbs",
    ".bat",
    ".cmd",
    ".scr",
    ".iso",
    ".lnk",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz"}

# Genuine disguise inner extensions (avoids false positives on versioned installers like python-3.11.9-amd64.exe)
DISGUISE_INNER_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".rtf",
    ".csv",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".svg",
    ".mp3",
    ".mp4",
    ".wav",
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".html",
    ".htm",
}

# Safety caps so local scans stay fast and low-RAM
MAX_HASH_FILE_BYTES = 200 * 1024 * 1024  # 200 MB
LARGE_FILE_THRESHOLD_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_REPO_FILES = 300
MAX_REPO_FILE_BYTES = 512 * 1024  # 512 KB

SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".next",
    "target",
}

SCANNABLE_TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".txt",
    ".md",
    ".sh",
    ".ps1",
    ".bat",
    ".sql",
    ".xml",
    ".properties",
}

ENV_TEMPLATE_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}

BLOCKED_WINDOWS_PREFIXES = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\$recycle.bin",
    r"c:\system volume information",
)

BLOCKED_POSIX_PREFIXES = ("/etc", "/usr", "/bin", "/sbin", "/system", "/library", "/proc", "/sys", "/dev")


def get_downloads_dir() -> Path:
    override = os.getenv("CYBER_HOME_DOWNLOADS_DIR")
    if override:
        return Path(override).resolve()
    userprofile = os.getenv("USERPROFILE")
    if userprofile:
        candidate = Path(userprofile) / "Downloads"
        if candidate.exists():
            return candidate.resolve()
    return (Path.home() / "Downloads").resolve()


def _safe_basename(path: Path) -> str:
    """Return filename only so raw user directory paths are never logged."""
    return path.name[:120]


def _iso_mtime(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_file_sha256(file_path: Path, max_bytes: int = MAX_HASH_FILE_BYTES) -> tuple[str | None, bool]:
    """Compute SHA-256 without executing the file. Returns (hex_digest, skipped)."""
    try:
        size = file_path.stat().st_size
    except OSError:
        return None, True

    if size > max_bytes:
        return None, True

    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest(), False
    except OSError:
        return None, True


def assess_download_file(file_path: Path, include_hash: bool = True) -> dict[str, Any]:
    stat = file_path.stat()
    size_bytes = stat.st_size
    name = _safe_basename(file_path)
    ext = file_path.suffix.lower()
    reasons: list[str] = []
    risk_level = "low"

    if ext in RISKY_DOWNLOAD_EXTENSIONS:
        risk_level = "high"
        reasons.append(f"RISKY_EXTENSION ({ext})")

    # Check genuine document/image/archive-to-executable disguises (e.g. invoice.pdf.exe)
    suffixes = [s.lower() for s in file_path.suffixes]
    if (
        len(suffixes) >= 2
        and suffixes[-1] in RISKY_DOWNLOAD_EXTENSIONS
        and suffixes[-2] in DISGUISE_INNER_EXTENSIONS
    ):
        risk_level = "high"
        reasons.append(f"DOUBLE_EXTENSION ({''.join(suffixes[-2:])})")

    if ext in ARCHIVE_EXTENSIONS and risk_level == "low":
        risk_level = "medium"
        reasons.append(f"ARCHIVE_FILE ({ext})")

    if size_bytes >= LARGE_FILE_THRESHOLD_BYTES:
        if risk_level == "low":
            risk_level = "medium"
        reasons.append("LARGE_FILE (>100MB)")

    sha256_hex: str | None = None
    hash_skipped = True
    if include_hash:
        sha256_hex, hash_skipped = compute_file_sha256(file_path)

    return {
        "filename": name,
        "extension": ext or "(none)",
        "size_bytes": size_bytes,
        "modified_at": _iso_mtime(stat.st_mtime),
        "sha256": sha256_hex,
        "hash_skipped": hash_skipped,
        "risk_level": risk_level,
        "reasons": reasons,
    }


def scan_recent_downloads(
    limit: int = 20,
    downloads_dir: Path | None = None,
    include_hash: bool = True,
) -> dict[str, Any]:
    target = (downloads_dir or get_downloads_dir()).resolve()
    if not target.exists() or not target.is_dir():
        return {
            "folder_label": "Downloads",
            "available": False,
            "total_scanned": 0,
            "risky_count": 0,
            "files": [],
        }

    entries: list[tuple[float, Path]] = []
    try:
        for child in target.iterdir():
            try:
                if child.is_file():
                    entries.append((child.stat().st_mtime, child))
            except OSError:
                continue
    except OSError:
        return {
            "folder_label": "Downloads",
            "available": False,
            "total_scanned": 0,
            "risky_count": 0,
            "files": [],
        }

    entries.sort(key=lambda item: item[0], reverse=True)
    files: list[dict[str, Any]] = []
    risky_count = 0

    for _mtime, path in entries[:limit]:
        try:
            record = assess_download_file(path, include_hash=include_hash)
            if record["risk_level"] in ("medium", "high"):
                risky_count += 1
            files.append(record)
        except OSError:
            continue

    return {
        "folder_label": "Downloads",
        "available": True,
        "total_scanned": len(files),
        "risky_count": risky_count,
        "files": files,
    }


_HASH_PREFIX_RE = re.compile(r"\[([0-9a-f]{10,64})\]")


def get_recently_logged_download_hashes(limit: int = 50, db_path: Path | None = None) -> set[str]:
    """Read SHA-256 prefixes from recent DOWNLOADS_FLAGGED events so unchanged files are deduplicated."""
    seen: set[str] = set()
    try:
        with get_conn(db_path) as conn:
            rows = conn.execute(
                """
                SELECT redacted_preview
                FROM events
                WHERE reason_code = 'DOWNLOADS_FLAGGED'
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        for row in rows:
            preview = str(row["redacted_preview"] or "")
            for match in _HASH_PREFIX_RE.finditer(preview):
                seen.add(match.group(1)[:10])
    except Exception:
        return seen
    return seen


def _get_allowed_repo_roots() -> list[Path]:
    roots: list[Path] = []
    env_roots = os.getenv("CYBER_HOME_ALLOWED_ROOTS")
    if env_roots:
        for raw in env_roots.split(os.pathsep):
            cleaned = raw.strip()
            if cleaned:
                roots.append(Path(cleaned).resolve())
    else:
        roots.append(Path.home().resolve())
    return roots


def _is_blocked_system_path(resolved: Path) -> bool:
    raw = str(resolved).rstrip("\\/").lower()
    # Reject bare drive roots like "c:" or "/"
    if len(raw) <= 3 and (raw.endswith(":") or raw == "" or raw == "/"):
        return True
    for prefix in BLOCKED_WINDOWS_PREFIXES:
        if raw == prefix or raw.startswith(prefix + "\\"):
            return True
    for prefix in BLOCKED_POSIX_PREFIXES:
        if raw == prefix or raw.startswith(prefix + "/"):
            return True
    return False


def validate_repo_path(raw_path: str) -> tuple[Path | None, str | None]:
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return None, "Folder path is required."

    try:
        resolved = Path(cleaned).expanduser().resolve(strict=False)
    except OSError:
        return None, "Invalid folder path."

    if _is_blocked_system_path(resolved):
        return None, "Access denied: system and drive-root folders cannot be scanned."

    allowed_roots = _get_allowed_repo_roots()
    is_allowed = False
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            is_allowed = True
            break
        except ValueError:
            continue

    if not is_allowed:
        return None, "Access denied: folder must be inside your user home directory allowlist."

    if not resolved.exists() or not resolved.is_dir():
        return None, "Folder does not exist or is not a directory."

    return resolved, None


def scan_repo_hygiene(raw_path: str) -> tuple[dict[str, Any] | None, str | None]:
    repo_dir, err = validate_repo_path(raw_path)
    if err or repo_dir is None:
        return None, err

    env_files_found: list[str] = []
    secret_findings: list[dict[str, Any]] = []
    files_scanned = 0
    truncated = False

    # Check if .gitignore mentions .env
    gitignore_path = repo_dir / ".gitignore"
    env_gitignored = False
    if gitignore_path.is_file():
        try:
            content = gitignore_path.read_text(encoding="utf-8", errors="ignore")
            for line in content.splitlines():
                stripped = line.strip()
                if stripped in {".env", ".env*", "*.env", "/.env"}:
                    env_gitignored = True
                    break
        except OSError:
            pass

    for root, dirs, filenames in os.walk(repo_dir):
        # Mutate dirs in place to skip heavy/binary folders
        dirs[:] = sorted([d for d in dirs if d not in SKIP_DIR_NAMES])
        root_path = Path(root)

        for fname in sorted(filenames):
            if files_scanned >= MAX_REPO_FILES:
                truncated = True
                break

            fpath = root_path / fname
            try:
                rel = fpath.relative_to(repo_dir).as_posix()
            except ValueError:
                rel = fname

            lower_name = fname.lower()
            is_env_file = (
                (lower_name == ".env" or lower_name.startswith(".env."))
                and lower_name not in ENV_TEMPLATE_NAMES
            )
            if is_env_file:
                env_files_found.append(rel)

            ext = fpath.suffix.lower()
            should_read = is_env_file or ext in SCANNABLE_TEXT_EXTENSIONS
            if not should_read:
                continue

            try:
                if fpath.stat().st_size > MAX_REPO_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            result = check_text_guardrails(text)
            secret_detections = [d for d in result["detections"] if d["category"] == "secret"]
            if secret_detections:
                codes = sorted({d["reason_code"] for d in secret_detections})
                secret_findings.append(
                    {
                        "file": rel,
                        "reason_codes": codes,
                        "match_count": len(secret_detections),
                    }
                )

        if truncated:
            break

    total_findings = len(secret_findings) + (len(env_files_found) if not env_gitignored else 0)
    if secret_findings or (env_files_found and not env_gitignored):
        risk_level = "high"
    elif env_files_found:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "folder_name": repo_dir.name,
        "files_scanned": files_scanned,
        "truncated": truncated,
        "risk_level": risk_level,
        "env_files_found": env_files_found,
        "env_gitignored": env_gitignored,
        "secret_findings": secret_findings,
        "total_findings": total_findings,
    }, None
