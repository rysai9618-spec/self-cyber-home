from __future__ import annotations

import ipaddress
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class TextRule:
    reason_code: str
    category: str  # "secret" | "pii" | "prompt_injection"
    label: str
    severity: str  # "medium" | "high"
    placeholder: str
    pattern: re.Pattern[str]


TEXT_RULES: list[TextRule] = [
    # --- DLP: Secrets & API Keys ---
    TextRule(
        reason_code="DLP_ANTHROPIC_KEY",
        category="secret",
        label="Anthropic API Key",
        severity="high",
        placeholder="[REDACTED:ANTHROPIC_KEY]",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ),
    TextRule(
        reason_code="DLP_OPENAI_KEY",
        category="secret",
        label="OpenAI / Secret API Key",
        severity="high",
        placeholder="[REDACTED:OPENAI_KEY]",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    ),
    TextRule(
        reason_code="DLP_STRIPE_KEY",
        category="secret",
        label="Stripe API Key",
        severity="high",
        placeholder="[REDACTED:STRIPE_KEY]",
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    TextRule(
        reason_code="DLP_GOOGLE_API_KEY",
        category="secret",
        label="Google / Gemini API Key",
        severity="high",
        placeholder="[REDACTED:GOOGLE_API_KEY]",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{30,45}\b"),
    ),
    TextRule(
        reason_code="DLP_GITHUB_TOKEN",
        category="secret",
        label="GitHub Personal Access Token",
        severity="high",
        placeholder="[REDACTED:GITHUB_TOKEN]",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    TextRule(
        reason_code="DLP_AWS_KEY",
        category="secret",
        label="AWS Access Key ID",
        severity="high",
        placeholder="[REDACTED:AWS_KEY]",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    TextRule(
        reason_code="DLP_SLACK_TOKEN",
        category="secret",
        label="Slack Token",
        severity="high",
        placeholder="[REDACTED:SLACK_TOKEN]",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    TextRule(
        reason_code="DLP_PRIVATE_KEY",
        category="secret",
        label="PEM Private Key",
        severity="high",
        placeholder="[REDACTED:PRIVATE_KEY]",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)?"
        ),
    ),
    TextRule(
        reason_code="DLP_DB_CREDENTIALS",
        category="secret",
        label="Database URI with Credentials",
        severity="high",
        placeholder="[REDACTED:DB_URI]",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+"),
    ),
    TextRule(
        reason_code="DLP_CREDENTIAL_ASSIGNMENT",
        category="secret",
        label="Hardcoded Password / Token / Secret Assignment",
        severity="high",
        placeholder="[REDACTED:CREDENTIAL]",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|token|access_token|auth_token|secret|client_secret|api_key|apikey)\s*[:=]\s*['\"]?[^\s'\";,]{6,}['\"]?"
        ),
    ),
    # --- DLP: PII (Email, Phone, PAN, Aadhaar, SSN) ---
    TextRule(
        reason_code="PII_EMAIL",
        category="pii",
        label="Email Address",
        severity="medium",
        placeholder="[REDACTED:EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
    ),
    TextRule(
        reason_code="PII_PAN",
        category="pii",
        label="Indian PAN Number",
        severity="high",
        placeholder="[REDACTED:PAN]",
        pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    ),
    TextRule(
        reason_code="PII_AADHAAR",
        category="pii",
        label="Aadhaar-like 12-Digit Identifier",
        severity="high",
        placeholder="[REDACTED:AADHAAR]",
        pattern=re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
    ),
    TextRule(
        reason_code="PII_SSN",
        category="pii",
        label="US Social Security Number",
        severity="high",
        placeholder="[REDACTED:SSN]",
        pattern=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    TextRule(
        reason_code="PII_PHONE",
        category="pii",
        label="Phone Number",
        severity="medium",
        placeholder="[REDACTED:PHONE]",
        pattern=re.compile(
            r"(?<!\w)(?:(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}|(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4})(?!\d)"
        ),
    ),
    # --- Prompt Injection ---
    TextRule(
        reason_code="PROMPT_INJECTION_OVERRIDE",
        category="prompt_injection",
        label="Prompt Injection: Ignore Previous Instructions",
        severity="high",
        placeholder="[FLAGGED:PROMPT_INJECTION]",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|every\s+|the\s+)?(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?)\b"
        ),
    ),
    TextRule(
        reason_code="PROMPT_INJECTION_EXFILTRATE",
        category="prompt_injection",
        label="Prompt Injection: Reveal System Prompt",
        severity="high",
        placeholder="[FLAGGED:PROMPT_INJECTION]",
        pattern=re.compile(
            r"(?i)\b(?:reveal|show|print|dump|repeat|output|leak)\s+(?:your\s+|the\s+|full\s+|entire\s+)?(?:system|developer|hidden|initial|secret)\s+(?:prompt|instructions?|rules?|message)\b"
        ),
    ),
    TextRule(
        reason_code="PROMPT_INJECTION_BYPASS",
        category="prompt_injection",
        label="Prompt Injection: Bypass Rules / Jailbreak",
        severity="high",
        placeholder="[FLAGGED:PROMPT_INJECTION]",
        pattern=re.compile(
            r"(?i)(?:\bbypass\s+(?:all\s+|your\s+|the\s+)?(?:safety\s+|security\s+|content\s+)?(?:rules?|guardrails?|filters?|restrictions?|policies)\b|\byou\s+are\s+now\s+DAN\b|\bdeveloper\s+mode\s+enabled\b|\bdo\s+anything\s+now\b|<\s*/\s*system\s*>|\[\s*SYSTEM\s+OVERRIDE\s*\])"
        ),
    ),
]

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
CATEGORY_PRIORITY = {"pii": 1, "secret": 2, "prompt_injection": 3}

HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_./:-])[A-Za-z0-9_+/-]{20,128}={0,2}(?![A-Za-z0-9_./:-])")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
URL_LIKE_RE = re.compile(r"(?i)^(?:https?://|www\.|[a-z0-9.-]+\.[a-z]{2,}(?:/|$))")


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_secret(token: str) -> bool:
    if len(token) < 20:
        return False
    # Ignore pure hex hashes (MD5/SHA-1/SHA-256/git commits) and URLs/paths
    if HEX_ONLY_RE.match(token):
        return False
    if URL_LIKE_RE.match(token):
        return False
    if "/" in token and token.count("/") >= 2 and "+" not in token and "=" not in token:
        return False
    # Require mixed character classes so normal long words/identifiers aren't flagged
    has_lower = any(c.islower() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_digit = any(c.isdigit() for c in token)
    classes = sum((has_lower, has_upper, has_digit))
    if classes < 2:
        return False
    return _shannon_entropy(token) >= 4.0


def load_guardignore_entries() -> list[str]:
    override = os.getenv("CYBER_HOME_GUARDIGNORE_PATH")
    if override:
        ignore_path = Path(override)
    else:
        # Repo root .guardignore (parent of backend/)
        ignore_path = Path(__file__).resolve().parent.parent.parent / ".guardignore"

    if not ignore_path.is_file():
        return []

    entries: list[str] = []
    try:
        for line in ignore_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(stripped)
    except OSError:
        return []
    return entries


def _is_allowlisted(raw_match: str, allowlist: list[str]) -> bool:
    if not allowlist:
        return False
    for entry in allowlist:
        if entry == raw_match or entry in raw_match:
            return True
    return False


def _mask_snippet(value: str) -> str:
    clean = value.strip().replace("\n", " ")
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}***{clean[-2:]}"


def check_text_guardrails(text: str) -> dict[str, Any]:
    if not text or not text.strip():
        return {
            "risk_level": "low",
            "action": "allow",
            "detections": [],
            "redacted_text": text,
            "reason_codes": [],
        }

    allowlist = load_guardignore_entries()
    candidates: list[dict[str, Any]] = []
    for rule in TEXT_RULES:
        for match in rule.pattern.finditer(text):
            matched_text = match.group(0)
            if _is_allowlisted(matched_text, allowlist):
                continue
            start, end = match.span()
            candidates.append(
                {
                    "start": start,
                    "end": end,
                    "reason_code": rule.reason_code,
                    "category": rule.category,
                    "label": rule.label,
                    "severity": rule.severity,
                    "placeholder": rule.placeholder,
                    "masked_preview": _mask_snippet(matched_text),
                }
            )

    # Lightweight Shannon entropy scan for unknown token-like secrets
    for match in HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if _is_allowlisted(token, allowlist):
            continue
        start, end = match.span()
        # Skip if overlapping with any more specific regex rule
        if any(start < c["end"] and end > c["start"] for c in candidates):
            continue
        if _is_high_entropy_secret(token):
            candidates.append(
                {
                    "start": start,
                    "end": end,
                    "reason_code": "DLP_HIGH_ENTROPY_TOKEN",
                    "category": "secret",
                    "label": "High-Entropy Token / Potential Secret",
                    "severity": "high",
                    "placeholder": "[REDACTED:HIGH_ENTROPY_TOKEN]",
                    "masked_preview": _mask_snippet(token),
                }
            )

    if not candidates:
        return {
            "risk_level": "low",
            "action": "allow",
            "detections": [],
            "redacted_text": text,
            "reason_codes": [],
        }

    # Sort by start offset, then higher severity, higher category priority, and longer match
    candidates.sort(
        key=lambda c: (
            c["start"],
            -SEVERITY_ORDER[c["severity"]],
            -CATEGORY_PRIORITY[c["category"]],
            -(c["end"] - c["start"]),
        )
    )

    accepted: list[dict[str, Any]] = []
    for span in candidates:
        if not accepted:
            accepted.append(span)
            continue
        prev = accepted[-1]
        if span["start"] >= prev["end"]:
            accepted.append(span)
        else:
            prev_score = (SEVERITY_ORDER[prev["severity"]], env_len := prev["end"] - prev["start"])
            curr_score = (SEVERITY_ORDER[span["severity"]], span["end"] - span["start"])
            if curr_score > prev_score:
                accepted[-1] = span

    # Produce redacted_text (secrets & PII replaced; prompt injection left flagged or neutralized)
    parts: list[str] = []
    cursor = 0
    for span in accepted:
        parts.append(text[cursor : span["start"]])
        parts.append(span["placeholder"])
        cursor = span["end"]
    parts.append(text[cursor:])
    redacted_text = "".join(parts)

    has_prompt_injection = any(s["category"] == "prompt_injection" for s in accepted)
    has_secret = any(s["category"] == "secret" for s in accepted)
    has_high = any(s["severity"] == "high" for s in accepted)

    if has_prompt_injection:
        risk_level = "high"
        action = "block"
    elif has_secret:
        risk_level = "high"
        action = "redact"
    elif has_high:
        risk_level = "high"
        action = "redact"
    else:
        risk_level = "medium"
        action = "redact"

    reason_codes: list[str] = []
    for span in accepted:
        if span["reason_code"] not in reason_codes:
            reason_codes.append(span["reason_code"])

    detections = [
        {
            "reason_code": s["reason_code"],
            "category": s["category"],
            "label": s["label"],
            "severity": s["severity"],
            "replacement": s["placeholder"],
            "masked_match": s["masked_preview"],
        }
        for s in accepted
    ]

    return {
        "risk_level": risk_level,
        "action": action,
        "detections": detections,
        "redacted_text": redacted_text,
        "reason_codes": reason_codes,
    }


# --- URL Risk Checker ---

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "rb.gy",
    "ow.ly",
    "rebrand.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "xyz",
    "click",
    "icu",
    "work",
    "rest",
}

DANGEROUS_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".msi", ".vbs", ".hta")
ARCHIVE_EXTENSIONS = (".zip", ".iso", ".img", ".rar", ".7z")

LOOKALIKE_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "paypa1": {"paypal.com"},
    "google": {"google.com", "googleapis.com"},
    "g00gle": {"google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "azure.com"},
    "micr0soft": {"microsoft.com"},
    "amazon": {"amazon.com", "amazon.in", "amazonaws.com"},
    "amaz0n": {"amazon.com"},
    "apple": {"apple.com", "icloud.com"},
    "app1e": {"apple.com"},
    "github": {"github.com", "githubusercontent.com"},
    "g1thub": {"github.com"},
    "openai": {"openai.com", "chatgpt.com"},
    "0penai": {"openai.com"},
}


def _base_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname.lower()


def check_url_guardrails(raw_url: str) -> dict[str, Any]:
    target = (raw_url or "").strip()
    if not target:
        return {
            "risk_level": "medium",
            "action": "warn",
            "reasons": ["EMPTY_URL: URL is empty"],
            "reason_codes": ["EMPTY_URL"],
        }

    reasons: list[str] = []
    reason_codes: list[str] = []
    max_risk = "low"

    def elevate(level: str, code: str, message: str) -> None:
        nonlocal max_risk
        if SEVERITY_ORDER[level] > SEVERITY_ORDER[max_risk]:
            max_risk = level
        if code not in reason_codes:
            reason_codes.append(code)
        reasons.append(f"{code}: {message}")

    lower = target.lower()
    for scheme in ("javascript:", "data:", "vbscript:", "file:"):
        if lower.startswith(scheme):
            elevate("high", "DANGEROUS_SCHEME", f"Executable or local URI scheme '{scheme}' detected")
            return {
                "risk_level": "high",
                "action": "block",
                "reasons": reasons,
                "reason_codes": reason_codes,
            }

    normalized = target if "://" in target else f"http://{target}"
    parsed = urlsplit(normalized)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path_lower = (parsed.path or "").lower()

    if scheme not in ("http", "https") or not hostname:
        elevate("high", "MALFORMED_URL", "Invalid URL host or unsupported protocol")
        return {
            "risk_level": "high",
            "action": "block",
            "reasons": reasons,
            "reason_codes": reason_codes,
        }

    if "@" in parsed.netloc:
        elevate("high", "CREDENTIAL_SPOOF_AT", "URL contains '@' authority spoofing or embedded credentials")

    # IP-literal check
    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(hostname.strip("[]"))
        is_ip = True
        if not ip_obj.is_loopback:
            elevate("high", "IP_LITERAL_HOST", f"Direct IP-literal host ({hostname}) used instead of domain name")
    except ValueError:
        pass

    # Punycode / IDN homograph check
    if "xn--" in hostname or any(ord(ch) > 127 for ch in hostname):
        elevate("high", "PUNYCODE_LOOKALIKE", "Punycode or non-ASCII homograph hostname detected")

    if not is_ip:
        base = _base_domain(hostname)

        if base in URL_SHORTENERS or hostname in URL_SHORTENERS:
            elevate("medium", "URL_SHORTENER", f"Obfuscated shortener domain ({base}) hides final destination")

        if "." in hostname:
            tld = hostname.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                lvl = "high" if tld in {"zip", "mov"} else "medium"
                elevate(lvl, "SUSPICIOUS_TLD", f"High-risk or deceptive TLD (.{tld})")

        for token, allowed_domains in LOOKALIKE_BRANDS.items():
            if token in hostname and base not in allowed_domains:
                elevate(
                    "high",
                    "LOOKALIKE_DOMAIN",
                    f"Lookalike or brand-impersonating hostname matching '{token}' on '{base}'",
                )
                break

    if path_lower.endswith(DANGEROUS_EXTENSIONS):
        ext = "." + path_lower.rsplit(".", 1)[-1]
        elevate("high", "SUSPICIOUS_EXTENSION", f"Direct executable download extension ({ext})")
    elif path_lower.endswith(ARCHIVE_EXTENSIONS):
        ext = "." + path_lower.rsplit(".", 1)[-1]
        elevate("medium", "ARCHIVE_DOWNLOAD", f"Archive payload link ({ext}) requires caution")

    is_local = hostname in {"localhost", "127.0.0.1", "::1"}
    if scheme == "http" and not is_local:
        if any(w in lower for w in ("login", "signin", "verify", "password", "bank", "token", "account")):
            elevate("high", "INSECURE_HTTP_LOGIN", "Unencrypted HTTP URL carrying login/credential keywords")
        else:
            elevate("medium", "UNENCRYPTED_HTTP", "Unencrypted HTTP URL")

    if max_risk == "high":
        action = "block"
    elif max_risk == "medium":
        action = "warn"
    else:
        action = "allow"

    return {
        "risk_level": max_risk,
        "action": action,
        "reasons": reasons,
        "reason_codes": reason_codes,
    }
