# Self Cyber Home — Phase 1 Specification

Personal, local-first security guardrail stack running strictly on loopback (`127.0.0.1:8000`).

## Scope
1. **Backend (`backend/`)**: FastAPI + SQLite (`guard_state`, `events`, `audit_logs` with SHA-256 hash chaining + `GET /api/audit/verify`).
2. **Guard Toggle**: `GET /api/guard/status` and `POST /api/guard/toggle` (`GUARD: ON / OFF`).
3. **Guardrails & Telemetry**:
   - `POST /api/check/text` (API keys, PII, prompt injection + automatic redaction)
   - `POST /api/check/url` (phishing lures, dangerous schemes, raw IPs, punycode, credential spoofing)
   - `GET /api/system/snapshot` (live `psutil` host telemetry)
4. **Dashboard (`frontend/`)**: Single React + Vite dashboard with 4 sections (Top bar ON/OFF + hash-chain badge, Quick Guard Tester, System Telemetry, Audit Log Table).
5. **Browser Extension (`extension/`)**: Chrome Manifest V3 extension checking `guard/status` and warning/redacting on paste for `chatgpt.com`, `gemini.google.com`, and `perplexity.ai`.
6. **Tests (`backend/tests/`)**: `pytest` suite verifying guardrails and cryptographic hash-chain tamper detection.
