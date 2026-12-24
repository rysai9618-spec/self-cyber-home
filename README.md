# Self Cyber Home

A lean, local-first personal cybersecurity guardrail & coach for Windows. Runs strictly on loopback (`127.0.0.1`) with zero cloud telemetry, zero Docker/MySQL overhead, and an explicit **GUARD: ON / OFF** switch.

## Threat Model
Self Cyber Home defends against everyday personal AI and browsing leaks:
- **Accidental Secret & PII Leakage:** API keys (`sk-...`, `AIza...`, `ghp_...`, AWS keys), hardcoded credentials, unknown high-entropy tokens (`DLP_HIGH_ENTROPY_TOKEN`), emails, phone numbers, PAN, Aadhaar, and SSNs pasted into AI chats or search bars.
- **Prompt Injection:** Override, system-prompt extraction, and guardrail-bypass instructions.
- **Risky Links & Downloads:** IP-literal hosts, URL shorteners, lookalike/punycode domains, executable downloads (`.exe`, `.ps1`, `.bat`, `.msi`, etc.), and document-to-executable disguises (`.pdf.exe`, `.docx.ps1`) without false-positives on versioned installers (`python-3.11.9-amd64.exe`).
- **Local Repo Exposure:** Exposed `.env` files (not gitignored) and hardcoded secret patterns inside allowlisted project folders inside your user home.
- **Log Tampering:** Silent modification or deletion of local audit history.

## Loopback-Only Architecture
```text
Browser (ChatGPT / Gemini / Perplexity / Google / Bing / DuckDuckGo)
   └── Chrome MV3 Extension (extension/)
          │  http://127.0.0.1:8000 (CORS + loopback middleware)
          ▼
FastAPI Backend (backend/app/main.py) ◄──► React + Vite Dashboard (127.0.0.1:5173)
   ├── DLP + Entropy + URL Guardrails (backend/app/guardrails.py)
   ├── Downloads Guard & Repo Hygiene (backend/app/watcher.py)
   ├── Host Telemetry via psutil (backend/app/telemetry.py)
   └── SQLite (backend/data/cyber_home.db): guard_state | events | audit_logs
```

- **Strict Loopback Binding:** FastAPI binds to `127.0.0.1:8000` and rejects non-local client addresses with `403`.
- **Single Toggle Gate:** When `GUARD: OFF`, text checks, URL checks, Downloads scans, Repo Hygiene scans, and Chrome MV3 listeners do nothing.
- **SHA-256 Hash-Chained Audit Ledger:** Every `audit_logs` row links `timestamp | event_type | actor | payload_hash | prev_hash` with SHA-256 from genesis (`0000...`). Editing or deleting any row breaks verification immediately.
- **Privacy Guarantee:** Raw secrets, raw passwords, and full user directory paths are **never** persisted to SQLite. Only sanitized reason codes, redacted previews, SHA-256 hashes, and basenames are stored.
- **False-Positive Control:** Add dummy/test strings (one per line, `#` comments allowed) to an optional `.guardignore` file at the repo root.

## Quickstart & Shutdown (Windows PowerShell)

Start both the backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:5173`):
```powershell
.\start.ps1
```
Stop both tracked processes cleanly:
```powershell
.\stop.ps1
```
Open the dashboard at `http://127.0.0.1:5173`.

### Load Chrome MV3 Extension
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. The extension syncs `GUARD: ON / OFF` automatically and shows a Shadow-DOM toast warning on risky pastes, submitted search queries, or external link clicks.

## CLI Checks & Tests
Verify the live SHA-256 audit hash chain (exits `0` if `Verified`, `1` if `Tampered`):
```powershell
.\backend\.venv\Scripts\python.exe backend\app\verify_chain.py
```
Run the standalone red-team self-test against synthetic leaks, entropy tokens, disguised extensions, path restrictions, and a temporary SQLite tamper copy (never touches the live DB):
```powershell
.\backend\.venv\Scripts\python.exe backend\app\self_test.py
```
Run the full `pytest` suite:
```powershell
$env:PYTHONPATH="backend"; .\backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```
