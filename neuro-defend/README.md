# NEURO-DEFEND

**Intelligent Protection for Everyone** — Homingo Hack Days Edition 01 · B3: AI On-Call Engineer

A runnable cybersecurity prototype combining Personal Cyber Protection and an Organization Security Operations Center. It uses FastAPI, SQLite, a responsive browser UI, deterministic detection rules, a five-agent investigation workflow, human-gated simulated response actions, and a separate official MCP SDK server.

## Quick start (Windows 10/11)

1. Install Python 3.11 or newer from https://www.python.org/downloads/ and ensure the Windows Python launcher (`py`) is available. The installer uses `py` and does not require the `python` command.
2. Extract the ZIP to a writable folder.
3. Double-click `install.bat` (creates `.venv`, generates a private local `.env` session secret, and installs dependencies).
4. Double-click `run.bat`.
5. Open http://127.0.0.1:8000 in your browser.

The application loads the project-root `.env` file at startup. The installer creates it once; do not share or commit it. `run.bat` uses the virtual-environment Python directly and does not reinstall packages.

Or from PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Optional local model: install and start Ollama separately, pull a model such as `llama3.2`, set `OLLAMA_ENABLED=true` in `.env`, and configure `OLLAMA_URL` / `OLLAMA_MODEL`. Only the Explanation Agent uses the local model; calls have a short timeout and revert to deterministic fallback if unavailable. The UI and all core features work with Ollama disabled.

The database `neuro_defend.db` is created in the project working directory and persists across restarts. The app seeds synthetic records on first startup.

## Demo accounts

| Role | Username | Password |
|---|---|---|
| Admin | `demo-admin` | `NeuroDemo!2026` |
| Analyst | `demo-analyst` | `AnalystDemo!2026` |

These credentials are for local judging/demo only. Change or disable demo accounts before any deployment. Registration creates analyst accounts; only a trusted administrator should provision admin access directly in the database.

## Main features

- **Personal Cyber Protection:** local URL and message heuristics, password-strength feedback (password is never stored), account checklist, and safety guidance. Analysis is explicitly rule-based; URLs are never visited and no reputation service is queried. LOW is not a safety guarantee.
- **Organization SOC:** dashboard metrics from SQLite, event feed, incident list and investigation timeline, agent traces, approval queue, audit history, filtering, and synthetic event injection.
- **Detection:** failed-login thresholds are LOW 0–2, MEDIUM 3–4, HIGH 5–9, CRITICAL 10+. Other event categories have deterministic baseline severities.
- **AI On-Call Engineer:** Planner, Investigator, Reviewer, Response, and Explanation agents with structured JSON traces. Current default is deterministic fallback, not an LLM.
- **Approval safety:** high/critical incidents request approval; requests contain a canonical SHA-256 hash of the action payload and expire after 30 minutes. Rejections require a reason. Approval executes only a local demo record; it never changes a real endpoint, account, firewall, or network. Idempotency keys prevent repeated decisions.
- **MCP:** `mcp_server.py` uses the official Python MCP SDK and exposes read/analyze/request-approval tools. Tools do not bypass human approval.
- **PWA:** manifest and service worker support installation where the browser permits it.

## Optional MCP server

Install dependencies, then run in a separate terminal:

```powershell
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe mcp_server.py
```

It uses MCP stdio transport. Configure your MCP-compatible client to launch `python` with the absolute path to `mcp_server.py` as its argument. The six tools are `list_security_events`, `get_incident_details`, `analyze_security_event`, `get_approval_status`, `request_response_approval`, and `get_audit_history`.

## Tests

```powershell
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe -m pytest -q
```

## Configuration

`install.bat` generates `.env` with a cryptographically random `APP_SECRET`. The application loads this file before initializing the database and security modules. Keep `.env` private and never commit it. If you create `.env` manually, replace `APP_SECRET` with a long random value. Environment variables are read at process start. Defaults are intended for local demo only. `DATABASE_URL` may be set to another SQLAlchemy-supported database URL, although the documented and tested target is SQLite.

## Important limitations

This is a hackathon prototype, not a production SOC or managed detection and response service. Telemetry is synthetic unless explicitly injected by an operator. There is no external threat-intelligence verification, endpoint agent, SIEM connector, email gateway integration, or real-world response execution. The session cookie is signed; use HTTPS and `SESSION_HTTPS_ONLY=true` behind a correctly configured TLS reverse proxy for deployment. In-memory rate limiting is per process. The audit log is append-only by application convention and hash-linked, not tamper-proof against a database administrator. Review `SECURITY.md` before exposing the service.

**MCP verification note:** the MCP server source uses the official `mcp` SDK (`FastMCP`) and is included in `requirements.txt`. The SDK was not present in the build environment and package downloads were unavailable, so the MCP stdio process could not be runtime-tested here. Install dependencies on a network-connected machine and verify `.\.venv\Scripts\python.exe mcp_server.py` before connecting an MCP client.
