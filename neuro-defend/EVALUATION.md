# Evaluation and verification

## Implemented

- Personal and organization modes in one responsive application.
- Six event types and exact failed-login severity thresholds.
- SQLite persistence and synthetic seed data.
- Five structured agent traces, bounded deterministic single-attempt execution, explicit fallback labels.
- Human approval with hash binding, expiry, rejection reason, idempotency, audit events, and simulation-only execution.
- Role-based login/session checks, scrypt password hashing, CSRF on state-changing SOC/approval endpoints, basic login rate limiting.
- Official MCP Python SDK server with six typed tools and input validation.
- PWA manifest/service worker and Windows scripts.

## Automated tests

Run `pytest -q` in the project environment. The suite covers threshold boundaries, password hashing, authentication, invalid event types, incident creation, agent workflow traces, URL-analysis safety labels, approval rejection, simulated approval, and idempotency.

## Known gaps / future work

- Agent retry/timeout framework is a bounded local execution wrapper, not a distributed agent runtime. Ollama is optional and only augments the Explanation Agent when `OLLAMA_ENABLED=true`; unavailable or timed-out calls retain the deterministic fallback.
- The audit chain is application-level tamper evidence, not immutable external WORM storage.
- No external reputation feeds, live SIEM/EDR telemetry, enterprise SSO, email alerts, or production deployment manifests.
- CSRF protection is applied to state-changing SOC and approval endpoints; login is protected by SameSite session behavior and rate limiting.

## MCP runtime verification note

The MCP server source imports `FastMCP` from the official `mcp` Python SDK and defines the six MCP tools. The SDK was not preinstalled in the build environment, and outbound package installation was unavailable, so the MCP stdio runtime could not be launched or integration-tested in this environment. It is declared in `requirements.txt` and is installed by `install.bat` on a network-connected Windows machine. Do not treat MCP runtime execution as verified until `python mcp_server.py` starts successfully after dependency installation.
