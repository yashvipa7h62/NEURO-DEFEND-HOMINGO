# Architecture

```text
Browser / PWA
  ├── Personal Cyber Protection (local rule-based analysis)
  └── Organization SOC UI
          │ same-origin JSON API + signed session + CSRF token
          ▼
      FastAPI application
          ├── Authentication / role checks / rate limiting
          ├── Deterministic detection engine
          ├── Five-agent workflow + structured trace records
          ├── Approval gate (payload hash, expiry, idempotency)
          └── Audit hash chain
                  │ SQLAlchemy
                  ▼
               SQLite

MCP-compatible client ── stdio ── Official MCP SDK server ── same SQLite
```

## Data model

- `users`: username, scrypt password hash, role.
- `security_events`: timestamped typed telemetry, severity, source, description, investigation status, metadata.
- `incidents`: event correlation and status.
- `agent_traces`: ordered agent input/output, provider label, attempts, duration.
- `approvals`: immutable-by-policy payload, SHA-256 hash, state, expiry, decision and execution timestamps.
- `audit_records`: actor/action/target/details, previous hash, and chained SHA-256 digest.
- `idempotency_records`: unique request key and stored result.

## Agent flow

1. Planner emits an investigation plan and safe tool selection.
2. Investigator records observed evidence and uncertainty.
3. Reviewer checks deterministic severity and policy boundaries.
4. Response proposes `mark_source_for_manual_review` in demo mode. It cannot execute.
5. Explanation produces plain-language impact and next steps.

Each agent execution is stored as a trace and explicitly tagged `deterministic-fallback`. A high/critical event also creates a pending approval. A human decision is required to record a simulated execution.

## Approval state machine

`PENDING → APPROVED → EXECUTED` or `PENDING → REJECTED`; expiration moves pending requests to `EXPIRED`. Payload hash is recalculated before decision. Decisions require a unique idempotency key. The response is a database-only demo record and has no external side effect.

## API surface

- Auth: `POST /api/login`, `POST /api/logout`, `POST /api/register`, `GET /api/me`
- SOC: `GET /api/dashboard`, `GET/POST /api/events`, `GET /api/incidents`, `GET /api/incidents/{id}`
- Agents/approvals/audit: `GET /api/agents`, `GET /api/approvals`, `POST /api/approvals/{id}/decision`, `GET /api/audit`
- Personal: `POST /api/personal/analyze-url`, `POST /api/personal/analyze-message`, `POST /api/personal/password-check`, `GET /api/personal/checklist`
- Health: `GET /api/health`

All API data comes from SQLite except per-request personal analysis. MCP tools are distinct MCP tools, not REST endpoints presented as MCP.
