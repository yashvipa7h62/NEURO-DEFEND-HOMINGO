# Security notes and limitations

## Safety guarantees in this prototype

- Suspicious URLs are analyzed as strings only; they are not fetched, opened, resolved, or submitted to a third party.
- Password strength input is processed in memory for the current request only; it is not stored in SQLite or application logs.
- Response actions are simulation-only. No firewall, network, cloud, identity, endpoint, or user-account action is implemented.
- HIGH and CRITICAL incidents require an explicit authenticated human decision. Rejection requires a reason.
- Approval payloads are SHA-256 hashed and checked before decision. Approval expiry and idempotency are enforced in the database.
- Passwords use scrypt with a random salt. Session cookies are signed and use `HttpOnly` defaults from Starlette SessionMiddleware.
- Mutating browser requests require a CSRF token. Login/register endpoints have basic per-IP rate limiting.

## Deployment hardening required

1. Replace `APP_SECRET` with a cryptographically random secret and keep it out of source control.
2. Set `SESSION_HTTPS_ONLY=true` behind HTTPS. Do not expose the local demo server directly to the public internet.
3. Remove or rotate demo credentials and restrict account creation. The prototype registration endpoint always creates analyst accounts.
4. Add a production-grade rate limiter, reverse-proxy trusted-host policy, CSP/security headers, centralized secret management, backup and restore procedures, and monitoring.
5. Configure a database with appropriate access controls if moving beyond local SQLite.
6. Add independent audit-log signing/storage if tamper evidence against privileged database operators is required. The current hash chain stores each prior hash for verification but is not cryptographically anchored outside the database.
7. Validate and threat-model any future integrations before enabling them. MCP stdio tools should only be exposed to trusted local MCP clients.

## Explicit non-claims

The URL analyzer does not verify domain reputation, TLS, DNS, page content, or malware status. A LOW risk label is not proof of safety. Synthetic SOC data is not live telemetry. Deterministic agent output is not represented as LLM reasoning. The system is a prototype and has not undergone a third-party penetration test or compliance audit.
