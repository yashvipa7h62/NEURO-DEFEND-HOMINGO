# Judge demo script (5–7 minutes)

1. Start the app and sign in as `demo-admin` / `NeuroDemo!2026`.
2. Show the SOC overview: counts and severity distribution are read from SQLite, with a synthetic live-looking event feed.
3. Open Event Monitor and inject `failed_login` from `203.0.113.99` with failed count `2`; show LOW. Repeat with `4`, `7`, and `10` to demonstrate MEDIUM, HIGH, and CRITICAL thresholds.
4. Open the incident and show the five separate agent traces. Point out that each trace explicitly says `deterministic-fallback`.
5. Open Approval Queue. Show that HIGH/CRITICAL events create PENDING approvals. Approve one and explain that the result is a database-only simulated action. Reject another with a reason.
6. Show Audit History and the approval hash. Demonstrate that the rejection reason and simulated execution are auditable.
7. Switch to Personal Cyber Protection. Analyze a synthetic suspicious link/message and show that no external reputation check is claimed. Test a password and explain that it is not stored.
8. Optional: launch `python mcp_server.py` and connect an MCP-compatible client to demonstrate the six actual MCP tools.

Suggested judge talking point: “The key safety feature is not just detection; the Response Agent cannot act. The human approval is tied to a SHA-256 payload, expires, requires an idempotency key, and only records a simulated action.”
