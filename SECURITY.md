# Security model and limitations

## Assets and trust assumptions

The local policy, approval file, SQLite database directory, Python process and adapter implementations are trusted operator-managed assets. The only untrusted input in scope is a task JSON object; its authors cannot choose the adapter or grant themselves additional authority. An approval file is **not** a digital signature, a UI consent proof, or cryptographic proof of the reviewer identity.

## Current controls and tests

| Threat | Control | Boundary |
| --- | --- | --- |
| Agent asks for a new capability | Exact agent/action policy match; default deny | Agent identity is declared in JSON, not authenticated |
| Sensitive fields sent to an adapter | Allowlist and declared classification ceiling | Nested content is not inspected; classification may be dishonest |
| Self-approved or altered task | Separate approval list, trusted reviewer allowlist, full task digest | Local approval files are trusted and unsigned |
| Replay | Durable consumed approval ID and task ID check | Local trusted SQLite; IDs unique within one database |
| Handoff to lower sensitivity | Parent completion and classification floor | Handoff is explicit; payload information flow is not tracked |
| Ledger modification | Chained event digests and optional trusted head | A local writer can recompute chain; external checkpoint required |
| Secrets in audit log | No payload or adapter exception recorded | Metadata identifiers must be non-sensitive |

## Not for production use

All included adapters are no-op mocks. Dispatch and approval consumption are transactional for the local simulator. A future external side effect cannot safely be treated as part of SQLite's transaction: a crash could make real delivery ambiguous. A production adapter requires a durable outbox, idempotency keys, bounded retry, reconciliation and post-action receipt. Do not point this prototype at real accounts, financial workflows, personal data or external communication services.

CLI JSON files are capped at 1 MiB each. This is a coarse local cap, not a complete resource budget. Existing operator-owned audit ledgers are trusted and can grow. Exact-task approvals bind the declared task but not the policy revision or resolved adapter: modifying trusted policy after approval can change its meaning. A production deployment also needs authenticated identities, signed review records with revocation and issuer validation bound to the resolved adapter and policy version, finer resource limits, schema validation of nested content, egress isolation, authorization on every endpoint, encrypted storage, external ledger checkpointing, retention controls and independent threat-model review.

Report vulnerabilities through the repository's Security tab when available; do not publish secrets or exploit details in issue bodies.

Inspection opens existing ledger files in SQLite read-only mode and requires the expected table schema; it does not initialize files. A preexisting unrelated or empty file is rejected by run as well as verify/events. Literal in-memory and URI-form database arguments are refused. The ledger directory and filesystem are trusted; no hostile concurrent writer or WAL sidecar safety guarantee is made.
Only the simulator's canonical SQLite table schema and canonical JSON event metadata are supported. Malformed paths or event rows are rejected with a generic diagnostic; no claim is made for malicious filesystem races or database writers.
