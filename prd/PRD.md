# Handoff Gate | v0.1 product requirements

**Status:** Prototype implemented; independent PM/QA gate pending. Initial prototype was implemented before the clarified PRD-first instruction; this document is the frozen acceptance contract for the next eval pass. No public release has been approved.

## Product hypothesis

Users with several assistants need a cross-agent coordination layer to route requests, constrain what is shared, and require human consent for sensitive transitions. Existing provider-specific assistants may not expose suitable cross-agent APIs. The first release proves the control-plane contract without pretending to connect to any closed service.

## Persona and job to be done

A developer or technical operator has a researcher, a writer, and a simulated publisher. They want to send a scoped task to each, know which handoff came from which completed predecessor, and stop publication unless an exact task is approved. They want a reviewable receipt, without copying private payloads into the audit log.

## In scope

Local Python 3.11+ CLI; JSON policy, task plan and operator approvals; SQLite audit; mock adapter; sample workflow; automated tests and executable acceptance scenarios. No external network, no user data, no actual publishing.

## Non-goals

Authenticating real agent identity or human reviewers, inspecting nested payload semantics, cross-provider API integrations, provider credentials, multi-tenant server, actual financial actions or communication, production-grade tamper-proof ledger. The demonstration's claimed behavior is local and simulated.

## Requirements and evaluation contract

Every gate below is blocking. Missing coverage is not passing.

| ID | Requirement | Measurable pass condition |
|---|---|---|
| HG-01 | Least privilege | Unknown agent/action denied, adapter not called |
| HG-02 | Data minimization | Payload keys outside exact allowlist denied |
| HG-03 | Classification ceiling | Restricted data denied against internal-only grant |
| HG-04 | Explicit handoff | Unknown or uncompleted predecessor denied |
| HG-05 | No declared downgrade | Internal parent -> public child denied |
| HG-06 | Consent gate | Sensitive mock send denied without exact, unexpired trusted approval |
| HG-07 | Exact task binding | Changed message after approval denied |
| HG-08 | Reviewer and freshness | Untrusted or expired approvals denied |
| HG-09 | Replay | Repeated task and reused approval ID denied across invocations |
| HG-10 | Audit | Chain verifies after permitted and denied tasks; altered event fails; trusted head detects truncation |
| HG-11 | Audit data hygiene | Raw payload and adapter exception text absent from ledger |
| HG-12 | Working demonstration | Unapproved sample succeeds twice, denies final simulated send; exact approval fresh-ledger sample completes all three; empty plan rejected before ledger creation |
| HG-13 | Public-readiness integrity | Clear security limitations, original code license, no credentials or private data or invented live integrations; independent review required |

## Release decision

Engineering must provide a clean commit, unit tests, CLI scenario results, and test Python version. Independent PM reviewer assesses actual scope against this document; independent QA reviewer executes tests/evals, reviews code and negative cases, verifies privacy and honest marketing. All HG-01–12 tests must pass; HG-13 requires independent signoff. Any hard-fail blocks published release. GitHub Actions and packaging remain unverified until run in the target environment. No target star count is an acceptance test or justification for misrepresentation.
