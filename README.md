# CurdLatch

Formerly a private agent-handoff control prototype; this new name is provisional until final public review.

> **Project status:** early, AI-assisted, human-directed local prototype. Independent local QA accepted the narrow scope (31 original unit tests plus 4 provenance tests; 12 executable acceptance checks (pre-rename historical scope)). Pre-rename private hosted CI passed the synthetic scope on Python 3.11, 3.12 and 3.13. Package distribution, live integrations and production deployment remain unverified. See [validation and limitations](docs/LOCAL-VALIDATION.md).

**An agent for agents, with consent as a first-class control.**

As personal and enterprise assistants multiply, orchestration is no longer just about choosing the next model. It is about deciding who may perform an action, what information may cross the boundary, and who approved it. CurdLatch is an executable, provider-neutral **local prototype** of that control plane.

## What works now

- Default-deny capability grants scoped to a named agent, exact action, and maximum data classification.
- Payload field allowlists; unauthorized fields are rejected before adapter execution.
- Exact-task approval records with trusted reviewer allowlist, expiration, and durable single-use IDs.
- Explicit handoff provenance: a downstream task must reference a completed parent and cannot downgrade its declared classification.
- SQLite metadata-only, hash-chained audit events. A separately stored trusted head can detect truncation.
- Mock adapter and deterministic Python tests, without network credentials or runtime dependencies.

This is deliberately **not** a connector to any closed assistant product, not an identity service, and not a production-grade security boundary. Every demo dispatch is a no-op simulation. The name is provisional.

## 60-second demo

Python 3.11+; no third-party runtime dependencies.

```sh
python -m curdlatch run --policy examples/policy.json --plan examples/plan.json --db demo.db
# Two permitted tasks complete; the unapproved send is denied (exit code 2).
python -m curdlatch events --db demo.db
python -m curdlatch verify --db demo.db
```

The demo plan simulates research, drafting and publishing. The ledger records the approval gate but never stores the plan payload or an adapter's exception text.

To see an exact-task approval, inspect `examples/approved-task.json` before producing its digest:

```sh
python -m curdlatch digest examples/approved-task.json
```

Copy that digest into a **trusted local operator-controlled** JSON approval list:

```json
[{
  "id": "review-1",
  "approver": "reviewer",
  "task_digest": "<digest from reviewed task>",
  "expires_at": "<future ISO-8601 UTC timestamp>"
}]
```

Save it as `approvals.json` and run on a **fresh** ledger (task IDs and approval IDs cannot be reused):

```sh
python -m curdlatch run --policy examples/policy.json --plan examples/plan.json --approvals approvals.json --db approved-demo.db
```

Here, all three tasks complete; the final task still performs no external send. An approval with an altered payload or an expired timestamp cannot authorize dispatch. Verify against a previously trusted head with `--expected-head`.

## Architecture

```text
                   trusted operator
                    policy + approvals
                           |
                           v
Untrusted task JSON -> policy broker ---- metadata ledger
                            |             SQLite + hash chain
               validated capability
                            |
                            v
                      mock adapter
```

A policy selects the adapter, not the request. CLI JSON input files are limited to 1 MiB and a run requires a nonempty task plan. Task payloads cannot self-approve, configure an adapter, or grant permissions. Explicit handoff IDs establish provenance; no adapter outputs are automatically transferred into another task. A selected classification and field names are not a content-level DLP system.

## Development

```sh
python -m unittest discover -s tests -v
# Optional local installation:
python -m pip install .
curdlatch --help
```

Run the black-box acceptance matrix with `python evals/run.py --output evals/latest.json`. The [PRD](prd/PRD.md) defines the release requirements; the engineering run is not independent QA.

This rename candidate requires its own private hosted CI and independent approval. The pre-rename historical CI is not a new release certificate.

## Roadmap and security

See [SECURITY.md](SECURITY.md) for limitations and production release gates. Next milestones: authenticated reviewer assertions, adapter isolation, idempotent outbox, and one official protocol implementation backed by public documentation and conformance tests. Real provider support should be added only when the provider publishes an appropriate API and access is authorized.

## License

Original source is MIT-licensed. No vendor SDK, credentials, copied product internals or external user data are included.

Ledger inspection uses read-only SQLite access and rejects missing, unrelated, empty, malformed and mismatched-schema databases without initializing them. The simulator accepts ordinary durable database paths only, not memory or SQLite URI special forms. Existing operator-owned valid ledgers are trusted; use a fresh path for new ledgers. This is not a production concurrency/isolation claim.
