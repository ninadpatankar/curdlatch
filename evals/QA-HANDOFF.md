# Independent QA and PM handoff

Do not sign off based on engineering's narrative. In a fresh checkout:

1. Read `prd/PRD.md` and `SECURITY.md`. Confirm the scope is a mock-only local control plane, not a working connection to third-party assistants.
2. Run `python -m unittest discover -s tests -v` and `python evals/run.py`.
3. Inspect actual CLI behavior: `python -m handoff_gate run --policy examples/policy.json --plan examples/plan.json --db qa-demo.db` must return code 2, and events must show two completed tasks and a denied final mock send. Reproduce approved demo with fresh DB and independently computed digest.
4. Review malformed JSON behavior, empty plan rejection and 1 MiB input bound, approval binding/replay, classification ceiling, parent provenance, audit tamper detection and absence of raw payloads. Try independent adversarial input; record failures and severity.
5. Verify no secret/private user data or claims of real integrations; verify license and original ownership. HG-13 remains pending until reviewer signoff.
6. Record independent reviewer, exact commit, test verdicts, gaps and GO/NO-GO. Do not publish until all blocking gates pass. No runtime claims about real providers or production-grade security are accepted.

Engineering evidence is `evals/latest.json` (12/12 black-box pass, independent gate blocked) and 31/31 unittest tests on Python 3.12.16. GitHub CI, Python 3.11/3.13, package installation, actual third-party integration and production security have not been verified.
