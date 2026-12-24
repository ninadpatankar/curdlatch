# Local validation

The implementation at [`4cb408520e2dbd05aa6b8c390a70d5241015b3e8`](https://github.com/ninadpatankar/curdlatch/commit/4cb408520e2dbd05aa6b8c390a70d5241015b3e8) was independently reviewed. All examples are synthetic. [Hosted main CI, run 51668461197](https://github.com/ninadpatankar/curdlatch/actions/runs/51668461197) passed on Python 3.11.18, 3.12.16 and 3.13.18.

| Evidence | Result |
| --- | --- |
| Unit tests | 40/40 in each runtime |
| Executable acceptance checks | 12/12 in each runtime |
| Independent installed CLI checks | 53/53 locally, including nonmutation of invalid ledgers and historical valid-ledger compatibility |
| Two reproducible wheel builds per hosted runtime | All six produced SHA-256 `cc06b8791d457bbc0032906289e2368b38df80663fa3ecb5d277797f1a9fa956` |
| Fresh installed CLI and dependency check | Passed in each hosted runtime |

The hosted build evidence qualifies the exact reviewed environment for the documented source-only scope. It does not assert complete third-party license review, registry distribution, real provider integration or production-grade safety. The built wheels are validation evidence only; no binary artifact is published as part of this source release.

## Reproduce

```sh
python -m unittest discover -s tests -v
python evals/run.py
python -m pip install .
curdlatch --help
```

The earlier pre-rename implementation was reviewed at `1aabc54ce5664bc39d3f078e36fd30fad8b5668a` (31/31 original unit tests, 12 acceptance checks); its pre-rename hosted baseline at `008261f3e143e970ecf5448164215cf708371020` passed 35/35 tests and 12 acceptance checks. Historical builder evidence is not qualification of a later revision. The evaluator's emitted `independent_review=pending` and `release_gate=blocked_pending_independent_review` are intentionally builder-side placeholders; independent review is separate. A historical pending review status is not evidence of a current failure.

Release evidence applies only to the exact identified revision. No production or real-world service assurance is claimed.
