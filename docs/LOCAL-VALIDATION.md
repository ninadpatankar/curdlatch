# Local validation

Source revision independently reviewed: `1aabc54ce5664bc39d3f078e36fd30fad8b5668a`. The release staging tree preserves its implementation and test files. All examples are synthetic.

- Python 3.12.16: 31/31 unit tests passed in a clean archived checkout.
- Executable acceptance evaluator exited 0. 12/12 independently verified checks.
- Independent QA and product review accepted **only the documented local prototype scope**.
- Packaging smoke was independently exercised using locally available build dependencies. Pre-rename private hosted CI passed the documented synthetic scope at commit 008261f3e143e970ecf5448164215cf708371020 (run 51602038845; 35/35 tests on Python 3.11, 3.12 and 3.13, 12 acceptance cases). Package registry distribution remains unverified.

Reproduce:

```sh
python -m pip install .
python -m unittest discover -s tests -v
python evals/run.py
curdlatch --help
```

The original builder evidence and QA handoff in this repository are historical. A pre-review pending status there is not evidence of a current failure. No production or real-world service assurance is claimed.

The renamed candidate requires its own independent review and private hosted CI. Historical evidence is not a current release certificate.
