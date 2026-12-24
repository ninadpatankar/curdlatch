# Contributing to Handoff Gate

Start with a specific reproducible issue and the documented limitations. For changes, include a small synthetic reproducer, tests for expected and failure behavior, and a concise rationale. Never submit personal data, secrets, or third-party proprietary material.

```sh
python -m venv .venv
# Activate the virtual environment using your platform’s instructions.
python -m pip install .
python -m unittest discover -s tests -v
python evals/run.py
```

AI-assisted contributions are welcome when disclosed, reviewed, and reproducible. Avoid speculative bulk changes. See SECURITY.md for private vulnerability reporting.
