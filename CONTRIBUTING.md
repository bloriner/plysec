# Contributing to PlySec

Thanks for your interest. PlySec is a small open-source project; clear bug
reports and focused pull requests are the most helpful contributions.

## Development setup

```bash
git clone https://github.com/bloriner/plysec.git
cd plysec
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Running checks

```bash
.venv/bin/ruff check src/ tests/ api/
.venv/bin/pytest -v
.venv/bin/plysec scan ./demo_vulnerable_app
```

The demo app is intentionally vulnerable — a healthy run reports findings
there. Scanning `./src` should stay clean.

## Good first contributions

- New scanner rules with a test case (a sample file that should trigger the
  rule, and one that should not).
- False-positive fixes: include the smallest snippet that reproduces the
  problem.
- Documentation fixes and clearer remediation messages.

## Ground rules

- Scanner rules must be explainable: every finding should say what was found,
  why it matters, and what to do instead. No fear-based wording — PlySec
  reports inventory and readiness, it does not claim algorithms are "broken"
  without evidence.
- Do not add custom cryptographic constructions. The Vault composes vetted
  primitives from `cryptography`; keep it that way.
- Keep the CLI dependency-light. Web-only dependencies belong in the `web`
  extra, not the core install.

## Pull requests

- Keep PRs focused on one change.
- Add or update tests for behavior changes.
- CI (ruff + pytest + self-scan) must pass.
