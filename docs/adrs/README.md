# Architecture Decision Records

This directory records the core architectural decisions behind `cicd-prescan-guard`, why each design was chosen over alternatives, and the explicit tradeoffs and boundaries of the current implementation.

## Index

| ID | Decision | Status | Primary Code Surfaces |
| --- | --- | --- | --- |
| [ADR-001](ADR-001-zero-dependency-static-stdlib-scanner.md) | Zero-Dependency Pure Python Stdlib Static Scanner Architecture | Accepted | [`prescan_guard.py`](../../prescan_guard.py), [`pyproject.toml`](../../pyproject.toml), [`SECURITY.md`](../../SECURITY.md) |
| [ADR-002](ADR-002-reversible-pre-push-hook-chaining.md) | Reversible Pre-Push Hook Chaining and Standalone Scanner Copy | Accepted | [`install_prescan_guard.py`](../../install_prescan_guard.py), [`docs/ROLLBACK.md`](../ROLLBACK.md) |
| [ADR-003](ADR-003-composite-github-action-and-sarif-contract.md) | Composite GitHub Action, SARIF v2.1.0 Output, and SHA-256 RIM Attestation | Accepted | [`action.yml`](../../action.yml), [`prescan_guard.py`](../../prescan_guard.py), [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), [`examples/nsa-prescan.yml`](../../examples/nsa-prescan.yml) |

## Authoring Conventions

- Number records sequentially (`ADR-NNN-short-kebab-title.md`).
- Ground every claim in the live repository code and tests; document known gaps and revisit triggers honestly instead of assuming future work is complete.
- Never alter an accepted ADR's history silently; supersede it with a new ADR that links back to the original record.
