# SOP: Module-to-Test & Packaging Parity (`docs/SOP-MODULE-TEST-PARITY.md`)

Standard operating procedure for adding, extracting, or maintaining Python modules in `cicd-prescan-guard`—specifically motivated by repeated coverage gaps after extracting companion modules such as [`auth_rbac_tokens.py`](../auth_rbac_tokens.py) and [`contract_schemas_helpers.py`](../contract_schemas_helpers.py).

## 1. Trigger & Scope

Run this procedure whenever you:

- Add a new root Python module (`*.py`) or repository CLI script (`scripts/*.py`).
- Extract helpers or security-critical logic out of an existing module (for example splitting `Principal`, `mint_signed_token`, and `verify_signed_token` into [`auth_rbac_tokens.py`](../auth_rbac_tokens.py)).
- Modify `pyproject.toml` `[tool.setuptools].py-modules` or any test file under `tests/`.

Automated CI enforcement runs on every `push` to `main`, every `pull_request`, and manual `workflow_dispatch` via [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) lines 32–33 (`python3 -B scripts/module_test_parity.py --repo .`).

## 2. Enforced Rules (`scripts/module_test_parity.py`)

| Rule ID | Trigger | Live Enforcement Location |
| --- | --- | --- |
| `MOD-TEST-01` | Any root `*.py` or `scripts/*.py` module lacks a direct `tests/test_*.py` AST import with at least one active (non-unconditionally-skipped) `unittest.TestCase` `test_*` method (comments, strings, and relative imports do not satisfy coverage; same-stem root/script collisions require explicit `scripts.<stem>` import). | [`scripts/module_test_parity.py`](../scripts/module_test_parity.py) lines 457–499 |
| `MOD-AUTH-01` | When [`auth_rbac_tokens.py`](../auth_rbac_tokens.py) is present, [`tests/test_auth_rbac_tokens.py`](../tests/test_auth_rbac_tokens.py) must exist, directly import `auth_rbac_tokens`, define active `TestCase` `test_*` methods, and reference `Principal`, `mint_signed_token`, and `verify_signed_token` in non-skipped code. | [`scripts/module_test_parity.py`](../scripts/module_test_parity.py) lines 30–36, 360–398 |
| `MOD-PKG-01` | `[tool.setuptools].py-modules` in [`pyproject.toml`](../pyproject.toml) must list valid root module identifiers, every listed module must exist, and every root module transitively imported by a listed module must also be listed. | [`scripts/module_test_parity.py`](../scripts/module_test_parity.py) lines 281–357 |
| `MOD-SYNTAX-01` | Every root `*.py`, `scripts/*.py`, and `tests/*.py` file must be readable UTF-8 without NUL bytes and compile cleanly via `ast.parse` + `compile(..., "exec")`. | [`scripts/module_test_parity.py`](../scripts/module_test_parity.py) lines 150–175 |
| `MOD-PATH-01` | Symlinks, non-regular entries (such as directories named `*.py`), or resolved paths escaping `--repo` are refused fail-closed without following symlinks. | [`scripts/module_test_parity.py`](../scripts/module_test_parity.py) lines 98–147 |

## 3. Step-by-Step Procedure

1. **Keep modules stdlib-only and offline:** Confirm [`pyproject.toml`](../pyproject.toml) retains `dependencies = []` and the new or extracted module imports Python `3.11+` stdlib only.
2. **Update packaging and hook bundling when shipped:**
   - Add any new root module imported by shipped scanner/companion code to `[tool.setuptools].py-modules` in [`pyproject.toml`](../pyproject.toml).
   - If the module is imported directly or transitively by [`prescan_guard.py`](../prescan_guard.py), add it to [`install_prescan_guard.py`](../install_prescan_guard.py) and verify [`tests/test_installer_companion_imports.py`](../tests/test_installer_companion_imports.py).
3. **Add direct characterization & negative-path tests:**
   - Create or update `tests/test_<module>.py` importing the module directly (for example [`tests/test_auth_rbac_tokens.py`](../tests/test_auth_rbac_tokens.py) lines 1–636 for [`auth_rbac_tokens.py`](../auth_rbac_tokens.py) lines 21–141, and [`tests/test_contract_schemas_helpers.py`](../tests/test_contract_schemas_helpers.py) for [`contract_schemas_helpers.py`](../contract_schemas_helpers.py)).
   - Pin happy paths, input validation order, type/boundary rejections (booleans vs ints, empty/whitespace/NUL strings, malformed payloads, symlinks/containment), and build any synthetic secret strings at runtime so [`tests/test_publishable_tree.py`](../tests/test_publishable_tree.py) passes.
4. **Run the verification gate locally:**
   ```bash
   python3 -B scripts/module_test_parity.py --repo .
   python3 -B -m unittest discover -s tests -v
   python3 -B prescan_guard.py --repo . --mode full --strict --sarif self-scan.sarif
   ```
   Confirm `scripts/module_test_parity.py` exits `0` (`findings=0`), all `unittest` cases pass, and the strict self-scan produces `0` findings (`self-scan.sarif` deleted after verification).
5. **Confirm CI wiring:** Verify [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) lines 32–33 runs `scripts/module_test_parity.py --repo .` and [`tests/test_module_test_parity.py`](../tests/test_module_test_parity.py) passes.

## 4. Exit Codes (`scripts/module_test_parity.py`)

- `0`: All parity, syntax, path-containment, packaging-closure, and auth-token characterization checks passed (`findings=0`).
- `1`: One or more findings (`MOD-TEST-01`, `MOD-AUTH-01`, `MOD-PKG-01`, `MOD-SYNTAX-01`, `MOD-PATH-01`).
- `2`: Invalid CLI arguments or invalid/missing/symlinked `--repo` path (`scripts/module_test_parity.py` lines 81–95, 510–517).
