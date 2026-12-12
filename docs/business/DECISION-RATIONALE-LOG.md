# Decision Rationale Log

Why `cicd-prescan-guard` is built the way it is, and what would change our minds. The [architecture decision records](../adrs/README.md) hold the technical detail.

All eight choices were already in the first commit, `ae5535d` (**Observed**). Dates are that commit's date in git (UTC-8). The reasons come from the linked files. The architecture records were written after the code, so whether their reasons were the original motive is **Inferred**.

## 1. Decisions

| ID | Date | Decision | Why | Source |
| --- | --- | --- | --- | --- |
| `DR-001` | 2026-12-02 | Use only Python's standard library | A security tool that installs other people's packages adds the same risk it is meant to catch. | [ADR-001](../adrs/ADR-001-zero-dependency-static-stdlib-scanner.md) |
| `DR-002` | 2026-12-02 | Check code at `git push`, and keep any hook already there | Problems are caught before they leave the machine. Overwriting a hook would break the user's own checks. | [ADR-002](../adrs/ADR-002-reversible-pre-push-hook-chaining.md) |
| `DR-003` | 2026-12-02 | Run on GitHub as a composite action | Users do not wait for a Docker image or depend on bundled Node.js packages. | [ADR-003](../adrs/ADR-003-composite-github-action-and-sarif-contract.md) |
| `DR-004` | 2026-12-02 | Write a security report, but do not upload it | Uploading needs extra GitHub permissions. Without it, the action only needs to read the code. | [ADR-003](../adrs/ADR-003-composite-github-action-and-sarif-contract.md) |
| `DR-005` | 2026-12-02 | Detect changed build files with plain SHA-256 fingerprints | Users can spot tampering without managing keys or adding packages. | [ADR-003](../adrs/ADR-003-composite-github-action-and-sarif-contract.md) |
| `DR-006` | 2026-12-02 | Scan this repository with its own rules in CI | The action has to meet the rules it enforces on others. | [ADR-003](../adrs/ADR-003-composite-github-action-and-sarif-contract.md) |
| `DR-007` | 2026-12-02 | Make no network calls, so usage is not tracked | People turn off checks that need downloads, accounts, or API keys. | [ADR-001](../adrs/ADR-001-zero-dependency-static-stdlib-scanner.md) |
| `DR-008` | 2026-12-02 | Keep it free under the MIT license | No developer, founder, or small team should have to learn supply-chain security the hard way. | [README.md](../../README.md), lines 5 and 103 |

## 2. What we gave up, and when to look again

"Proposed" marks a trigger that is suggested here and not recorded anywhere else.

| ID | Options turned down | What it costs us | Look again when |
| --- | --- | --- | --- |
| DR-001 | A full YAML parser, a Go or Rust program, or a wrapper around other scanners | Some unusual workflow syntax is not understood | Closing those gaps needs a real parser. Try a small standard-library one first |
| DR-002 | A shared hooks folder inside the repository, or running the scanner from where it was downloaded | Installed copies do not update themselves. Users must run the installer again | Users need the hook to check the commits being pushed, not just the current files |
| DR-003 | A Docker action or a JavaScript action | If the scan cannot start, the action fails with a confusing error and an empty `status` | Callers need a clear `FAIL` status in that case |
| DR-004 | Uploading from inside the action | Nothing appears in GitHub's Security tab unless users add an upload step | Proposed: several users ask for built-in upload |
| DR-005 | Signed fingerprints | Someone who can change the repository can also regenerate the fingerprints | Users ask for more lock files to be covered |
| DR-006 | None recorded | A rule that wrongly flags this repository fails its own CI | Proposed: false alarms here keep delaying fixes |
| DR-007 | Tracking users ([BUSINESS-PLAN.md](BUSINESS-PLAN.md), R-07) | Nobody can count real usage | Proposed: the owner decides to drop the offline promise |
| DR-008 | None recorded | No revenue | Proposed: the owner wants to sell something separate, such as support. The README promises the scanner stays free |

## 3. Adding a decision

Add a row to both tables. Use the date of the commit that made the change, and link the file that explains why. A technical decision also needs its own architecture decision record.
