# `cicd-prescan-guard`

**100% Free, Zero-Dependency, MIT Open-Source NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate.**

> Built so no developer, founder, or small team has to learn supply-chain security the hard way. Run it locally before every `git push` or in GitHub Actions on every PR — no accounts, no paid SaaS, no external packages, MIT forever.

Companion open-source repository: **[`DeployStarshipMatt/font-worm-guard`](https://github.com/DeployStarshipMatt/font-worm-guard)** (static Git upload guard blocking maliciously crafted font containers and repository worm droppers).

---

## Why This Exists

Modern compromises rarely slip in through a single loud bug — they arrive through **unpinned GitHub Actions (`@v4` tag hijacking)**, **over-privileged `GITHUB_TOKEN` scopes**, **`pull_request_target` poisoned pipeline execution (PPE)**, **`${{ github.event.* }}` shell injection**, **malicious `postinstall` hooks**, **disabled TLS verification (`verify=False`)**, **committed API keys/PEMs**, and **tampered CI scripts**.

`cicd-prescan-guard` distills core controls from NSA/CISA's published cybersecurity advisories into a single fast (<150ms), pure Python 3.11+ stdlib gate.

## Implemented NSA / CISA Controls

| Rule ID | Severity | Source Guidance | What It Catches |
| --- | --- | --- | --- |
| `NSA-GHA-01` | High | CISA/NSA *Defending CI/CD Environments* | Third-party GitHub Actions `uses:` not pinned to a 40-char commit SHA |
| `NSA-GHA-02` | High / Critical | CISA/NSA *Defending CI/CD Environments* | Workflows missing explicit `permissions:` or granting `permissions: write-all` |
| `NSA-GHA-03` | Critical | CISA/NSA *Defending CI/CD Environments* | Poisoned Pipeline Execution (`pull_request_target` checking out PR head ref) |
| `NSA-GHA-04` | Critical | CISA/NSA *Defending CI/CD Environments* | Untrusted `${{ github.event.* }}` / `github.head_ref` inside shell `run:` |
| `NSA-WS-01` | Critical | `nsacyber/Mitigating-Web-Shells` | Web-shell execution sinks, base64 eval droppers, `curl ... | sh` installers |
| `NSA-TLS-01` | High | `nsacyber/Mitigating-Obsolete-TLS` | Obsolete SSL/TLS (`TLSv1`, `SSLv3`) & disabled cert validation (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`) |
| `NSA-SEC-01` | Critical | NSA/CISA Credential Hygiene | Hardcoded AWS keys, GitHub tokens, Stripe live keys, PEM private keys |
| `NSA-SUP-01` | Critical / Medium | CISA/NSA Software Supply Chain | Malicious npm `preinstall`/`postinstall` downloaders & missing lockfiles |
| `NSA-RIM-01` | Critical | `nsacyber/RIM-Tool` (HIRS) | Missing or tampered critical CI/hook/manifest files vs SHA-256 RIM baseline |

---

## 30-Second Quick Start

### 1. Run Directly (Zero Install Required)

```bash
python3 prescan_guard.py --repo . --mode full --strict
```

Emit **OASIS SARIF v2.1.0** for GitHub Code Scanning / Security tab:

```bash
python3 prescan_guard.py --repo . --mode pr --strict --sarif prescan.sarif
```

Scan only files changed relative to `origin/main`:

```bash
python3 prescan_guard.py --repo . --mode pre-push --git-diff origin/main --strict
```

### 2. Install as a Local `git push` Blocker

Preserves any existing `pre-push` hook safely and installs a standalone copy into `.git/hooks/`:

```bash
python3 install_prescan_guard.py /path/to/your/repo
```

Pass `--with-workflow` to also drop a least-privilege workflow into `.github/workflows/nsa-prescan.yml`.

### 3. Add to Any GitHub Repository (`action.yml`)

```yaml
permissions:
  contents: read

jobs:
  prescan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: DeployStarshipMatt/cicd-prescan-guard@main # Pin to release commit SHA!
        with:
          mode: pr
          strict: "true"
          sarif-file: prescan-results.sarif
```

See [`examples/nsa-prescan.yml`](examples/nsa-prescan.yml) for a full workflow template.

### 4. Generate & Verify a SHA-256 Reference Integrity Manifest (`NSA-RIM-01`)

```bash
# Baseline critical CI workflows, hooks, lockfiles, and manifests:
python3 prescan_guard.py --repo . --generate-rim .rim-manifest.json

# Verify baseline in CI or pre-push (fails loudly on any tamper/missing file):
python3 prescan_guard.py --repo . --mode full --verify-rim .rim-manifest.json --strict
```

---

## Running the Test Suite

```bash
python3 -B -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE). Free forever for personal, open-source, and commercial use.
