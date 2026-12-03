# Security Policy

## Scope and Guarantee

`cicd-prescan-guard` statically inspects workflows, dependency manifests, and
source files without executing scanned repository code or installing target
dependencies. A clean pass reduces supply-chain and CI/CD exposure against the
implemented NSA/CISA controls, but is not a guarantee against novel zero-days,
compromised external runners, or out-of-band credential theft.

## Supported Versions

Only the latest release on `main` receives security fixes and rule updates.

## Reporting a Vulnerability or Bypass

If you discover a scanner bypass, regex false negative, or vulnerability:

1. Reproduce it with a **minimal, inert synthetic snippet** (never post live
   credentials, private keys, private repository names, or executable payloads
   in public issues).
2. Use GitHub Private Vulnerability Reporting if enabled on the repository, or
   open a sanitized report describing the rule ID (`NSA-*`) and minimal test case.
