# 09 · The advisory database

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Intermediate
needs: The scanner installed (tutorial 01)
learned: Refresh the advisory data from OSV or a signed bundle
learned: Know why the signature is checked before anything is read
learned: Point a scan at your own advisory data
-->

The malicious/vulnerable-package lists (tutorial 03) ship *with* the tool. A scan reads
them locally, and by default first asks OSV for what changed since they were built: the same
requests for everyone, naming nothing you scan (`--offline` makes no request at all). Intel
older than a week without that refresh makes the scan incomplete. This is how you keep the
local data fresh.

```
   SCAN TIME                              REFRESH TIME (separate, deliberate)
   ─────────                              ──────────────────────────────────
   the local data, plus OSV's changes     cordon-scanner advisories sync
   since it was built (unless --offline)  cordon-scanner advisories sync --bundle <url|dir>
```

## Two ways to refresh

```
  ┌─ TWO WAYS TO GET THE ADVISORY DATABASE ───────────────────────────────────────────────────────┐
  │ ┌─ A  BUILD FROM OSV ─────────────────────┐  ┌─ B  INSTALL A SIGNED BUNDLE ─────────────────┐ │
  │ │ ┌─ advisories sync ───────────────────┐ │  │ ┌─ advisories sync --bundle <url|dir> ─────┐ │ │
  │ │ │ 1  pull OSV's bulk export           │ │  │ │ 1  fetch a pre-built bundle, or read     │ │ │
  │ │ │ 2  rank and normalise per ecosystem │ │  │ │    one carried in a folder (tutorial 11) │ │ │
  │ │ │ 3  write local advisory data        │ │  │ └──────────────────────────────────────────┘ │ │
  │ │ └─────────────────────────────────────┘ │  │ ┌─ 2  BEFORE ANYTHING IS UNPACKED ─────────┐ │ │
  │ │                                         │  │ │ verify the Ed25519 signature             │ │ │
  │ │                                         │  │ │ against the PINNED release key           │ │ │
  │ │                                         │  │ └──────────────────────────────────────────┘ │ │
  │ │                                         │  │ ┌─ 3  THEN ────────────────────────────────┐ │ │
  │ │                                         │  │ │ extract, and digest-check every file     │ │ │
  │ │                                         │  │ └──────────────────────────────────────────┘ │ │
  │ └─────────────────────────────────────────┘  └──────────────────────────────────────────────┘ │
  └───────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────────┐
  │ Building from source reads OSV's per-ecosystem exports from                              │
  │ osv-vulnerabilities.storage.googleapis.com and, for RubyGems, the Ruby Advisory Database │
  │ (rubysec) from codeload.github.com -- the source bundler-audit and Trivy use, which      │
  │ carries Ruby advisories OSV does not. An advisory both sources carry is kept once.       │
  │ Nothing about the code you scan is sent to either.                                       │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

## Why the signature comes first

```
  ┌─ THE BUNDLE IS CHECKED BEFORE A SINGLE BYTE IS UNPACKED ─────────────────────┐
  │ ┌─ WHY ────────────────────────────────────────────────────────────────────┐ │
  │ │ A vulnerability database is a high-value target: water it down and every │ │
  │ │ scan that trusts it goes quiet. The verify-only Ed25519 is vendored into │ │
  │ │ the tool, so refreshing needs no third-party crypto dependency.          │ │
  │ └──────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ 1 ──────┐  ┌─ 2 ───────────┐  ┌─ 3 ──────────┐  ┌─ 4 ──────┐  ┌─ 5 ─────┐ │
  │ │ download │  │ VERIFY        │  │ safe-extract │  │ per-file │  │ install │ │
  │ │          │  │ THE SIGNATURE │  │              │  │ digest   │  │         │ │
  │ └──────────┘  └───────────────┘  └──────────────┘  └──────────┘  └─────────┘ │
  │ ┌─ IF STEP 2 FAILS ────────────────────────────────────────────────────────┐ │
  │ │ nothing is unpacked, and the old data is untouched                       │ │
  │ └──────────────────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────────────┘
```

## Point a scan at your own data

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ --advisories replaces the database for one scan with a single JSON file: a list of      │
  │ records in the shipped format (ecosystem, name, versions or introduced/fixed, severity, │
  │ malicious, id). An organisation's own list of banned releases works the same way:       │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ POINT A SCAN AT YOUR OWN DATA ─────────────────────────┐
  │ cordon-scanner scan .  --advisories org-advisories.json │
  └─────────────────────────────────────────────────────────┘
```

```json
[{"id": "ACME-1", "ecosystem": "npm", "name": "left-pad", "versions": ["1.3.0"],
  "severity": "high", "summary": "banned by the security team", "malicious": false}]
```

```
  ┌─ NOTE ─────────────────────────────────────────────────────────────────┐
  │ For an air-gapped site, carry the signed bundle instead (tutorial 11). │
  └────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ POINT A SCAN AT YOUR OWN DATA ───────────────────┐
  │ --only npm pypi        sync just these ecosystems │
  └───────────────────────────────────────────────────┘
```

Next: **[10 · CI & git hooks](10-ci-and-hooks.md)**.
