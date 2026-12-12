# 04 · Reachability — cut noise without hiding anything

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Advanced
needs: The scanner installed (tutorial 01)
needs: A Go, PyPI or npm project with a known advisory
learned: Rank a vulnerability by whether its function is called
learned: Read reachable, unreachable and unknown, and what each allows
learned: Cut CVE noise without hiding a single finding
-->

The loudest complaint about scanners: a CVE in a package three levels down that
your code never touches, screaming at the same volume as one you call constantly.

```
  ┌─ 04 · REACHABILITY — CUT NOISE WITHOUT HIDING ANYTHING ───┐
  │ cordon-scanner scan . --reachability                      │
  └───────────────────────────────────────────────────────────┘
```

## The rule that keeps it honest

```
  ┌─ ANNOTATE, NEVER SUPPRESS ──────────────────────────────────────────────────────────┐
  │ An unreached finding is LOWERED and TAGGED, never dropped. Gate on 'reached         │
  │ only' if you want; the rest stay in the report where a reviewer can still see them. │
  └─────────────────────────────────────────────────────────────────────────────────────┘
```

## The decision

```
  ┌─ A VULNERABLE DEPENDENCY: DOES FIRST-PARTY CODE IMPORT IT? ────────────────────────────────────┐
  │ ┌─ YES  ·  IMPORTED ───┐  ┌─ NO: IS IT A DIRECT DEPENDENCY? ─────────────────────────────────┐ │
  │ │ severity kept        │  │ ┌─ YES  ·  UNKNOWN ───┐  ┌─ NO, TRANSITIVE  ·  NOT_IMPORTED ───┐ │ │
  │ │                      │  │ │ severity kept       │  │ severity LOWERED one step,          │ │ │
  │ │                      │  │ │                     │  │ and tagged                          │ │ │
  │ │                      │  │ └─────────────────────┘  └─────────────────────────────────────┘ │ │
  │ └──────────────────────┘  └──────────────────────────────────────────────────────────────────┘ │
  └────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Two rules you must not get wrong

```
  ┌─ TWO RULES REACHABILITY NEVER BREAKS ────────────────────────────────────────────────────────┐
  │ ┌─ UNKNOWN IS NOT UNREACHED ───────────────────────────────────────────────────────────────┐ │
  │ │ A direct dependency you don't see imported may be loaded dynamically, or under a         │ │
  │ │ name the distribution doesn't publish (beautifulsoup4 is imported as bs4).               │ │
  │ │ Import-checking can't rule that out, so it stays UNKNOWN and its severity does not move. │ │
  │ └──────────────────────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ MALWARE NEVER MOVES ────────────────────────────────────────────────────────────────────┐ │
  │ │ A compromised release must not be installed whether or not it is called.                 │ │
  │ │ Reachability only ever lowers a VULNERABILITY, never a malicious package.                │ │
  │ └──────────────────────────────────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────────────────────────────┘
```

## What it looks like

```
  ┌─ THE SAME TWO FINDINGS ────────────────────────────────────────────────────────────────┐
  │ ┌─ BEFORE ───────────────────────────┐  ┌─ AFTER  --reachability ────────────────────┐ │
  │ │ HIGH  CVE in leftpad (transitive)  │  │ MEDIUM  CVE in leftpad                     │ │
  │ │                                    │  │         "not imported by first-party code, │ │
  │ │                                    │  │          lowered rather than dropped"      │ │
  │ │ HIGH  CVE in requests (you import) │  │ HIGH    CVE in requests                    │ │
  │ │                                    │  │         "imported by first-party code"     │ │
  │ └────────────────────────────────────┘  └────────────────────────────────────────────┘ │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ This is the cheap, always-available import tier. Below it, for Go, PyPI and npm, Cordon │
  │ also asks whether the vulnerable function is called.                                    │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

Next: **[05 · Provenance & attestation](05-provenance-attestation.md)**.

## Go: is the vulnerable *function* called?

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ For Go, Cordon goes one level deeper. The Go vulnerability database names the functions │
  │ each advisory is about, and Cordon checks first-party code for calls to them:           │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

```bash
cordon-scanner scan . --reachability
```

```
  ┌─ GO: IS THE VULNERABLE FUNCTION CALLED? ──────────────────────────────────────────────────────────┐
  │ html.Parse(...) in main.go     "first-party code calls the vulnerable function the                │
  │                                 advisory names (golang.org/x/net/html.Parse)"   unchanged         │
  │                                                                                                   │
  │ only html.EscapeString(...)    "first-party code calls none of them. A dependency                 │
  │                                 still could, so it is lowered rather than dropped" one step lower │
  └───────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ─────────────────────────────────────────────────────────────────────────────┐
  │ Nothing is ever removed, and the standard library is annotated but never lowered:  │
  │ dependencies call it constantly, so first-party code not calling a function proves │
  │ little there.                                                                      │
  └────────────────────────────────────────────────────────────────────────────────────┘
```

## PyPI and npm: the functions an advisory names

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────────┐
  │ The PyPI and npm advisory sources list no vulnerable functions. Their prose usually      │
  │ names one -- "yaml.load() deserialises arbitrary objects", "the merge, mergeWith and     │
  │ defaultsDeep functions" -- and the advisory database reads those names when it is built, │
  │ skipping sentences that give advice ("use yaml.safe_load instead"), so the fix is never  │
  │ mistaken for the flaw.                                                                   │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ PYPI AND NPM: THE FUNCTIONS AN ADVISORY NAMES ───────────────────────────────────────────────────┐
  │ yaml.load(...) in app.py       "first-party code calls the vulnerable function the                │
  │                                 advisory names (yaml.load)"                      unchanged, first │
  │ only yaml.safe_load(...)       import-tier verdict, exactly as before             unchanged       │
  └───────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ One direction only. Prose names the function its reporter found, not every one that     │
  │ reaches the flaw, so a call to a named function puts the finding first, and the absence │
  │ of one never lowers anything. About a quarter of the bundled PyPI and npm vulnerability │
  │ records name a function.                                                                │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```