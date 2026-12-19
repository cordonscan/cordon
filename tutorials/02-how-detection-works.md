# 02 · How detection works

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Beginner
needs: The scanner installed (tutorial 01)
learned: Explain how small capabilities combine into one finding
learned: Tell the regex, AST and other match kinds apart
learned: Know why every detector ships with a sample that makes it fire
-->

Cordon is a pipeline of pure stages. Nothing here runs your code.

```
  ┌─ A CORDON SCAN ─────────────────────────────────────────────────┐
  │ ┌─ SOURCE ──────────┐  ┌─ UNITS ──────────────────────────────┐ │
  │ │ the working tree, │  │ each file is a unit;                 │ │
  │ │ git, an archive   │  │ the dependency graph is one          │ │
  │ └───────────────────┘  └──────────────────────────────────────┘ │
  │ ┌─ DETECTORS ─────────────────────────────────────────────────┐ │
  │ │ content checks · graph checks · repository checks           │ │
  │ └─────────────────────────────────────────────────────────────┘ │
  │ ┌─ FINDINGS ───────────────────┐  ┌─ REPORT ──────────────────┐ │
  │ │ sorted, deduplicated, scored │  │ text · json · sarif · ... │ │
  │ └──────────────────────────────┘  └───────────────────────────┘ │
  └─────────────────────────────────────────────────────────────────┘
```

## The core idea: capabilities compose into rules

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────┐
  │ A single dangerous line is usually not a finding. A combination is. │
  └─────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ ONE FILE ───────────────────────────────────────────────────────────┐
  │ ┌─ CAPABILITY PRIMITIVES  ·  one thing the code can do ────────────┐ │
  │ │ ┌─ CAP.*.DECODE ───┐  ┌─ CAP.*.EXECUTE ───┐  ┌─ CAP.*.SPAWN ───┐ │ │
  │ │ │ base64 / hex     │  │ eval / exec /     │  │ child_process / │ │ │
  │ │ │ decode           │  │ vm                │  │ subprocess      │ │ │
  │ │ └──────────────────┘  └───────────────────┘  └─────────────────┘ │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  │ ┌─ COMPOSITE RULE  ·  SUSPECT.DECODE_EXEC.001 ─────────────────────┐ │
  │ │ DECODE and EXECUTE within N lines of each other                  │ │
  │ │ = a second-stage loader                                          │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ Capabilities are cross-language: the same composite fires whether the decode+exec is in │
  │ Python, JavaScript, or a shell script.                                                  │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

## How a rule "sees" — the match kinds

```
  ┌─ HOW A RULE "SEES" — THE MATCH KINDS ─────────────────────────────────────────────────┐
  │ literal      exact byte substring                     fastest, known indicators       │
  │ regex        validated safe subset                    no backrefs, no runaway nesting │
  │ entropy      Shannon entropy + shape guard            embedded keys / blobs           │
  │ structural   query a parsed manifest/config           lockfiles, CI YAML              │
  │ ast          resolve real calls through the syntax    sees through aliases & folding  │
  │ graph        predicate over the dependency graph      advisories, provenance          │
  │ composite    boolean over other rules, with a scope   the combinations above          │
  └───────────────────────────────────────────────────────────────────────────────────────┘
```

## Why `ast` matters — obfuscation doesn't help

```
  ┌─ THE AST TIER RESOLVES THE CALL  ·  the regex tier sees only text ───┐
  │ ┌─ ALL THREE RESOLVE TO  os.system ────────────────────────────────┐ │
  │ │ os.system("id")                                                  │ │
  │ │ f = os.system; f("id")                                           │ │
  │ │ getattr(os, "sys" + "tem")("id")                                 │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  │ ┌─ RESOLVES TO  child_process.exec ────────────────────────────────┐ │
  │ │ import { exec as e } from 'child_process'; e("id")               │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ Python resolves via the standard library, JavaScript/TypeScript via Cordon's own parser │
  │ — both always on, nothing to install. See 09.                                           │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

## Every detector must prove it works

```
  ┌─ EVERY DETECTOR MUST PROVE IT WORKS ───────────────────────────────────────────┐
  │ A detector that never fires looks exactly like one that ran and found nothing. │
  │ So each ships with a corpus sample that makes it fire — or it does not ship.   │
  └────────────────────────────────────────────────────────────────────────────────┘
```

Next: **[03 · Malware & known vulnerabilities](03-malware-and-vulnerabilities.md)**, the detectors that use outside intel.
