# 13 · AST rules & capabilities

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Advanced
needs: Tutorial 02: How detection works
learned: Know which tier catches what, cheapest first
learned: See how the AST tier sees through obfuscation
learned: Test every rule yourself
-->

This is how Cordon sees through obfuscation, and how you extend it.

## The tiers, cheapest first

```
  ┌─ THE MATCH TIERS, CHEAPEST FIRST  ·  most files stop at the first ───┐
  │ literal      exact bytes                                             │
  │ regex        a safe subset                                           │
  │ structural   parsed manifests and configuration                      │
  │ ast          RESOLVED calls: sees through aliases, folding, getattr  │
  │ graph        over the dependency graph                               │
  │ composite    a boolean over the above, within a scope                │
  └──────────────────────────────────────────────────────────────────────┘
```

## What the AST tier catches that regex cannot

```
   SOURCE                                      RESOLVES TO
   ──────                                      ──────────
   os.system("id")                             os.system
   f = os.system ; f("id")                     os.system     (bound name)
   getattr(os, "sys"+"tem")("id")              os.system     (folded + getattr)
   const { exec } = require('child_process')   child_process.exec
   import { exec as e } from 'child_process'   child_process.exec   (renamed import)
```

## One rule, every language

```
  ┌─ kind: ast ─────────────────────────────────────┐
  │ ┌─ THE RULE ──────────────────────────────────┐ │
  │ │ callee = child_process.exec  (or spawn ...) │ │
  │ │ argument is CONSTRUCTED (not a literal)     │ │
  │ └─────────────────────────────────────────────┘ │
  │ ┌─ PYTHON ───────┐  ┌─ JS / TS ───────────────┐ │
  │ │ the stdlib ast │  │ Cordon's own parser     │ │
  │ │ (always on)    │  │ (always on)             │ │
  │ └────────────────┘  └─────────────────────────┘ │
  └─────────────────────────────────────────────────┘
```

## Nothing to install

```
  ┌─ NOTHING TO INSTALL ───────────────────────────────────────────────────────────┐
  │ JS/TS calls are resolved by Cordon's own front end -- real scopes, aliases     │
  │ through require, every import form, createRequire, dynamic import(),           │
  │ TypeScript `import =`, computed members and bundler calls -- in every install. │
  │ No parser written elsewhere ever reads a scanned file.                         │
  └────────────────────────────────────────────────────────────────────────────────┘
```

## Capabilities compose (recap from 02)

```
  ┌─ COMPOSITE RULE  ·  a second-stage loader ───────────────────────┐
  │ ┌─ CAP.*.DECODE ───┐  ┌─ CAP.*.EXECUTE ───┐  ┌─ CAP.*.SPAWN ───┐ │
  │ │ decode           │  │ execute           │  │ spawn           │ │
  │ └──────────────────┘  └───────────────────┘  └─────────────────┘ │
  │ ┌─ FIRES WHEN ─────────────────────────────────────────────────┐ │
  │ │ decode and execute sit within N lines of each other          │ │
  │ └──────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────┘
```

## Check the rules yourself

```
  ┌─ CHECK THE RULES YOURSELF ───────────────────────────────────────────────────────┐
  │ cordon-scanner rules test     # every rule with an inline sample must still fire │
  └──────────────────────────────────────────────────────────────────────────────────┘
```

Next: **[14 · Config, policy & baselines](14-config-policy-baselines.md)**.
