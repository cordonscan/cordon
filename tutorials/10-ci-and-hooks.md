# 10 · CI & git hooks

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Intermediate
needs: The scanner installed (tutorial 01)
needs: A repository with CI
learned: Gate a build on a severity with --fail-on
learned: Adopt Cordon on a codebase with years of findings
learned: Add a pre-commit guard that fails closed
-->

Two places to run Cordon: in the pipeline, and before a commit ever lands.

```
  ┌─ WHERE CORDON RUNS ──────────────────────────────────────────────────────────────────┐
  │ ┌─ DEVELOPER ────────────────────────┐  ┌─ CI PIPELINE ────────────────────────────┐ │
  │ │ ┌─ git commit ───────────────────┐ │  │ ┌─ push / pull request ────────────────┐ │ │
  │ │ │ the pre-commit hook (--staged) │ │  │ │ cordon-scanner scan . --fail-on high │ │ │
  │ │ │ fails closed on a finding      │ │  │ │   --format sarif:cordon.sarif        │ │ │
  │ │ └────────────────────────────────┘ │  │ │ the SARIF is uploaded to the         │ │ │
  │ │                                    │  │ │ code-scanning view                   │ │ │
  │ │                                    │  │ └──────────────────────────────────────┘ │ │
  │ └────────────────────────────────────┘  └──────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────────────────────┘
```

## In CI — the gate

```
  ┌─ cordon-scanner scan .  --fail-on high  --format sarif:cordon.sarif ───────────────┐
  │ ┌─ exit 0  clean ───┐  ┌─ exit 1  findings ───┐  ┌─ exit 2  scanner error ───────┐ │
  │ │ the pipeline      │  │ the pipeline fails   │  │ the pipeline fails            │ │
  │ │ continues         │  │ (something >= high)  │  │ (Cordon broke, not your code) │ │
  │ └───────────────────┘  └──────────────────────┘  └───────────────────────────────┘ │
  │ ┌─ exit 3  config error ───┐  ┌─ exit 4  incomplete ─────────────────────────────┐ │
  │ │ fix the configuration    │  │ fails only with --fail-on-incomplete             │ │
  │ └──────────────────────────┘  └──────────────────────────────────────────────────┘ │
  └────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ IN CI — THE GATE ────────────────────────────────────────┐
  │ --format text        humans (default, to the terminal)    │
  │ --format json:out.json    machines / your own tooling     │
  │ --format sarif:cordon.sarif   GitHub/GitLab code-scanning │
  │ --format github      inline PR annotations                │
  │ -f  is repeatable — emit several at once.                 │
  └───────────────────────────────────────────────────────────┘
```

## Adopting on a dirty codebase — don't drown in day-one noise

```
  ┌─ ADOPTING ON A DIRTY CODEBASE — DON'T DROWN IN DAY-ONE NOISE ──────────────────────┐
  │ cordon-scanner baseline create -o cordon-baseline.json   # record what's there now │
  │ cordon-scanner scan . --baseline cordon-baseline.json    # only NEW findings fail  │
  └────────────────────────────────────────────────────────────────────────────────────┘
```

See tutorial **10** for the baseline lifecycle.

## The pre-commit guard — fail closed, tamper-evident

```
  ┌─ THE PRE-COMMIT GUARD — FAIL CLOSED, TAMPER-EVIDENT ───────────────┐
  │ cordon-scanner guard install        # writes fail-closed git hooks │
  │ cordon-scanner guard verify         # check the hooks are intact   │
  │ cordon-scanner guard update         # regenerate the hash manifest │
  └────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ WHY "FAIL CLOSED" AND "TAMPER-EVIDENT" ─────────────────────────────────────────────────────┐
  │ ┌─ THE HOOK RUNS ──────────────────────────────────────────────────────────────────────────┐ │
  │ │ cordon-scanner scan --staged ...   fast: only staged content                             │ │
  │ └──────────────────────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ FAIL CLOSED ────────────────────────────┐  ┌─ TAMPER-EVIDENT ───────────────────────────┐ │
  │ │ staged mode reads the git INDEX, not the │  │ the guard hashes its own hooks; a replaced │ │
  │ │ working tree, so the add-then-restore    │  │ or removed hook is detected, not silently  │ │
  │ │ bypass is closed                         │  │ skipped                                    │ │
  │ └──────────────────────────────────────────┘  └────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────────────────────────────┘
```

Next: **[11 · Air-gapped installs](11-air-gapped.md)**.
