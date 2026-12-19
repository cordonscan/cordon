# 18. Learned detectors

A learned detector is a rule that was not written by a person: it was found by comparing what malicious
packages have in common with what ordinary packages do, measured on a batch of both, and delivered to the
scanner as a rule pack in the signed feed. This page says how to recognise one in a report, what evidence
it carries, and how to hold it at a warning in your own organisation while you decide whether to trust it.

## 1. Where one comes from and what you see

```
  measured on a batch                 signed feed                       your scan
  +---------------------+   pack    +----------------+   verified   +-----------------------------+
  | malicious families  |---------->| rule pack      |------------->| finding LEARNED.NPM.12      |
  | vs ordinary units   |  (data    | (predicates    |  against the | assurance: suspected,       |
  | -> a predicate      |   only,   |  over facts,   |  pinned root | machine-made                |
  | + its measured      |   no code)|  no code)      |              | basis: families=4           |
  | false-alarm rate    |           +----------------+              |        legit_rate=0.0004    |
  +---------------------+                                           |        interval=0.0000-0.0009|
                                                                    |        n=1500  batch=...    |
                                                                    |        facts=file unreached |
                                                                    |              egress spawn   |
                                                                    +-----------------------------+
```

* The rule id is always `LEARNED.<AREA>.<n>`. A pack with any other id, an id a bundled rule already has,
  an id another loaded pack defines, or an id on the feed's retired list is refused when it loads.
* A pack holds predicates over the facts a scan already records (where a file sits, how it is reached, what
  it can do, which lifecycle hooks the package declares, what was scanned). It carries no code; a rule that
  carries a code field is refused.
* Two packs that say the same thing load one rule: packs load in the order of their id and version, and a rule
  whose predicate an earlier one already has is left out.

## 2. The evidence on every finding

Each learned finding says, in its explanation:

| Field | What it tells you |
|---|---|
| `families` | How many different malicious families the predicate matched when it was found |
| `legit_rate` and `interval` | The share of ordinary units it also matched, and the interval around that share |
| `n` | How many ordinary units the rate was measured on |
| `batch` | Which measured batch the rule came from |
| `facts` | The facts of this package that made it fire |

The finding's confidence follows the measured rate: a tight, low rate reads as high confidence and a loose one
as low. Its assurance reads `suspected, machine-made`: a person did not write it, and nobody has yet confirmed
it as an attack on this package.

A pack delivered in shadow mode reports at low severity and low confidence, marked `shadow:`, and never blocks.

## 3. Holding a learned finding at a warning

The setting that decides is `policy.min_confidence_to_fail` in `.cordon.yaml` ([10](10-CONFIGURATION.md)). A
finding whose confidence is below it is reported and does not fail the build; one at or above it does.

```
  .cordon.yaml
  policy:
    min_confidence_to_fail: high      # a learned finding of low or medium confidence warns, and never fails

        learned finding, confidence low  --->  below the floor  --->  reported as a warning
        learned finding, confidence high --->  at the floor     --->  fails the build
```

Raise the floor to warn on learned findings you have not yet reviewed; lower it to `low` to fail on all of them.
The floor applies to every finding, not only learned ones, so it is a deliberate trade: findings from rules a
person wrote are held back by it too when their confidence is below it.

## 4. What is proven

The behaviour on this page is asserted by tests, not by this text:
`tests/unit/decide/package_rules/test_package_rules.py` (the four fields, the confidence from the measured
rate, the floor holding a finding at warn), `tests/unit/intel/malware/test_feed_rules.py` (what a pack may
carry, shadow packs, repeated predicates) and `tests/unit/repository/documentation/test_learned_detectors_page.py`
(this page names the fields and the setting the code really has).
