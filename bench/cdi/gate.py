"""The evaluation gate (CDI §4): one decision for every candidate, from scans already taken.

    python -m bench.cdi.gate --spec spec.json --out DIR

Scanning is not done here: both sides of every set are scanned the way every A/B in this review was
(`reviews/review-98/tools/rescan_sample.py`, network off, the measurement config), and the gate reads
the two `scans.jsonl` per set. That keeps the decision reproducible from archived files alone
(CDI §9.12).

The spec names the candidate, the policy and every set. A candidate may instead name its `pair`
(`{"class": "content", "area": "npm"}`): the policy is then that pair's own registered one
(`class_policies.py`), and a pair that is not listed is refused.

    {"candidate_id": "...", "policy": {...} | "path/to/policy.json",
     "sets": [{"name": "pypi-halfA", "kind": "malware", "area": "pypi", "split": "dev",
               "off": "off/scans.jsonl", "on": "on/scans.jsonl"},
              {"name": "pypi-benign-work", "kind": "benign", "area": "pypi", "split": "work", ...}],
     "lineage": {"train_keys": "train.txt", "eval_keys": ["held.txt", "fresh.txt"]}}

What it decides, each a named gate with a reason (`PromotionDecision.gates`):
  lose_zero     no unit blocked before is unblocked after, in any malware set
  benign_bar    per area: the after-side malware-class block rate's Wilson upper bound is within
                the policy's bar, or no worse than before where the area is not yet at it
  new_benign    every newly blocked benign unit is LISTED; the policy may allow some only once read
  runtime       p99 seconds per unit within the policy's ratio; no new timeouts
  legit_incomplete  no legitimate unit is newly left unread to the end (crashed, timed out or degraded), counted apart
                from content blocks, within the policy's allowance
  lineage       zero overlap between the candidate's training content keys and any eval set
                (normalised-content keys, `featureset.py`), so a model never grades its own homework
  mode          a model candidate that names its mode is gated as that mode: a detector only adds blocks; a
                filter only holds back a block, loses no malware unit whatever `lose_max` says, and is measured
                on a malware work half

A failing gate rejects with the reasons. Insufficient evidence (a set too small for its bar) is
reported as such and never as a pass (CDI §4: "insufficient evidence means research or shadow").
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bench.cdi.claims import ClaimRefused, Claims
from bench.cdi.lineage import Lineage
from bench.cdi.preregistration import Preregistration
from bench.cdi.rule_prefixes import RulePrefixes
from bench.cdi.seal_log import SealLog

SCHEMA_VERSION = "1.0.0"
#: The two modes a model candidate is gated in, and the splits that are the work half a filter is proved on.
MODES = ("detector", "filter")
WORK_SPLITS = ("work", "dev")
DEFAULT_POLICY: dict[str, Any] = {
    "policy_id": "gate-policy/2",
    "lose_max": 0,
    "benign_ub_bar": 0.005,
    "allow_new_benign_blocks": 0,
    "p99_ratio_max": 2.0,
    "new_timeouts_max": 0,
    "new_incomplete_max": 0,
    "lineage_overlap_max": 0,
    "min_benign_n_for_bar": 740,
}
Z = 1.96
#: The five slices a candidate is run on, and the kind of set each takes (None: either).
SLICES: dict[str, str | None] = {
    "dev": None,
    "validation": None,
    "held_benign": "benign",
    "held_malicious": "malware",
    "adversarial": "malware",
}
#: The share of its dev recall a candidate must keep on the adversarial set.
ADVERSARIAL_RETAINED_MIN = 0.8


class Gate:
    """The CDI gate: from the off and on scans of every set, the evaluation and the decision."""

    @staticmethod
    def wilson(k: int, n: int) -> tuple[float, float]:
        if n == 0:
            return (0.0, 1.0)
        p = k / n
        d = 1 + Z * Z / n
        m = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n))
        return (max(0.0, (p + Z * Z / (2 * n) - m) / d), min(1.0, (p + Z * Z / (2 * n) + m) / d))

    @staticmethod
    def read_scans(path: str) -> dict[str, dict[str, Any]]:
        rows: dict[str, dict[str, Any]] = {}
        with Path(path).open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    row = json.loads(line)
                    rows[row["file"]] = row
        return rows

    @staticmethod
    def blocked(row: dict[str, Any] | None) -> bool:
        """What a user sees: the default gate's exit status. A failed scan is not a block."""
        return row is not None and row.get("exit") == 1

    @staticmethod
    def incomplete(row: dict[str, Any] | None) -> bool:
        """A scan that did not read the package to the end: it crashed, ran out of time, was told the scan was
        degraded, or says its content was not all read. A clean scan and a block are both complete."""
        if not row:
            return False
        return row.get("exit") not in (0, 1) or row.get("content_complete") is False

    @staticmethod
    def lines(rows: list[dict[str, Any]], *, legit: bool) -> dict[str, Any]:
        """One side's units on their lines: `usable` (read to the end, so a content result) and `UNSCORED` (not read to
        the end: a block by a gap, as the product treats it, never a content catch or a content clear). Every rate is
        over ALL the units, so a gap never leaves the denominator: for malware the content recall and the blocked-overall
        rate (content and gap blocks); for legitimate units the block rate, content blocks plus gap blocks."""
        n = len(rows)
        unscored = sum(1 for r in rows if Gate.incomplete(r))
        content = sum(
            1
            for r in rows
            if (Gate.malware_class_block(r) if legit else Gate.blocked(r))
            and not Gate.incomplete(r)
        )

        def rate(k: int) -> list[Any]:
            lo, hi = Gate.wilson(k, n)
            return [k, n, round(lo, 4), round(hi, 4)]

        out: dict[str, Any] = {
            "usable": n - unscored,
            "UNSCORED": unscored,
            "content_blocks": content,
        }
        if legit:
            out["blocked"] = rate(content + unscored)
        else:
            out["content_recall"] = rate(content)
            out["blocked_overall"] = rate(content + unscored)
        return out

    @staticmethod
    def malware_class_block(row: dict[str, Any] | None) -> bool:
        """A benign unit blocked for malware, not only for a leaked secret or a policy finding (SECRET.*
        and policy-only blocks are reported apart)."""
        if row is None or not Gate.blocked(row):
            return False
        findings = row.get("findings") or []
        serious = [f for f in findings if len(f) > 1 and f[1] in ("high", "critical")]
        return any(RulePrefixes.counts_as_malware_class(str(f[0])) for f in serious)

    @staticmethod
    def p99(rows: dict[str, dict[str, Any]]) -> float:
        secs = sorted(float(r.get("seconds") or 0) for r in rows.values())
        return secs[min(len(secs) - 1, int(0.99 * len(secs)))] if secs else 0.0

    @staticmethod
    def timeouts(rows: dict[str, dict[str, Any]]) -> set[str]:
        return {f for f, r in rows.items() if r.get("exit") == "timeout"}

    @staticmethod
    def keys(path: str) -> set[str]:
        return {
            line.strip()
            for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        }

    @staticmethod
    def file_digest(path: str) -> str:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    @staticmethod
    def timing(
        given: dict[str, Any], policy: dict[str, Any], metrics: dict[str, Any]
    ) -> tuple[str, str]:
        """The timing records of the paired rescans (`bench/cdi/timing.py`, built by the loop): the candidate's total scan time over the
        base's, on the units both ran, may not exceed `max_ratio`, and it may not time out more units than the base. A set whose record
        was refused (not at equal load, not measured by the scan) fails: a time that cannot be compared is not a pass."""
        records = {name: v for name, v in given.get("sets", {}).items() if v}
        metrics["timing"] = records
        if not records:
            return "not_applicable", "no unit was rescanned, so there is nothing to time"
        problems: list[str] = []
        worst = 0.0
        for name, entry in sorted(records.items()):
            if "refused" in entry:
                problems.append(f"{name}: {entry['refused']}")
                continue
            record = entry["record"]
            worst = max(worst, record["ratio_of_sums"])
            if record["ratio_of_sums"] > given["max_ratio"]:
                problems.append(
                    f"{name}: scans took {record['ratio_of_sums']:.2f} times as long, over {given['max_ratio']:.2f}"
                )
            extra = record["candidate"]["timeouts"] - record["base"]["timeouts"]
            if extra > policy["new_timeouts_max"]:
                problems.append(f"{name}: {extra} more units hit the timeout")
        if problems:
            return "fail", "; ".join(problems)
        return (
            "pass",
            f"candidate over base, ratio of the sums of scan times {worst:.2f} on {len(records)} sets",
        )

    HELD_SPLITS = ("held", "sealed")

    @staticmethod
    def sealed_looks(
        sets: list[dict[str, Any]],
        given: dict[str, Any] | None,
        metrics: dict[str, Any],
        now: Any = None,
    ) -> tuple[str, str]:
        """A held or sealed set is scored only with its look in the seal log (`bench/cdi/seal_log.py`): the log's chain holds, no
        set it names is overdue for a re-seal, and each held or sealed set the run scores has a look recorded for this run. The
        number of looks at each set is stated with the result."""
        when = datetime.fromisoformat(now) if isinstance(now, str) else (now or datetime.now(UTC))
        held = sorted({str(s["name"]) for s in sets if s.get("split") in Gate.HELD_SPLITS})
        if not held:
            return "not_applicable", "no held or sealed set is scored"
        path, run = (given or {}).get("path"), (given or {}).get("run")
        if not path or not run:
            return (
                "fail",
                f"{', '.join(held)} scored with no seal log and no run named: every look is counted",
            )
        problems = SealLog.verify(path)
        if problems:
            return "fail", f"the seal log's chain is broken: {problems[0]}"
        unlogged = [name for name in held if not SealLog.looked_for(path, name, str(run))]
        late = [name for name in SealLog.overdue(path, when) if name in held]
        metrics["sealed_looks"] = {name: SealLog.looks(path, name) for name in held}
        if unlogged:
            return "fail", f"no look is recorded for run {run} at: {', '.join(unlogged)}"
        if late:
            return "fail", f"not re-sealed within {SealLog.RESEAL_DAYS} days: {', '.join(late)}"
        counts = ", ".join(f"{name} {n}" for name, n in sorted(metrics["sealed_looks"].items()))
        return "pass", f"looks recorded; looks so far: {counts}"

    @staticmethod
    def pack_time(given: dict[str, Any], metrics: dict[str, Any]) -> tuple[str, str]:
        """The candidate pack, run over the scanner's calibration corpus by the scanner's own `PackTime.problem`: a pack the scanner
        would refuse to run for time is rejected here, with the scanner's reason, before it is ever delivered."""
        from cordon_scanner.rules.loader import RuleLoader
        from cordon_scanner.rules.pack_time import PackTime

        why = PackTime.problem(RuleLoader().load_file(given["pack"]))
        metrics["pack_time"] = {"pack": Path(given["pack"]).name, "over_budget": why is not None}
        if why is not None:
            return "fail", f"the scanner would not run this pack: {why}"
        return "pass", "its rules fit the scanner's time budget on the calibration corpus"

    @staticmethod
    def stages(
        given: dict[str, Any], gates: dict[str, tuple[str, str]], metrics: dict[str, Any]
    ) -> tuple[str, str]:
        """The stages a candidate passes in order (`bench/cdi/stages.py`): the pre-test and, if the loop has them, the shadow and
        rollback rates, the gates above as the gate stage, and the latest kill-switch drill. The first stage that stops it is
        recorded in the metrics and fails this gate."""
        from datetime import datetime

        from bench.cdi.stages import Stages

        failing = [f"{name}: {v[1]}" for name, v in gates.items() if v[0] == "fail"]
        now = datetime.fromisoformat(given["now"]) if given.get("now") else None
        refused: dict[str, str | None] = {"gate": "; ".join(failing) or None}
        pretest = given.get("pretest")
        if pretest is not None:
            # The pre-test's own clauses per ecosystem: a drop stops the candidate there; with none, the rate below still applies.
            metrics["pretest"] = pretest["records"]
            if pretest["refusal"]:
                refused["pretest"] = pretest["refusal"]
        record = Stages.run(
            {k: (int(v[0]), int(v[1])) for k, v in (given.get("rates") or {}).items()},
            given.get("drill"),
            now,
            refused,
        )
        metrics["stages"] = record
        if record["stopped_at"] is None:
            return "pass", "passed " + ", ".join(record["passed"])
        return "fail", f"stopped at {record['stopped_at']}: {record['reason']}"

    @staticmethod
    def mode(spec: dict[str, Any], metrics: dict[str, Any]) -> tuple[str, str]:
        """The gate of a model candidate's own mode. A detector scores every package and blocks over its line, so it may
        only add blocks. A filter holds back a rule's block, so it may only remove them, and only where a malware work half
        proves it loses nothing: one lost unit refuses it, whatever the policy allows other candidates."""
        mode = spec.get("mode")
        if mode not in MODES:
            return "fail", f"mode {mode!r} is neither a detector nor a filter"
        entries = metrics["sets"].values()
        added = sum(e.get("gained", 0) + e.get("new_blocks", 0) for e in entries)
        lost = sum(e.get("lost", 0) for e in entries)
        held_back = sum(e.get("unblocked", 0) for e in entries)
        if mode == "detector":
            if lost or held_back:
                return "fail", f"a detector removed {lost + held_back} blocks: gate it as a filter"
            return "pass", f"adds {added} blocks and removes none"
        if added:
            return "fail", f"a filter added {added} blocks: gate it as a detector"
        work = [s for s in spec["sets"] if s["kind"] == "malware" and s.get("split") in WORK_SPLITS]
        if not work:
            return (
                "fail",
                "no malware work half measures this filter, so nothing proves it loses no malware unit",
            )
        if lost:
            return "fail", f"a filter lost {lost} malware unit{'' if lost == 1 else 's'}"
        return (
            "pass",
            f"holds back {held_back} blocks and loses no malware unit over {len(work)} work set(s)",
        )

    @staticmethod
    def evaluate(spec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        policy = spec.get("policy") or DEFAULT_POLICY
        pair = spec.get("pair")
        if pair is not None:
            from bench.cdi.class_policies import ClassPolicies

            policy = ClassPolicies.policy(str(pair.get("class")), str(pair.get("area")))
        if isinstance(policy, str):
            policy = json.loads(Path(policy).read_text(encoding="utf-8"))
        policy = {**DEFAULT_POLICY, **policy}
        Preregistration.check(policy)
        metrics: dict[str, Any] = {"sets": {}, "per_area_benign": {}}
        lost: list[str] = []
        new_benign: list[str] = []
        new_incomplete: list[str] = []
        datasets = []
        gates: dict[str, Any] = {}
        benign_by_area: dict[str, list[int]] = {}
        for s in spec["sets"]:
            off, on = Gate.read_scans(s["off"]), Gate.read_scans(s["on"])
            common = sorted(set(off) & set(on))
            datasets.append(
                {
                    "name": s["name"],
                    "split": s.get("split", ""),
                    "n": len(common),
                    "off_digest": Gate.file_digest(s["off"]),
                    "on_digest": Gate.file_digest(s["on"]),
                }
            )
            entry: dict[str, Any] = {"n": len(common), "missing_on": len(set(off) - set(on))}
            if s["kind"] == "malware":
                b_off = {f for f in common if Gate.blocked(off[f])}
                b_on = {f for f in common if Gate.blocked(on[f])}
                set_lost = sorted(b_off - b_on)
                lost += [f"{s['name']}:{f}" for f in set_lost]
                lo, hi = Gate.wilson(len(b_on), len(common))
                entry.update(
                    blocked_off=len(b_off),
                    blocked_on=len(b_on),
                    lost=len(set_lost),
                    gained=len(b_on - b_off),
                    recall_on=[len(b_on), len(common), round(lo, 4), round(hi, 4)],
                )
                entry["lines"] = {
                    side: Gate.lines([rows[f] for f in common], legit=False)
                    for side, rows in (("off", off), ("on", on))
                }
                entry["lines"]["LOST"] = len(set_lost)
            else:
                m_off = {f for f in common if Gate.malware_class_block(off[f])}
                m_on = {f for f in common if Gate.malware_class_block(on[f])}
                fresh = sorted(m_on - m_off)
                new_benign += [f"{s['name']}:{f}" for f in fresh]
                acc = benign_by_area.setdefault(s.get("area", "all"), [0, 0, 0])
                acc[0] += len(m_off)
                acc[1] += len(m_on)
                acc[2] += len(common)
                entry.update(
                    malware_class_off=len(m_off),
                    malware_class_on=len(m_on),
                    new_blocks=len(fresh),
                    unblocked=len(m_off - m_on),
                )
                i_off = {f for f in common if Gate.incomplete(off[f])}
                i_on = {f for f in common if Gate.incomplete(on[f])}
                new_incomplete += [f"{s['name']}:{f}" for f in sorted(i_on - i_off)]
                entry.update(
                    incomplete_off=len(i_off),
                    incomplete_on=len(i_on),
                    new_incomplete=len(i_on - i_off),
                )
                entry["lines"] = {
                    side: Gate.lines([rows[f] for f in common], legit=True)
                    for side, rows in (("off", off), ("on", on))
                }
            entry.update(
                p99_off=Gate.p99({f: off[f] for f in common}),
                p99_on=Gate.p99({f: on[f] for f in common}),
                new_timeouts=len(
                    Gate.timeouts({f: on[f] for f in common})
                    - Gate.timeouts({f: off[f] for f in common})
                ),
            )
            metrics["sets"][s["name"]] = entry

        gates["lose_zero"] = (
            "pass" if len(lost) <= policy["lose_max"] else "fail",
            f"{len(lost)} lost",
        )
        bar_fail, insufficient = [], []
        for area, (k_off, k_on, n) in benign_by_area.items():
            _, ub_off = Gate.wilson(k_off, n)
            _, ub_on = Gate.wilson(k_on, n)
            metrics["per_area_benign"][area] = {
                "n": n,
                "off": k_off,
                "on": k_on,
                "ub_off": round(ub_off, 5),
                "ub_on": round(ub_on, 5),
            }
            if n < policy["min_benign_n_for_bar"]:
                insufficient.append(area)
            if ub_on > policy["benign_ub_bar"] and ub_on > ub_off:
                bar_fail.append(f"{area} ub {ub_on:.4f} > bar and worse than {ub_off:.4f}")
        gates["benign_bar"] = (
            "fail" if bar_fail else "pass",
            "; ".join(bar_fail) or "within bar or no worse",
        )
        if insufficient:
            gates["benign_bar_evidence"] = (
                "insufficient",
                f"n below {policy['min_benign_n_for_bar']}: {insufficient}",
            )
        gates["new_benign"] = (
            "pass" if len(new_benign) <= policy["allow_new_benign_blocks"] else "fail",
            f"{len(new_benign)} new benign blocks, each to be read",
        )
        gates["legit_incomplete"] = (
            "pass" if len(new_incomplete) <= policy["new_incomplete_max"] else "fail",
            f"{len(new_incomplete)} legitimate units newly not read to the end, apart from content blocks",
        )
        worst = max(
            (e["p99_on"] / e["p99_off"] for e in metrics["sets"].values() if e.get("p99_off")),
            default=1.0,
        )
        new_to = sum(e["new_timeouts"] for e in metrics["sets"].values())
        gates["runtime"] = (
            "pass"
            if worst <= policy["p99_ratio_max"] and new_to <= policy["new_timeouts_max"]
            else "fail",
            f"worst p99 ratio {worst:.2f}, new timeouts {new_to}",
        )
        if spec.get("mode") is not None:
            gates["mode"] = Gate.mode(spec, metrics)
        if spec.get("requires_reach") or spec.get("reach"):
            # A rule pack fires wherever its text appears. Every area its patterns reach in benign
            # content must be one the measured benign sets cover, or the block was never measured.
            reach = spec.get("reach") or {}
            unmeasured = sorted(
                f"{area} {r['matched']}/{r['units']}"
                for area, r in reach.items()
                if r.get("matched") and area not in benign_by_area
            )
            metrics["reach"] = reach
            if not reach:
                gates["reach"] = ("fail", "the pack's reach beyond its own sets was not measured")
            else:
                gates["reach"] = (
                    "fail" if unmeasured else "pass",
                    "matches benign content in unmeasured areas: " + ", ".join(unmeasured)
                    if unmeasured
                    else f"no benign match outside measured areas ({len(reach)} areas searched)",
                )
        lineage = spec.get("lineage")
        if lineage and "train_scans" in lineage:
            # By content: the training and eval scans are compared by the normalised-content key, so a reworded or re-released copy is found
            # where a sha256 check finds none. Every eval unit counts once, whichever eval list it is in.
            train_rows = Gate.read_scans(lineage["train_scans"])
            found = [Lineage.overlap(train_rows, Gate.read_scans(p)) for p in lineage["eval_scans"]]
            overlap = sum(f["units"] for f in found)
            missed = sum(f["missed_by_sha256"] for f in found)
            gates["lineage"] = (
                "pass" if overlap <= policy["lineage_overlap_max"] else "fail",
                f"overlap {overlap} units by content, {missed} of them none by sha256",
            )
        elif lineage:
            train = Gate.keys(lineage["train_keys"])
            overlap = sum(len(train & Gate.keys(p)) for p in lineage["eval_keys"])
            gates["lineage"] = (
                "pass" if overlap <= policy["lineage_overlap_max"] else "fail",
                f"overlap {overlap}",
            )
        elif spec.get("trained"):
            # A candidate with a trained component and no lineage evidence is not "not applicable": the check was not done.
            gates["lineage"] = ("fail", "a trained component with no lineage check")
        else:
            gates["lineage"] = ("not_applicable", "no trained component")
        claim = spec.get("claim")
        if claim:
            # An ecosystem is claimed only on a held-out split that is large and diverse enough; each refusal names its minimum.
            try:
                plan = Claims.require(
                    claim["held_families"],
                    claim["dev_malware_n"],
                    claim["legit_n"],
                    claim.get("catalogue"),
                )
                short = "; ".join(plan["short_of_plan"])
                gates["claim"] = ("pass", short or "held-out split meets the plan sizes")
            except ClaimRefused as refused:
                gates["claim"] = ("fail", "; ".join(refused.reasons))
        if spec.get("slices"):
            gates["slices"] = Gate.slices(spec, metrics)
        if spec.get("timing") is not None:
            gates["timing"] = Gate.timing(spec["timing"], policy, metrics)
        gates["sealed_looks"] = Gate.sealed_looks(
            spec["sets"], spec.get("seal_log"), metrics, spec.get("now")
        )
        if spec.get("pack_time") is not None:
            gates["pack_time"] = Gate.pack_time(spec["pack_time"], metrics)
        if spec.get("adversarial") is not None:
            verdict = spec["adversarial"]
            metrics["adversarial"] = verdict
            gates["adversarial"] = (
                "pass" if verdict.get("accepted") else "fail",
                "; ".join(verdict.get("reasons") or [])
                or f"keeps its catch under every transform over {verdict.get('caught', 0)} texts",
            )
        if spec.get("stages") is not None:
            gates["stages"] = Gate.stages(spec["stages"], gates, metrics)
        outcome = "reject" if any(v[0] == "fail" for v in gates.values()) else "shadow"
        run = {
            "schema_version": SCHEMA_VERSION,
            "kind": "EvaluationRun",
            "candidate_id": spec.get("candidate_id", ""),
            "scanner_build": spec.get("scanner_build", {}),
            "intel_snapshot_digest": spec.get("intel_snapshot_digest", ""),
            "datasets": datasets,
            "metrics": metrics,
            "lost": lost,
            "new_benign_blocks": new_benign,
        }
        run["run_id"] = hashlib.sha256(json.dumps(run, sort_keys=True).encode()).hexdigest()[:24]
        decision = {
            "schema_version": SCHEMA_VERSION,
            "kind": "PromotionDecision",
            "candidate_id": spec.get("candidate_id", ""),
            "run_ids": [run["run_id"]],
            "policy_id": policy["policy_id"],
            "gates": {k: {"result": v[0], "reason": v[1]} for k, v in gates.items()},
            # A pass earns SHADOW, never blocking: promotion to blocking needs the shadow period and a
            # team approval.
            "outcome": outcome,
            "approver": policy["policy_id"],
            # Binds the decision to the exact evaluation it was drawn from.
            "evaluation_run_sha256": hashlib.sha256(Gate.canonical(run)).hexdigest(),
        }
        return run, decision

    @staticmethod
    def slices(spec: dict[str, Any], metrics: dict[str, Any]) -> tuple[str, str]:
        """The slice run: the candidate is judged on dev, validation, held-out benign, held-out malicious and the adversarial
        set (its malware rewritten by the transforms, scanned like any other set), each named in the spec as the set's
        `slice`. A slice with no set is insufficient evidence, never a pass; a set in the wrong kind of slice is a failure;
        and the adversarial set must keep `ADVERSARIAL_RETAINED_MIN` of the recall the dev sets show."""
        found: dict[str, dict[str, int]] = {}
        wrong: list[str] = []
        for s in spec["sets"]:
            name = s.get("slice")
            if name is None:
                continue
            if name not in SLICES:
                wrong.append(f"{s['name']}: unknown slice {name!r}")
                continue
            needs = SLICES[name]
            if needs is not None and s["kind"] != needs:
                wrong.append(f"{s['name']}: slice {name} takes {needs} sets, not {s['kind']}")
            entry = metrics["sets"][s["name"]]
            slot = found.setdefault(name, {"sets": 0, "n": 0, "blocked_on": 0})
            slot["sets"] += 1
            slot["n"] += entry["n"]
            slot["blocked_on"] += entry.get("blocked_on", 0)
        metrics["slices"] = found
        if wrong:
            return "fail", "; ".join(wrong)
        missing = sorted(set(SLICES) - set(found))
        if missing:
            return "insufficient", "no set for the slices: " + ", ".join(missing)
        dev, adversarial = found["dev"], found["adversarial"]
        if not dev["n"] or not adversarial["n"]:
            return "insufficient", "the dev or the adversarial slice has no units"
        dev_recall = dev["blocked_on"] / dev["n"]
        adversarial_recall = adversarial["blocked_on"] / adversarial["n"]
        if adversarial_recall < ADVERSARIAL_RETAINED_MIN * dev_recall:
            return (
                "fail",
                f"adversarial recall {adversarial['blocked_on']}/{adversarial['n']} is below "
                f"{ADVERSARIAL_RETAINED_MIN:.0%} of dev recall {dev['blocked_on']}/{dev['n']}",
            )
        return (
            "pass",
            f"all five slices run; adversarial recall {adversarial['blocked_on']}/{adversarial['n']} "
            f"against dev {dev['blocked_on']}/{dev['n']}",
        )

    @staticmethod
    def canonical(document: dict[str, Any]) -> bytes:
        """The bytes a signature covers: sorted keys, no whitespace, the signature itself left out."""
        body = {k: v for k, v in document.items() if k != "signature"}
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def trusted_decision(decision: dict[str, Any], trusted_publics: Collection[str]) -> bool:
        """Whether the decision carries a valid signature by one of the keys the caller trusts (hex public keys).

        The generation role holds a key of its own; only decisions signed by the separate gate key are trusted, so the
        role that makes candidates cannot publish a gate decision."""
        from cordon_scanner.intel.provenance import _ed25519

        signature = decision.get("signature")
        if not isinstance(signature, dict) or signature.get("public") not in trusted_publics:
            return False
        try:
            return bool(
                _ed25519.Ed25519.verify(
                    bytes.fromhex(signature["public"]),
                    Gate.canonical(decision),
                    bytes.fromhex(signature["sig"]),
                )
            )
        except (KeyError, ValueError, TypeError):
            return False

    @staticmethod
    def sign(decision: dict[str, Any], seed_hex: str) -> dict[str, Any]:
        """Sign a decision with the evaluation lab's Ed25519 key (CDI §7).

        The Cloud promotes only a decision signed by a key it is configured to trust, so a decision
        written by hand -- "outcome": "shadow" for a candidate the gate rejected -- promotes nothing.
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex.strip()))
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        return {
            **decision,
            "signature": {
                "keyid": hashlib.sha256(bytes.fromhex(public)).hexdigest()[:16],
                "public": public,
                "sig": key.sign(Gate.canonical(decision)).hex(),
            },
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument("--spec", required=True)
        parser.add_argument("--out", required=True)
        parser.add_argument(
            "--sign-key",
            help="file holding the evaluation lab's Ed25519 seed (hex); never committed",
        )
        args = parser.parse_args(argv)
        spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        run, decision = Gate.evaluate(spec)
        if args.sign_key:
            decision = Gate.sign(decision, Path(args.sign_key).read_text(encoding="utf-8"))
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "evaluation_run.json").write_text(
            json.dumps(run, indent=1, sort_keys=True), encoding="utf-8"
        )
        (out / "promotion_decision.json").write_text(
            json.dumps(decision, indent=1, sort_keys=True), encoding="utf-8"
        )
        print(json.dumps({"outcome": decision["outcome"], "gates": decision["gates"]}, indent=1))
        return 0 if decision["outcome"] != "reject" else 1


if __name__ == "__main__":
    sys.exit(Gate.main())
