"""The CDI loop for the rule-pack lane: misses in, a signed promotion bundle (or a recorded rejection) out.

    discover   bench/cdi/discover.py: a candidate pack from the misses' shared text
               or, given an agent-text store (`phrase_store`), one phrase three or more families share
    measure    every configured set, before and after the pack
    gate       bench/cdi/gate.py: lose 0, the benign bar, every new block listed, runtime, lineage
    sign       the decision, with the evaluation lab's key
    hand off   promotion/<pack>.yaml + promotion/decision.json, which the Cloud ingests with
               `manage.py cdi_promote` (shadow); blocking still needs a named person

Measuring an indicator pack is exact without rescanning everything: its rules add a finding only in
a file their patterns match, so a unit with no match scans identically with and without the pack.
The loop searches every unit of every set with the pack's own compiled patterns, scans each matching
unit twice in the same run -- without the pack and with it (the real scanner, `--rules`) -- and
carries every other record over unchanged. The
search covers each unit in full, and the report says how many units it rescanned.

A miss list must come from a dev split. Held-out and sealed sets are measured here, never learned from.
A config may name a `pack` instead (one a person wrote): it skips discovery and is measured the same.

A config must declare its two sides (`harness`: `base` and `candidate`, each `{side, commit, tree_digest}`, the digest of the scanner's files
and of those files with the pack; `bench/cdi/harness.py`, `TreeDigest`). The run re-digests them before it scans anything and is refused
when they were not declared or are not the files declared. Optional keys: `feedback` (a folder), `drill` (the latest kill-switch drill
record), `shadow` and `rollback` (each `{blocked, units}`), `memory_mib` and `cpu_limit` (the load both sides ran at), `max_sum_ratio`,
`timeout_seconds`, `misses` (the units the pack was made from, for the adversarial check) and `scanner_tree`.

Reach: the pack's patterns are also searched, exhaustively, in a fixed benign listing of every area
(`reach`). A match in an area none of the measured benign sets covers is a block the gate never saw,
and the gate rejects it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, ClassVar

from bench.cdi.canary import BadCanary, Canaries
from bench.cdi.discover import Discovery, UnitText
from bench.cdi.feedback import Feedback
from bench.cdi.gate import Gate
from bench.cdi.harness import BadDeclaration, EditedTree, PairRun, Row, SideEnvironment, TreeDigest
from bench.cdi.timing import Timing, TimingRefused


class PackMatch:
    """Which units of a set a pack's patterns can touch, under each rule's own path filters."""

    @staticmethod
    def patterns(pack: Path) -> list[tuple[Any, tuple[str, ...], tuple[str, ...]]]:
        from cordon_scanner.rules.loader import RuleLoader

        return [
            (c.match.regex, c.rule.paths_include, c.rule.paths_exclude)
            for c in RuleLoader().load_file(pack).rules
            if c.match.regex is not None
        ]

    @staticmethod
    def units(pack: Path, root: Path, units: list[str], workers: int = 1) -> list[str]:
        rules = PackMatch.patterns(pack)
        if workers <= 1:
            return [unit for unit in units if PackMatch.touches(rules, str(root / unit))]
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(workers) as pool:
            flags = pool.map(
                PackMatch.touches,
                [rules] * len(units),
                [str(root / u) for u in units],
                chunksize=16,
            )
            return [unit for unit, hit in zip(units, flags, strict=True) if hit]

    @staticmethod
    def touches(rules: list[tuple[Any, tuple[str, ...], tuple[str, ...]]], path: str) -> bool:
        from cordon_scanner.foundation.files.globs import PathGlob

        for name, blob in UnitText.files(path):
            for regex, include, exclude in rules:
                # The scanner's own path filter (`RuleSelector.rule_applies_to_path`).
                if include and not any(PathGlob.matches(name, g) for g in include):
                    continue
                if any(PathGlob.matches(name, g) for g in exclude):
                    continue
                if regex.search(blob):
                    return True
        return False

    @staticmethod
    def reach(pack: Path, areas: list[dict[str, str]], workers: int) -> dict[str, Any]:
        """Where the pack's patterns land in benign content of EVERY area, not only the sets the
        candidate is measured on: a pattern written for one ecosystem fires wherever its text
        appears (found end to end: an indicator gated on CI sets matched 4% of npm packages)."""
        out: dict[str, Any] = {}
        for area in areas:
            listing = Path(area["listing"])
            units = listing.read_text(encoding="utf-8").split()
            hits = PackMatch.units(pack, Path(area["root"]), units, workers)
            out[area["area"]] = {
                "units": len(units),
                "matched": len(hits),
                "listing_sha256": Gate.file_digest(str(listing)),
                "examples": hits[:20],
            }
        return out


class CdiLoop:
    #: Where a gating run mounts the scanner repository, read-only, beside the corpus mount `/c`: the rescan tool scans
    #: a unit at `/c/<name>`, so a repository fixture is named from there.
    CODE_MOUNT: ClassVar[str] = "/code"
    CORPUS_MOUNT: ClassVar[str] = "/c"
    #: The standing canaries: the repository's own constructed fixtures, never corpus units. One must block, one must
    #: come back clear; named relative to the corpus mount so they resolve under the code mount.
    CANARIES: ClassVar[dict[str, str]] = {
        "../code/corpus/malicious/npm-postinstall-local": "blocked",
        "../code/corpus/benign/scoped-public-deps": "clear",
    }

    @staticmethod
    def rescan(
        tools: Path,
        root: Path,
        units: list[str],
        pack: Path | None,
        out: Path,
        workers: int,
        side_env: dict[str, str] | None = None,
    ) -> None:
        if not units:
            out.write_text("", encoding="utf-8")
            return
        listing = out.with_suffix(".units.txt")
        listing.write_text("".join(f"{u}\n" for u in units), encoding="utf-8")
        out.unlink(missing_ok=True)
        subprocess.run(
            [sys.executable, str(tools / "rescan_sample.py"), str(listing), str(out), str(workers)],
            cwd=root,
            env={
                **(side_env if side_env is not None else os.environ),
                **({"EXTRA_RULES": str(pack)} if pack else {}),
            },
            check=True,
            capture_output=True,
        )

    @staticmethod
    def paired(
        tools: Path,
        root: Path,
        units: list[str],
        pack: Path,
        before: Path,
        after: Path,
        workers: int,
    ) -> None:
        """Both sides at once, half the workers each: whatever else loads the machine loads both
        alike, so the runtime gate compares the pack and not the hour (run one after the other, a
        p99 ratio of 3.59 on 16 units came from a job that started between them)."""
        from concurrent.futures import ThreadPoolExecutor

        half = max(1, workers // 2)
        run_root = after.parent / f".{after.name}.sides"
        base_env = SideEnvironment.of(run_root, "base", os.environ)
        candidate_env = SideEnvironment.of(run_root, "candidate", os.environ)
        SideEnvironment.checked(run_root, base_env, candidate_env)
        with ThreadPoolExecutor(2) as pool:
            sides = [
                pool.submit(CdiLoop.rescan, tools, root, units, None, before, half, base_env),
                pool.submit(CdiLoop.rescan, tools, root, units, pack, after, half, candidate_env),
            ]
            for side in sides:
                side.result()

    @staticmethod
    def limits(config: dict[str, Any]) -> dict[str, Any]:
        """What the run ran under, on the run's own record: the worker count, the memory and CPU each side was given
        and the scan timeout. Never on a facts record, whose bytes stay the same for the same content on any machine."""
        return {
            "workers": config.get("workers", 4),
            "memory_mib": config.get("memory_mib"),
            "cpu_limit": config.get("cpu_limit"),
            "timeout_seconds": config.get("timeout_seconds"),
        }

    @staticmethod
    def canaried(sides: dict[str, Path], expected: dict[str, str]) -> dict[str, Any]:
        """Each side of a set's paired rescan as a batch checked by its canaries (`Canaries.check`): a canary row is blocked
        when the gate would block it, clear when the scan finished clean, and anything else (a failed or unfinished scan)
        is neither, so it deviates. The canary rows are then taken out of each side's file, so no measurement counts them."""
        verdicts: dict[str, Any] = {}
        for side, path in sides.items():
            rows = [
                json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line
            ]
            outcomes = []
            for row in rows:
                if row.get("file") not in expected:
                    continue
                if Gate.blocked(row):
                    outcome = "blocked"
                elif row.get("exit") == 0 and not Gate.incomplete(row):
                    outcome = "clear"
                else:
                    outcome = "unfinished"
                outcomes.append({"unit": row["file"], "outcome": outcome})
            verdicts[side] = Canaries.check(outcomes, expected)
            path.write_text(
                "".join(json.dumps(row) + "\n" for row in rows if row.get("file") not in expected),
                encoding="utf-8",
            )
        return verdicts

    @staticmethod
    def merged(off: Path, rescanned: Path, out: Path, prefix: str = "") -> None:
        fresh = {}
        for line in rescanned.read_text(encoding="utf-8").splitlines():
            if line:
                row = json.loads(line)
                row["file"] = row["file"][len(prefix) :] if prefix else row["file"]
                fresh[row["file"]] = json.dumps(row)
        rows = []
        for line in off.read_text(encoding="utf-8").splitlines():
            if line:
                rows.append(fresh.get(json.loads(line)["file"], line))
        out.write_text("".join(f"{r}\n" for r in rows), encoding="utf-8")

    @staticmethod
    def discover(config: dict[str, Any], root: Path) -> tuple[str | None, dict[str, Any]]:
        if config.get("phrase_store"):
            return CdiLoop.phrase_pack(config)
        listed = [str(root / u) for u in Path(config["misses"]).read_text(encoding="utf-8").split()]
        benign = [
            str(root / u)
            for u in Path(config["discovery_benign"]).read_text(encoding="utf-8").split()
        ]
        return Discovery.run(
            listed,
            benign,
            min_support=config.get("min_support", 3),
            max_rules=config.get("max_rules", 5),
            pack_id=config["pack_id"],
            reference=config["reference"],
            paths=config.get("paths", []),
        )

    @staticmethod
    def phrase_pack(config: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        """A candidate pack of one rule from the agent-text store (`phrase_store`, a JSON object of family to texts): the phrase
        three or more families share, within `phrase_budget` of the legitimate texts (`phrase_legit`, a JSON list). A store
        with no such phrase, or a phrase over the budget, gives no candidate and the report says why."""
        from bench.cdi.discover import Discovery
        from bench.cdi.pretest import PreTest

        store = json.loads(Path(config["phrase_store"]).read_text(encoding="utf-8"))
        legit = json.loads(Path(config["phrase_legit"]).read_text(encoding="utf-8"))
        report: dict[str, Any] = {
            "kind": "PhraseFamilyReport",
            "families": len(store),
            "legit_texts": len(legit),
        }
        try:
            found = PreTest.phrase_family(store, legit, int(config.get("phrase_budget", 0)))
        except ValueError as refusal:
            return None, {**report, "rules": 0, "refused": str(refusal)}
        report.update(
            {"rules": 1, "family_count": len(found["families"]), "legit_hits": found["legit_hits"]}
        )
        negative = next(
            (t for t in legit if not re.search(found["pattern"], t, re.IGNORECASE)),
            "an ordinary instruction",
        )
        rule = {
            "id": f"CDI.PHRASE.{hashlib.sha256(found['phrase'].encode()).hexdigest()[:12].upper()}.001",
            "version": "1.0.0",
            "category": "malicious",
            "severity": "high",
            "confidence": "medium",
            "title": "Agent instruction text several malware families share",
            "message": (
                f"This file carries an instruction phrase found in {len(found['families'])} families of confirmed malicious "
                "agent text, and in no more legitimate texts than the budget allows."
            ),
            "remediation": "Do not install it; report it to the registry.",
            "provenance": {"kind": "incident", "reference": config["reference"]},
            "evidence_policy": "masked",
            **({"paths": {"include": config["paths"]}} if config.get("paths") else {}),
            "match": {"kind": "regex", "patterns": ["(?i:" + found["pattern"] + ")"]},
            "tests": {"positive": [found["phrase"]], "negative": [negative]},
        }
        document = {
            "pack": {
                "id": config["pack_id"],
                "version": "1.0.0",
                "license": "Apache-2.0",
                "description": "Generated by bench/cdi/loop.py from the agent-text store; a candidate for the gate.",
            },
            "rules": [rule],
        }
        return Discovery.yaml(document), report

    @staticmethod
    def actual_trees(config: dict[str, Any], pack: Path) -> dict[str, str]:
        """The digest of each side's files as they are now: the scanner's code (`config["scanner_tree"]`, by default the installed
        package) for the base, and that code with the pack for the candidate: the two sides differ by the pack alone."""
        import cordon_scanner

        tree = Path(config.get("scanner_tree") or Path(cordon_scanner.__file__).parent)
        base = TreeDigest.of_directory(tree)
        return {
            "base": base,
            "candidate": hashlib.sha256((base + Gate.file_digest(str(pack))).encode()).hexdigest(),
        }

    @staticmethod
    def paired_trees(config: dict[str, Any], pack: Path) -> dict[str, Any]:
        """The pair record of a run that may begin (`bench/cdi/harness.py`): each side declared in the config (`harness`: `base` and
        `candidate`, each `{side, commit, tree_digest}`) with the digest of its files, checked again now. Raises `BadDeclaration` for
        a run that declared nothing or the same tree twice, and `EditedTree` for a side whose files are not the ones declared."""
        declared = config.get("harness")
        if not isinstance(declared, dict) or not {"base", "candidate"} <= set(declared):
            raise BadDeclaration(
                "the two sides of the run were not declared (config `harness`: base and candidate)"
            )
        return PairRun.start(
            declared["base"], declared["candidate"], CdiLoop.actual_trees(config, pack)
        )

    @staticmethod
    def heard(config: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """What earlier runs left in the feedback log (`config["feedback"]`, a folder) that this run has not read, as what to acquire or
        re-check by kind, and the watermark to keep once this run is done (the last record read, so each record is read by one run)."""
        if not config.get("feedback"):
            return {}, -1
        folder = Path(config["feedback"])
        mark_file = folder / "watermark"
        after = int(mark_file.read_text(encoding="utf-8")) if mark_file.is_file() else -1
        records, mark = Feedback.read(folder, after)
        return Feedback.acquisition(records), mark

    @staticmethod
    def digest(path: Path, name: str) -> str:
        """The sha256 of a unit that is a file; of its name where the unit is a folder (no single artifact to hash)."""
        if path.is_file():
            return Gate.file_digest(str(path))
        return hashlib.sha256(name.encode("utf-8")).hexdigest()

    @staticmethod
    def told(
        config: dict[str, Any],
        root: Path,
        pack: Path,
        run: dict[str, Any],
        decision: dict[str, Any],
    ) -> int:
        """What this run teaches the next one, appended to the feedback log: a `false_positive` for every benign unit the candidate newly
        blocked, a `miss` for each miss unit it did not touch, a `new_detection` for each it caught when it was handed off, and a
        `rollback` for a candidate the device's rollback stage stopped. Returns how many records were written."""
        if not config.get("feedback"):
            return 0
        folder = Path(config["feedback"])
        written = 0
        prefixes = {e["name"]: e.get("prefix", "") for e in config["sets"]}
        for blocked in run.get("new_benign_blocks", []):
            name, _, unit = blocked.partition(":")
            path = root / prefixes.get(name, "") / unit
            Feedback.add(
                folder,
                "false_positive",
                CdiLoop.digest(path, unit),
                {"pack": pack.name, "set": name},
            )
            written += 1
        if config.get("misses"):
            units = Path(config["misses"]).read_text(encoding="utf-8").split()
            caught = set(PackMatch.units(pack, root, units))
            handed_off = decision["outcome"] != "reject"
            for unit in units:
                if unit in caught and handed_off:
                    kind = "new_detection"
                elif unit not in caught:
                    kind = "miss"
                else:
                    continue
                Feedback.add(folder, kind, CdiLoop.digest(root / unit, unit), {"pack": pack.name})
                written += 1
        if (run.get("metrics", {}).get("stages") or {}).get("stopped_at") == "rollback":
            Feedback.add(folder, "rollback", Gate.file_digest(str(pack)), {"pack": pack.name})
            written += 1
        return written

    @staticmethod
    def timing(before: Path, after: Path, config: dict[str, Any], workers: int) -> dict[str, Any]:
        """The timing record (`bench/cdi/timing.py`) of one set's paired rescan: the times the scan itself took, base against
        candidate, at the load both sides ran at (half the workers each, and the `memory_mib` and `cpu_limit` the config states). A
        refusal (a load not stated, a time that is not positive) is carried as `refused` and fails the gate; `{}` when no unit was
        rescanned."""

        def seconds(path: Path) -> dict[str, float]:
            rows = [
                json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line
            ]
            return {row["file"]: float(row.get("seconds") or 0) for row in rows}

        base, candidate = seconds(before), seconds(after)
        if not base and not candidate:
            return {}
        load = {
            "workers": max(1, workers // 2),
            "memory_mib": config.get("memory_mib"),
            "cpu_limit": config.get("cpu_limit"),
        }
        try:
            record = Timing.record(
                base,
                candidate,
                timeout_seconds=float(config.get("timeout_seconds", 300)),
                source="scan",
                load_base=load,
                load_candidate=load,
            )
        except TimingRefused as refusal:
            return {"refused": str(refusal)}
        return {"record": record}

    @staticmethod
    def adversarial(config: dict[str, Any], pack: Path, root: Path) -> dict[str, Any]:
        """The adversarial check (`bench/cdi/mutations.py`) on the texts the pack was made from: every text file of each miss unit named
        in the config (`misses`, a list of units under `root`) is rewritten in memory by the four transforms, and the pack's own patterns
        are run on the rewrite. A pack that loses more than a fifth of its catch under any transform is rejected, as is one that has no
        miss text to rewrite: a catch that was never tried against a rewrite has not been shown to hold."""
        from bench.cdi.mutations import AdversarialGate

        if not config.get("misses"):
            return {
                "accepted": False,
                "caught": 0,
                "reasons": ["no miss units were given to rewrite"],
            }
        regexes = [regex for regex, _include, _exclude in PackMatch.patterns(pack)]
        texts = [
            blob.decode("utf-8", "replace")
            for unit in Path(config["misses"]).read_text(encoding="utf-8").split()
            for _name, blob in UnitText.files(str(root / unit))
        ]
        return AdversarialGate.check(
            lambda text: any(regex.search(text.encode("utf-8")) for regex in regexes), texts
        )

    @staticmethod
    def pretest(
        config: dict[str, Any],
        pack: Path,
        reach: dict[str, Any],
        sets: list[dict[str, Any]],
        timings: dict[str, Any],
    ) -> dict[str, Any]:
        """`PreTest.decide` for each ecosystem the pack's misses come from: the families it catches out of the family it was
        learned from (`own_family`), the legitimate rate of that ecosystem's reach, and the slowest candidate scan of its sets
        (p99, in ms) against `pretest_budget_ms`. `families` (a JSON file: each miss unit as listed in `misses` -> its `family`
        and `ecosystem`) says which family and ecosystem a caught miss is in. Every ecosystem's record is kept; `refusal` names
        each one that dropped it. A config without the families, the own family or the budget cannot be pre-tested, and the
        candidate stops here with that reason."""
        from bench.cdi.pretest import PreTest

        candidate = f"rulepack:{config['pack_id']}"
        lacking = [
            key
            for key in ("misses", "families", "own_family", "pretest_budget_ms")
            if not config.get(key)
        ]
        if lacking:
            return {
                "records": [],
                "refusal": "the pre-test needs " + ", ".join(lacking) + " in the config",
            }
        if not reach:
            # No benign listing was searched at all: the gate refuses the run for that (`requires_reach`), by name.
            return {"records": [], "refusal": None}
        listed = Path(config["misses"]).read_text(encoding="utf-8").split()
        known = json.loads(Path(config["families"]).read_text(encoding="utf-8"))
        caught = PackMatch.units(pack, Path(config["root"]), listed, config.get("workers", 4))
        by_ecosystem: dict[str, set[str]] = {}
        for unit in listed:
            if unit in known:
                by_ecosystem.setdefault(known[unit]["ecosystem"], set())
        for unit in caught:
            if unit in known:
                by_ecosystem[known[unit]["ecosystem"]].add(known[unit]["family"])
        if not by_ecosystem:
            return {
                "records": [],
                "refusal": "no miss unit has a family and an ecosystem in the families file",
            }
        served: dict[str, Any] = {}
        if config.get("facts"):
            try:
                store, served = CdiLoop.fact_store(config["facts"])
            except ValueError as unread:
                return {"records": [], "refusal": str(unread)}
        records = []
        for ecosystem in sorted(by_ecosystem):
            area = reach.get(ecosystem, {})
            slowest = [
                float(timings[s["name"]]["record"]["candidate"]["p99"]) * 1000.0
                for s in sets
                if s.get("area") == ecosystem
                and timings.get(s["name"], {}).get("record", {}).get("candidate")
            ]
            record = PreTest.decide(
                candidate,
                ecosystem,
                families_caught=sorted(by_ecosystem[ecosystem]),
                own_family=str(config["own_family"]),
                legit_hits=int(area.get("matched", 0)),
                legit_units=int(area.get("units", 0)),
                milliseconds=max(slowest, default=0.0),
                budget_ms=float(config["pretest_budget_ms"]),
                **served,
            )
            if not slowest:
                # No rescan of this ecosystem timed the candidate: an unmeasured time never passes as 0 ms.
                record = {
                    **record,
                    "decision": "refused" if record["decision"] == "refused" else "drop",
                    "reasons": [*record["reasons"], "scan time not measured"],
                    "milliseconds": None,
                }
            records.append(record)
        dropped = [
            f"{r['ecosystem']}: {'; '.join(r['reasons'])}"
            for r in records
            if r["decision"] != "proceed"
        ]
        out: dict[str, Any] = {"records": records, "refusal": " | ".join(dropped) or None}
        if served:
            store = served["store"]
            out["facts"] = {
                "head": store.head,
                "term_version": store.term_version,
                "unread": len(store.unread),
            }
        return out

    @staticmethod
    def fact_store(facts: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        """The legitimate fact store the numbers were measured on, from the record its rebuild wrote (`Rebuilt`: head,
        term version, readers and the unread units), with what the candidate reads: the keyword arguments of
        `PreTest.decide`. A record that cannot be read is a refusal, never a store that is not there."""
        from bench.cdi.factstore import FactStore, Reader

        try:
            record = json.loads(Path(facts["store"]).read_text(encoding="utf-8"))
            readers = [
                Reader(str(name), str(version), CdiLoop._unread)
                for name, version in record["readers"].items()
            ]
            store = FactStore(readers, str(record["term_version"]), {}, str(record["head"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(
                f"the fact store's record cannot be read ({type(error).__name__}); rebuild the store"
            ) from error
        store.unread = tuple(record.get("unread") or ())
        served = {
            "store": store,
            "reads": [str(name) for name in facts.get("reads") or ()],
            "term_version": str(facts.get("term_version", "")),
            "head": facts.get("head"),
        }
        return store, served

    @staticmethod
    def _unread(content: bytes) -> Any:
        raise RuntimeError("the loop measures against a kept store; it reads no unit")

    @staticmethod
    def facts_rebuilt(facts: dict[str, Any], work: Path) -> dict[str, Any]:
        """The legitimate fact store rebuilt at the candidate's head: every unit of `units` (a JSON object, unit digest
        to its content document, null where it could not be read) read by the verdict model's readers as the head's
        tree (`tree`) has them, a fact made again only where its reader's version or the term version moved. The kept
        facts (`kept`, a JSON object) are read and written back; the record goes to the work folder and is the store
        the pre-test measures the candidate against."""
        from bench.cdi.fact_readers import FactReaders
        from bench.cdi.factstore import FactStore

        tree = Path(facts["tree"])
        kept_path = Path(facts["kept"])
        kept = json.loads(kept_path.read_text(encoding="utf-8")) if kept_path.is_file() else {}
        raw = json.loads(Path(facts["units"]).read_text(encoding="utf-8"))
        units = {
            str(d): (None if c is None else json.dumps(c, sort_keys=True).encode("utf-8"))
            for d, c in raw.items()
        }
        readers = FactReaders.readers(tree)
        store, rebuilt = FactStore(readers, "", kept).rebuild(
            units, readers, FactReaders.term_version(tree), str(facts["head"])
        )
        made = {reader.name: 0 for reader in readers}
        for _, name in store.made:
            made[name] += 1
        kept_path.write_text(json.dumps(store.kept, sort_keys=True), encoding="utf-8")
        record = {
            "head": rebuilt.head,
            "term_version": rebuilt.term_version,
            "readers": rebuilt.readers,
            "units": rebuilt.units,
            "made": rebuilt.made,
            "kept": rebuilt.kept,
            "made_by_reader": made,
            "unread": list(rebuilt.unread),
        }
        (work / "fact_store_record.json").write_text(
            json.dumps(record, indent=1, sort_keys=True), encoding="utf-8"
        )
        return record

    @staticmethod
    def stages(
        config: dict[str, Any], reach: dict[str, Any], pretest: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """What the stages (`bench/cdi/stages.py`) are given for this candidate: the pre-test rate (the pack's exhaustive match over
        the benign listings of every area), the shadow and rollback rates when the config carries them (`shadow` and `rollback`, each
        `{"blocked": n, "units": n}`), and the latest kill-switch drill record (`drill`, a path to its JSON). With no drill record the
        candidate stops at the drill: a learned rule does not ship unless taking one back has been proved lately."""
        rates: dict[str, list[int]] = {}
        if reach:
            rates["pretest"] = [
                sum(int(r["matched"]) for r in reach.values()),
                sum(int(r["units"]) for r in reach.values()),
            ]
        for stage in ("shadow", "rollback"):
            if isinstance(config.get(stage), dict):
                rates[stage] = [int(config[stage]["blocked"]), int(config[stage]["units"])]
        drill = None
        if config.get("drill"):
            drill = json.loads(Path(config["drill"]).read_text(encoding="utf-8"))
        given: dict[str, Any] = {"rates": rates, "drill": drill}
        if pretest is not None:
            given["pretest"] = pretest
        if config.get("now"):
            given["now"] = config["now"]
        return given

    @staticmethod
    def run(config: dict[str, Any], work: Path, sign_key: Path | None) -> dict[str, Any]:
        work.mkdir(parents=True, exist_ok=True)
        acquisition, watermark = CdiLoop.heard(config)
        root = Path(config["root"])
        pack_text: str | None
        report: dict[str, Any]
        if config.get("pack"):
            # A pack a person wrote (a rapid response to an incident) is measured and gated exactly
            # as a discovered one is; only where it came from differs, and the report says so.
            pack_text = Path(config["pack"]).read_text(encoding="utf-8")
            report = {"kind": "SuppliedPack", "sha256": Gate.file_digest(config["pack"])}
        else:
            pack_text, report = CdiLoop.discover(config, root)
        (work / "discovery_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
        if pack_text is None:
            return {"outcome": "no_candidate", "discovery": report}
        pack = work / f"rulepack-{config['pack_id'].replace('.', '-')}.yaml"
        pack.write_text(pack_text, encoding="utf-8")
        try:
            pair = CdiLoop.paired_trees(config, pack)
        except (BadDeclaration, EditedTree) as refusal:
            return {
                "outcome": "refused",
                "reason": str(refusal),
                "acquisition": acquisition,
                "feedback_written": 0,
            }

        try:
            canaries = Canaries.declare(config["canaries"]) if config.get("canaries") else {}
        except BadCanary as refusal:
            return {
                "outcome": "refused",
                "reason": str(refusal),
                "acquisition": acquisition,
                "feedback_written": 0,
            }
        canary_record: dict[str, Any] = {}
        exploratory = config.get("exploratory") is True
        if not canaries and not exploratory:
            # A run whose record can gate (a ladder, pair, bar or release record) has no batch it can trust without
            # canaries; only a run marked exploratory, whose record gates nothing, may go without them.
            return {
                "outcome": "refused",
                "reason": "a run whose record can gate declares canaries: none declared",
                "acquisition": acquisition,
                "feedback_written": 0,
            }
        sets, rescanned, timings = [], {}, {}
        for entry in config["sets"]:
            units = [
                json.loads(line)["file"]
                for line in Path(entry["off"]).read_text(encoding="utf-8").splitlines()
                if line
            ]
            # A set's records name units relative to its own volume; the volume is mounted at
            # <root>/<prefix>, and the scan tool resolves units against <root>.
            prefix = entry.get("prefix", "")
            touched = PackMatch.units(pack, root / prefix, units, config.get("workers", 4))
            # Each touched unit is scanned twice in this run, without and with the pack, so the two
            # sides differ by the pack alone -- not by the machine's load when the old record was made.
            listed_units = [prefix + u for u in touched]
            tools, workers = Path(config["tools"]), config.get("workers", 4)
            before = work / f"{entry['name']}.before.jsonl"
            after = work / f"{entry['name']}.after.jsonl"
            CdiLoop.paired(tools, root, [*listed_units, *canaries], pack, before, after, workers)
            if canaries:
                canary_record[entry["name"]] = CdiLoop.canaried(
                    {"base": before, "candidate": after}, canaries
                )
                if not all(v["valid"] for v in canary_record[entry["name"]].values()):
                    # A batch whose canary deviated is thrown away whole: nothing measured in it is gated on.
                    return {
                        "outcome": "refused",
                        "reason": "a canary deviated: the batch is invalid",
                        "canaries": canary_record,
                        "acquisition": acquisition,
                        "feedback_written": 0,
                    }
            timings[entry["name"]] = CdiLoop.timing(before, after, config, workers)
            off = work / f"{entry['name']}.off.jsonl"
            on = work / f"{entry['name']}.on.jsonl"
            CdiLoop.merged(Path(entry["off"]), before, off, prefix)
            CdiLoop.merged(Path(entry["off"]), after, on, prefix)
            rescanned[entry["name"]] = {"units": len(units), "matched_and_rescanned": len(touched)}
            sets.append(
                {
                    **{k: v for k, v in entry.items() if k != "prefix"},
                    "off": str(off),
                    "on": str(on),
                }
            )

        rebuilt = None
        if (config.get("facts") or {}).get("units"):
            # The legitimate facts are made again at this head, only where a reader changed; the candidate is of
            # this head and is measured against that store.
            rebuilt = CdiLoop.facts_rebuilt(config["facts"], work)
            config = {
                **config,
                "facts": {
                    "term_version": rebuilt["term_version"],
                    "head": rebuilt["head"],
                    **config["facts"],
                    "store": str(work / "fact_store_record.json"),
                },
            }
        reach = PackMatch.reach(pack, config.get("reach", []), config.get("workers", 4))
        run, decision = Gate.evaluate(
            {
                "candidate_id": f"rulepack:{config['pack_id']}@1.0.0",
                "sets": sets,
                "reach": reach,
                "requires_reach": True,
                "adversarial": CdiLoop.adversarial(config, pack, root),
                "pack_time": {"pack": str(pack)},
                "seal_log": config.get("seal_log"),
                "timing": {"sets": timings, "max_ratio": float(config.get("max_sum_ratio", 1.1))},
                "stages": CdiLoop.stages(
                    config, reach, CdiLoop.pretest(config, pack, reach, sets, timings)
                ),
            }
        )
        run["rescanned"] = rescanned
        run["canaries"] = canary_record or "none declared"
        run["exploratory"] = exploratory
        run["limits"] = CdiLoop.limits(config)
        (work / "evaluation_run.json").write_text(
            json.dumps(run, indent=1, sort_keys=True), encoding="utf-8"
        )
        if exploratory:
            # An exploratory run is measured and recorded, and gates nothing: no signed decision, no promotion
            # bundle, no pair record, nothing told to the feedback store.
            return {
                "outcome": "exploratory",
                "gates": decision["gates"],
                "rescanned": rescanned,
                "canaries": canary_record or "none declared",
                "limits": CdiLoop.limits(config),
                "acquisition": acquisition,
                "feedback_written": 0,
            }
        if sign_key is not None:
            decision = Gate.sign(decision, sign_key.read_text(encoding="utf-8"))
        (work / "promotion_decision.json").write_text(
            json.dumps(decision, indent=1, sort_keys=True), encoding="utf-8"
        )
        if decision["outcome"] != "reject":
            bundle = work / "promotion"
            bundle.mkdir(exist_ok=True)
            (bundle / pack.name).write_text(pack_text, encoding="utf-8")
            (bundle / "decision.json").write_text(
                json.dumps(decision, sort_keys=True), encoding="utf-8"
            )
        (work / "pair_record.json").write_text(
            json.dumps(
                Row.seal(
                    {
                        "pair": pair,
                        "run_id": run["run_id"],
                        "evaluation_run_sha256": decision["evaluation_run_sha256"],
                    }
                ),
                indent=1,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        written = CdiLoop.told(config, root, pack, run, decision)
        if config.get("feedback"):
            (Path(config["feedback"]) / "watermark").write_text(str(watermark), encoding="utf-8")
        return {
            "outcome": decision["outcome"],
            "gates": decision["gates"],
            "rescanned": rescanned,
            "acquisition": acquisition,
            "feedback_written": written,
            "canaries": canary_record or "none declared",
            "limits": CdiLoop.limits(config),
            **({"facts_rebuilt": rebuilt} if rebuilt is not None else {}),
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument("--config", required=True)
        parser.add_argument("--work", required=True)
        parser.add_argument("--sign-key")
        args = parser.parse_args(argv)
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        result = CdiLoop.run(
            config, Path(args.work), Path(args.sign_key) if args.sign_key else None
        )
        print(json.dumps(result, indent=1))
        return 0 if result["outcome"] not in ("reject", "no_candidate") else 1


if __name__ == "__main__":
    sys.exit(CdiLoop.main())
