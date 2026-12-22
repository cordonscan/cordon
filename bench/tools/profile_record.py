"""Record, per unit and per place, every file the capability profile or the reached-flow facts could read, so the
feature vector under ANY limits is computed offline (profile_offline.py). Run on the MEASUREMENT TREE (limits raised),
capability detector only (FULL=1: every detector, and the feature values kept). Writes JSONL to
/out/profrec-<tag>.jsonl (resumable); prints counts only.
usage: profile_record.py <SET> <keys-file> <tag> <shard> <shards>   (rows at /pv, lever_pair at /lp, the tree at /s,
this folder at /probe)

The pure parts (`flag_bits`, `file_entry`, `pick`, `shard_of`) are tested on synthetic files
(tests/unit/bench/test_refit_tools.py); `main` needs the scanner."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, ClassVar

sys.path[:0] = [str(Path(__file__).resolve().parent)]
from profile_offline import ProfileOffline  # noqa: E402


class ProfileRecord:
    LEGACY: ClassVar[tuple[int, int]] = (1_000_000, 50)
    RAISED: ClassVar[tuple[int, int]] = (16_777_216, 10_000)
    #: The place of each flag bit of a file entry.
    PLACE_BITS: ClassVar[tuple[tuple[int, str], ...]] = (
        (1, "install"),
        (2, "import"),
        (4, "agent"),
        (8, "closure"),
    )

    @classmethod
    def flag_bits(cls, path: str, places: dict[str, Any]) -> int:
        """The places (`places` maps a place name to its set of paths) that hold this file, as the entry's flag bits."""
        return sum(bit for bit, key in cls.PLACE_BITS if path in places[key])

    @staticmethod
    def file_entry(
        size: int, flags: int, code: Any, labels: Any, download: Any, reach: Any
    ) -> list[Any]:
        """One record file: [size, flags, code, labels, download, reach] (see profile_offline); labels None when the
        labelling gave none."""
        return [
            size,
            flags,
            int(code),
            None if labels is None else sorted(labels),
            int(bool(download)),
            sorted(set(reach)),
        ]

    @staticmethod
    def finding_entry(
        rule_id: Any,
        severity: Any,
        confidence: Any,
        category: Any,
        path: Any,
        line: Any,
        detector: Any,
    ) -> list[Any]:
        """One finding as a scan row keeps it (the shape the measurement census reads): [rule, severity, confidence,
        category, path, line, detector], the three vocabulary words in lower case. A finding with no line keeps 0, with
        no detector an empty name."""
        return [
            str(rule_id),
            str(severity).lower(),
            str(confidence).lower(),
            str(category),
            str(path),
            int(line or 0),
            str(detector or ""),
        ]

    @staticmethod
    def limits_id(
        bytes_limit: int, files_limit: int, shipped: tuple[int, int] = (1_000_000, 50)
    ) -> str:
        """The label of the profile limits a tree scans with: `shipped` for the shipped values, else
        `raised-<bytes>-<files>`. Rows from a tree with raised limits are an internal measurement, never the release's
        figure (the census and its report say so from this label)."""
        if (int(bytes_limit), int(files_limit)) == tuple(shipped):
            return "shipped"
        return f"raised-{int(bytes_limit)}-{int(files_limit)}"

    @staticmethod
    def pick(paths: dict[str, str], keys_name: str, limit: int | None = None) -> list[str]:
        """The unit keys to scan: `ALL:<n>` is the first n of every key ordered by the sha1 of the key; any other name
        is a file of keys, kept when it is a known unit."""
        name = os.path.basename(keys_name)  # noqa: PTH119 -- basename's meaning, trailing slash included
        if name.startswith("ALL:"):
            ordered = sorted(
                paths, key=lambda k: hashlib.sha1(k.encode(), usedforsecurity=False).hexdigest()
            )
            wanted = ordered[: int(name[4:].removesuffix(".txt"))]
        else:
            lines = Path(keys_name).read_text(encoding="utf-8").splitlines()
            wanted = [line.strip() for line in lines if line.strip() and line.strip() in paths]
        return wanted[:limit] if limit else wanted

    @staticmethod
    def mcp_claims(path: Any, verdict: dict) -> dict[str, Any]:
        """The measure-only MCP claims of a package (`McpClaims.record`), or nothing: when the scanner under test does
        not have them, when the package has no tool description, or when its code cannot be read."""
        try:
            from concealment_features import Concealment

            from cordon_scanner.detect.agents.measure.mcp_claims import McpClaims
        except ImportError:
            return {}
        sources = [
            (name, data.decode("utf-8", errors="replace"))
            for name, data in Concealment.named(Path(path))
        ]
        package = verdict.get("package") if isinstance(verdict.get("package"), dict) else {}
        return dict(McpClaims.record(sources, package).get("measure", {}))

    @staticmethod
    def done_keys(files: list[str]) -> set[str]:
        """The unit keys the given row files already hold (a file that is not there holds none): a run skips these."""
        done: set[str] = set()
        for name in files:
            if not Path(name).exists():
                continue
            for line in Path(name).read_text(encoding="utf-8").splitlines():
                with contextlib.suppress(ValueError, KeyError):
                    done.add(json.loads(line)["k"])
        return done

    @staticmethod
    def shard_of(wanted: list[str], shard: int, shards: int) -> list[str]:
        """The units one shard scans: every `shards`-th, from `shard`."""
        return [k for i, k in enumerate(wanted) if i % shards == shard]

    @classmethod
    def main(cls) -> None:
        sys.path[:0] = ["/lp", "/t", "/s/src"]
        import dataclasses

        import lever_pair
        from concealment_features import Concealment
        from measure_features import Incomplete, MeasureFeatures, Shallowest

        from cordon_scanner import Scanner
        from cordon_scanner.decide.policy_gate import PolicyGate
        from cordon_scanner.detect.code.reached_flows import ReachedFlows
        from cordon_scanner.engine.engine import Engine
        from cordon_scanner.engine.isolation.analysis_facts import ParentAnalysis
        from cordon_scanner.foundation.config.settings import Config

        if os.environ.get("FINDINGS") and not os.environ.get("FULL"):
            sys.exit("refused: FINDINGS keeps the findings of every detector, so it needs FULL=1")
        if os.environ.get("FINDINGS") and not os.environ.get("LIMITS_ID"):
            sys.exit(
                "refused: FINDINGS needs LIMITS_ID, the label of the limits the tree scans with "
                "(shipped or raised-<bytes>-<files>)"
            )

        name, keys_file, tag, shard, shards = sys.argv[1:6]
        shard, shards = int(shard), int(shards)
        captured: list = []
        engine_out: list = []
        original = Engine._capability_profile

        def wrapped(self, units, ctx, facts):
            out = original(self, units, ctx, facts)
            places = {
                "install": ctx.install_hook_paths | ctx.install_entry_paths,
                "import": ctx.import_entry_paths,
                "agent": ctx.agent_run_paths,
                "closure": ReachedFlows.places(ctx)["closure"],
            }
            files = []
            for unit in units:
                path = unit.path
                flags = cls.flag_bits(path, places)
                if not flags:
                    continue
                code = path.rsplit("!", 1)[-1].lower().endswith(ReachedFlows.CODE)
                files.append(
                    cls.file_entry(
                        unit.content.size,
                        flags,
                        code,
                        ParentAnalysis.labels(facts, path),
                        ParentAnalysis.runs_download(facts, path),
                        facts.get(path, {}).get("reached.flow", ()),
                    )
                )
            captured[:] = [files]
            engine_out[:] = [out]
            return out

        Engine._capability_profile = wrapped
        config = Config.default().with_overrides(use_cache=False)
        holder = Scanner(config)
        detector_owner = next(
            (
                getattr(holder, n)
                for n in dir(holder)
                if not n.startswith("__") and hasattr(getattr(holder, n, None), "detectors")
            ),
            None,
        )
        ids = [d.id for d in detector_owner.detectors]
        config = config.with_overrides(
            detectors={}
            if os.environ.get("FULL")
            else {i: False for i in ids if i != "capability"},
            limits=dataclasses.replace(
                config.limits, total_timeout=float(os.environ.get("TOTAL_TIMEOUT") or "3600")
            ),
        )
        scanner = Scanner(config)
        if name == "SK":
            paths = {u.name: f"/sk/units/{u.name}" for u in Path("/sk/units").iterdir()}
        else:
            paths = {u["k"]: u["path"] for u in lever_pair.Harness.units(name, "all")}
        wanted = cls.pick(
            paths, keys_file, int(os.environ["LIMIT"]) if os.environ.get("LIMIT") else None
        )
        mine = cls.shard_of(wanted, shard, shards)
        target = f"/out/profrec-{tag}.jsonl"
        done = cls.done_keys([target])
        todo = [k for k in mine if k not in done]
        print(f"SHARD {shard} OF {shards} UNITS {len(mine)} TODO {len(todo)}", flush=True)
        with Path(target).open("a", encoding="utf-8") as handle:
            for n, key in enumerate(todo, 1):
                started = time.monotonic()
                captured[:] = []
                try:
                    result = scanner.scan(Path(paths[key]))
                except Exception:  # noqa: BLE001
                    handle.write(json.dumps({"k": key, "error": True}) + "\n")
                    handle.flush()
                    continue
                files = captured[0] if captured else None
                row = {
                    "k": key,
                    "t": round(time.monotonic() - started, 1),
                    "cc": result.content_complete,
                    "files": files,
                }
                row["gaps"] = sorted(
                    {
                        f.rule_id
                        for f in result.findings
                        if f.rule_id.startswith(("OPERATIONAL.", "POLICY.", "SCAN."))
                    }
                )
                tree_file = Path("/s/.tree-commit")
                row["tree"] = (
                    tree_file.read_text(encoding="utf-8").strip() if tree_file.exists() else ""
                )
                verdict = result.verdict if isinstance(result.verdict, dict) else {}
                features = (
                    verdict.get("features") if isinstance(verdict.get("features"), dict) else {}
                )
                row["schema"] = features.get("schema", "")
                row["area"] = verdict.get("area", "")
                measure_started = time.monotonic()
                row["measure"] = {
                    **MeasureFeatures.row(Shallowest.read(paths[key])),
                    "concealment": Concealment.of(paths[key]),
                    "incomplete": Incomplete.of(
                        (f.rule_id for f in result.findings), result.content_complete
                    ),
                }
                row["measure_t"] = round(time.monotonic() - measure_started, 3)
                # Where the package's files run from (`ScanResult.places` is not in the scan's JSON), each place's paths.
                row["places"] = {
                    place: sorted(places)[:2000]
                    for place, places in sorted((result.places or {}).items())
                }
                claims = ProfileRecord.mcp_claims(paths[key], verdict)
                if claims:
                    row["measure"].update(claims)
                if os.environ.get("FULL"):
                    row["features"] = features.get("values", {})
                if os.environ.get("FINDINGS"):
                    # What the miss census reads (it counts what a user would be blocked by): the gate's exit status,
                    # completeness, every finding in full, and the label of the limits the tree scanned with.
                    row["exit"] = int(PolicyGate.evaluate(result, config.policy).exit_code)
                    row["content_complete"] = result.content_complete
                    row["findings"] = [
                        cls.finding_entry(
                            f.rule_id,
                            f.severity.name,
                            f.confidence.name,
                            f.category.value,
                            f.location.path,
                            f.location.line,
                            f.detector,
                        )
                        for f in result.findings
                    ]
                    row["limits"] = os.environ.get("LIMITS_ID", "")
                if files is not None and engine_out:
                    row["engine_hash"] = ProfileOffline.digest(engine_out[0])
                    offline = ProfileOffline.offline(files, *cls.RAISED)
                    row["offline_same"] = ProfileOffline.digest(offline) == row["engine_hash"]
                    row["legacy_hash"] = ProfileOffline.digest(
                        ProfileOffline.offline(files, *cls.LEGACY)
                    )
                handle.write(json.dumps(row) + "\n")
                handle.flush()
                if n % 20 == 0:
                    print(f"DONE {n} OF {len(todo)}", flush=True)
        print("ALL_DONE", flush=True)


if __name__ == "__main__":
    ProfileRecord.main()
