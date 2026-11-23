"""Record, per unit and per place, every file the capability profile or the reached-flow facts could read, so the feature vector under ANY limits is computed offline
(profile_offline.py). Run on the MEASUREMENT TREE (limits raised), capability detector only (FULL=1: every detector, and the feature values kept). Writes JSONL to
/out/profrec-<tag>.jsonl (resumable); prints counts only.
usage: profile_record.py <SET> <keys-file> <tag> <shard> <shards>   (rows at /pv, lever_pair at /lp, the tree at /s, this folder at /probe)

The pure parts (`flag_bits`, `file_entry`, `pick`, `shard_of`) are tested on synthetic files (tests/unit/bench/test_refit_tools.py); `main` needs the scanner."""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import measure_features  # noqa: E402
import profile_offline  # noqa: E402

LEGACY = (1_000_000, 50)
RAISED = (16_777_216, 10_000)
#: The place of each flag bit of a file entry.
PLACE_BITS = ((1, "install"), (2, "import"), (4, "agent"), (8, "closure"))


def flag_bits(path, places):
    """The places (`places` maps a place name to its set of paths) that hold this file, as the entry's flag bits."""
    return sum(bit for bit, key in PLACE_BITS if path in places[key])


def file_entry(size, flags, code, labels, download, reach):
    """One record file: [size, flags, code, labels, download, reach] (see profile_offline); labels None when the labelling gave none."""
    return [size, flags, int(code), None if labels is None else sorted(labels), int(bool(download)), sorted(set(reach))]


def finding_entry(rule_id, severity, confidence, category, path, line, detector):
    """One finding as a scan row keeps it (the shape the measurement census reads): [rule, severity, confidence, category, path, line, detector], the
    three vocabulary words in lower case. A finding with no line keeps 0, with no detector an empty name."""
    return [str(rule_id), str(severity).lower(), str(confidence).lower(), str(category), str(path), int(line or 0), str(detector or "")]


def limits_id(bytes_limit, files_limit, shipped=(1_000_000, 50)):
    """The label of the profile limits a tree scans with: `shipped` for the shipped values, else `raised-<bytes>-<files>`. Rows from a tree with raised
    limits are an internal measurement, never the release's figure (the census and its report say so from this label)."""
    if (int(bytes_limit), int(files_limit)) == tuple(shipped):
        return "shipped"
    return f"raised-{int(bytes_limit)}-{int(files_limit)}"


def pick(paths, keys_name, limit=None):
    """The unit keys to scan: `ALL:<n>` is the first n of every key ordered by the sha1 of the key; any other name is a file of keys, kept when it is a known unit."""
    name = os.path.basename(keys_name)
    if name.startswith("ALL:"):
        wanted = sorted(paths, key=lambda k: hashlib.sha1(k.encode()).hexdigest())[: int(name[4:].removesuffix(".txt"))]
    else:
        wanted = [line.strip() for line in Path(keys_name).read_text().splitlines() if line.strip() and line.strip() in paths]
    return wanted[:limit] if limit else wanted


def shard_of(wanted, shard, shards):
    """The units one shard scans: every `shards`-th, from `shard`."""
    return [k for i, k in enumerate(wanted) if i % shards == shard]


def main():
    sys.path[:0] = ["/lp", "/t", "/s/src"]
    import dataclasses

    import lever_pair

    from cordon_scanner import Scanner
    from cordon_scanner.decide.policy import PolicyGate
    from cordon_scanner.detect.code.reached_flows import ReachedFlows
    from cordon_scanner.engine.engine import Engine
    from cordon_scanner.engine.isolation.analysis_facts import ParentAnalysis
    from cordon_scanner.foundation.config.settings import Config

    if os.environ.get("FINDINGS") and not os.environ.get("FULL"):
        sys.exit("refused: FINDINGS keeps the findings of every detector, so it needs FULL=1")
    if os.environ.get("FINDINGS") and not os.environ.get("LIMITS_ID"):
        sys.exit("refused: FINDINGS needs LIMITS_ID, the label of the limits the tree scans with (shipped or raised-<bytes>-<files>)")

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
            flags = flag_bits(path, places)
            if not flags:
                continue
            code = path.rsplit("!", 1)[-1].lower().endswith(ReachedFlows.CODE)
            files.append(
                file_entry(
                    unit.content.size, flags, code, ParentAnalysis.labels(facts, path),
                    ParentAnalysis.runs_download(facts, path), facts.get(path, {}).get("reached.flow", ()),
                )
            )
        captured[:] = [files]
        engine_out[:] = [out]
        return out

    Engine._capability_profile = wrapped
    config = Config.default().with_overrides(use_cache=False)
    holder = Scanner(config)
    detector_owner = next((getattr(holder, n) for n in dir(holder) if not n.startswith("__") and hasattr(getattr(holder, n, None), "detectors")), None)
    ids = [d.id for d in detector_owner.detectors]
    config = config.with_overrides(
        detectors={} if os.environ.get("FULL") else {i: False for i in ids if i != "capability"},
        limits=dataclasses.replace(config.limits, total_timeout=float(os.environ.get("TOTAL_TIMEOUT") or "3600")),
    )
    scanner = Scanner(config)
    paths = {u: f"/sk/units/{u}" for u in os.listdir("/sk/units")} if name == "SK" else {u["k"]: u["path"] for u in lever_pair.Harness.units(name, "all")}
    wanted = pick(paths, keys_file,int(os.environ["LIMIT"]) if os.environ.get("LIMIT") else None)
    mine = shard_of(wanted, shard, shards)
    target = f"/out/profrec-{tag}.jsonl"
    done = set()
    if os.path.exists(target):
        for line in Path(target).read_text().splitlines():
            try:
                done.add(json.loads(line)["k"])
            except ValueError:
                pass
    todo = [k for k in mine if k not in done]
    print(f"SHARD {shard} OF {shards} UNITS {len(mine)} TODO {len(todo)}", flush=True)
    with open(target, "a") as handle:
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
            row = {"k": key, "t": round(time.monotonic() - started, 1), "cc": result.content_complete, "files": files}
            row["gaps"] = sorted({f.rule_id for f in result.findings if f.rule_id.startswith(("OPERATIONAL.", "POLICY.", "SCAN."))})
            tree_file = Path("/s/.tree-commit")
            row["tree"] = tree_file.read_text().strip() if tree_file.exists() else ""
            verdict = result.verdict if isinstance(result.verdict, dict) else {}
            features = verdict.get("features") if isinstance(verdict.get("features"), dict) else {}
            row["schema"] = features.get("schema", "")
            row["area"] = verdict.get("area", "")
            row["measure"] = measure_features.MeasureFeatures.row(measure_features.Shallowest.read(paths[key]))
            if os.environ.get("FULL"):
                row["features"] = features.get("values", {})
            if os.environ.get("FINDINGS"):
                # What the miss census reads (it counts what a user would be blocked by): the gate's exit status, completeness, every finding in full,
                # and the label of the limits the tree scanned with.
                row["exit"] = int(PolicyGate.evaluate(result, config.policy).exit_code)
                row["content_complete"] = result.content_complete
                row["findings"] = [
                    finding_entry(f.rule_id, f.severity.name, f.confidence.name, f.category.value, f.location.path, f.location.line, f.detector)
                    for f in result.findings
                ]
                row["limits"] = os.environ.get("LIMITS_ID", "")
            if files is not None and engine_out:
                row["engine_hash"] = profile_offline.digest(engine_out[0])
                row["offline_same"] = profile_offline.digest(profile_offline.offline(files, *RAISED)) == row["engine_hash"]
                row["legacy_hash"] = profile_offline.digest(profile_offline.offline(files, *LEGACY))
            handle.write(json.dumps(row) + "\n")
            handle.flush()
            if n % 20 == 0:
                print(f"DONE {n} OF {len(todo)}", flush=True)
    print("ALL_DONE", flush=True)


if __name__ == "__main__":
    main()
