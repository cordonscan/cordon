"""A capture run, end to end through `CaptureIntake.run`, declares the loop's standing canaries without being told to,
scans them with the real scanner on both sides of every set and reads each to the end; a run whose blocked canary does
not block is refused before anything is gated on."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.cdi.capture import CaptureIntake
from bench.cdi.discover import Discovery
from bench.cdi.harness import PairRun
from bench.cdi.loop import CdiLoop

from support import ROOT, requires_malicious_corpus

#: The rescan tool the loop calls: a canary (a unit under the code mount) is scanned by the real scanner and its row
#: written as the measurement tool writes it, and also kept in `seen.jsonl` beside the tool, since the loop takes
#: canary rows out of its own files; a captured unit is a stand-in miss, read to the end.
TOOL = """\
import json, os, subprocess, sys, time
listing, out = sys.argv[1], sys.argv[2]
seen = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen.jsonl")
rows = []
for unit in open(listing).read().split():
    if not unit.startswith("../code/"):
        rows.append({"file": unit, "exit": 0, "seconds": 1.0, "content_complete": True, "findings": []})
        continue
    began = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-m", "cordon_scanner", "scan", unit, "--offline", "--no-color", "--quiet",
         "--format", "json", "--jobs", "1"],
        capture_output=True, text=True,
    )
    report = json.loads(done.stdout)
    row = {"file": unit, "exit": done.returncode, "seconds": time.monotonic() - began,
           "content_complete": report["content_complete"] is True, "findings": []}
    rows.append(row)
    with open(seen, "a") as handle:
        handle.write(json.dumps(row) + "\\n")
open(out, "w").write("".join(json.dumps(r) + "\\n" for r in rows))
"""

SHARED = "run: send-marker --to collector.invalid --token placeholder-value"


class CaptureRun:
    """One capture run over a two-release export: the corpus mount `/c` and the repository at the code mount beside it."""

    @staticmethod
    def export(tmp_path: Path, root: Path, prefix: str) -> Path:
        shas = {
            CaptureIntake.half(f"{i:064x}"): f"{i:064x}" for i in range(64)
        }  # one release in each half
        export = tmp_path / "export"
        export.mkdir()
        rows = []
        for sha in shas.values():
            unit = f"npm/{sha}"
            (root / prefix / unit).mkdir(parents=True)
            (root / prefix / unit / "index.js").write_text(
                "module.exports = 1;\n", encoding="utf-8"
            )
            rows.append(
                {
                    "ecosystem": "npm",
                    "sha256": sha,
                    "state": "confirmed_malicious",
                    "tier": "confirmed",
                    "file": unit,
                }
            )
        (export / "manifest.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
        )
        return export

    @staticmethod
    def pack(tmp_path: Path) -> Path:
        misses = []
        for i in range(3):
            unit = tmp_path / "pack-from" / f"m{i}" / ".github" / "workflows"
            unit.mkdir(parents=True)
            (unit / "ci.yml").write_text(SHARED + "\n", encoding="utf-8")
            misses.append(str(unit.parents[1]))
        text, _ = Discovery.run(
            misses, [], min_support=3, max_rules=5, pack_id="cdi.cap", reference="t", paths=[]
        )
        assert text is not None
        path = tmp_path / "rulepack-cdi-cap.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    @staticmethod
    def run(tmp_path: Path, canaries: dict[str, str] | None = None) -> tuple[dict, Path]:
        mounts = tmp_path / "mounts"
        root = mounts / CdiLoop.CORPUS_MOUNT.strip("/")
        root.mkdir(parents=True)
        (mounts / CdiLoop.CODE_MOUNT.strip("/")).symlink_to(ROOT, target_is_directory=True)
        prefix = "x/"
        export = CaptureRun.export(tmp_path, root, prefix)
        tools = tmp_path / "tools"
        tools.mkdir()
        (tools / "rescan_sample.py").write_text(TOOL, encoding="utf-8")
        frozen = tmp_path / "frozen-scanner"
        frozen.mkdir()
        (frozen / "engine.py").write_text("RULES = 1\n", encoding="utf-8")
        pack = CaptureRun.pack(tmp_path)
        declared: dict = {"pack": str(pack), "scanner_tree": str(frozen)}
        digests = CdiLoop.actual_trees(declared, pack)
        declared["harness"] = {
            "base": PairRun.declare("base", "a" * 40, digests["base"]),
            "candidate": PairRun.declare("candidate", "b" * 40, digests["candidate"]),
        }
        discovery_benign = tmp_path / "discovery-benign.txt"
        discovery_benign.write_text("", encoding="utf-8")
        result = CaptureIntake.run(
            export=export,
            root=root,
            prefix=prefix,
            tools=tools,
            benign_sets=[],
            discovery_benign=discovery_benign,
            pack_id="cdi.cap",
            work=tmp_path / "work",
            sign_key=None,
            workers=2,
            canaries=canaries,
            declared=declared,
        )
        return result, tools / "seen.jsonl"


@requires_malicious_corpus
class TestACaptureRunScansItsDefaultCanariesReadWhole:
    def test_the_default_canaries_are_declared_scanned_on_every_side_and_read_whole(
        self, tmp_path: Path
    ) -> None:
        result, seen = CaptureRun.run(tmp_path)
        config = json.loads((tmp_path / "work" / "loop-config.json").read_text(encoding="utf-8"))
        assert config["canaries"] == CdiLoop.CANARIES
        assert result["outcome"] != "refused"
        record = result["canaries"]
        assert sorted(record) == ["captured-dev", "captured-sealed"]
        for sides in record.values():
            assert sorted(sides) == ["base", "candidate"]
            assert all(v["valid"] and v["canaries"] == 2 for v in sides.values())
        rows = [json.loads(line) for line in seen.read_text(encoding="utf-8").splitlines()]
        # Two sets, two sides each, every canary on each.
        assert len(rows) == 2 * 2 * len(CdiLoop.CANARIES)
        assert all(r["content_complete"] for r in rows)
        assert {r["file"]: r["exit"] for r in rows} == {
            name: 1 if want == "blocked" else 0 for name, want in CdiLoop.CANARIES.items()
        }

    def test_a_run_whose_blocked_canary_does_not_block_is_refused(self, tmp_path: Path) -> None:
        canaries = {
            "../code/corpus/benign/npm-native-build": "blocked",
            "../code/corpus/benign/scoped-public-deps": "clear",
        }
        result, _ = CaptureRun.run(tmp_path, canaries)
        assert result["outcome"] == "refused"
        assert result["reason"] == "a canary deviated: the batch is invalid"
        deviating = [v["deviating"] for v in result["canaries"]["captured-dev"].values()]
        assert deviating == [["../code/corpus/benign/npm-native-build"]] * 2
        assert not (tmp_path / "work" / "loop" / "promotion_decision.json").exists()


class TestTheExportFixture:
    @pytest.mark.parametrize("half", ["dev", "sealed"])
    def test_the_export_has_a_release_in_each_half(self, half: str) -> None:
        assert any(CaptureIntake.half(f"{i:064x}") == half for i in range(64))
