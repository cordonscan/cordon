#!/usr/bin/env python3
"""A named corpus scanned for the accuracy page: the manifest and scan rows the measurement scorer reads.

The two named corpora are the GhostAction CI campaign (its workflow files, a sealed held-out set) and the Agent Threat
Rules attack cases (a public catalogue, so a work set). Each unit is one folder; the run scans each with the scanner
as the CLI decides (the policy gate's exit status, completeness, every finding) and writes:

    <out>/<pool>/manifest.json   pool id, ecosystem, kind, split, sealed, unit count and the digest of the unit ids
    <out>/<pool>/rows.jsonl      one row per unit: `file` (a positional id), `exit`, `content_complete`, `findings`

A unit is named by its place in the list (`<pool>-00000`), never by a name or path from the set. A scan that fails is
a row with exit 2 and incomplete content, so the scorer counts it unscored, never clear. The scorer
(`intel.helpers.measurement.scoring` in the backend) pairs a base and a candidate run into the pool result the gate
signs. Runs ONLY inside safe-run (--network none), the set mounted read-only; prints counts only:

    python -I /code/bench/cdi/corpus_rows.py --pool ghostaction-ci --list /in/units.txt --out /out
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

ROOT = Path(__file__).resolve().parents[2]

Scan = Callable[[Path], tuple[int, bool, list[Any]]]


class CorpusRows:
    #: The named corpora as the backend registers them (`PublishedCorpora` and the measurement set registry).
    CORPORA: ClassVar[dict[str, dict[str, Any]]] = {
        "ghostaction-ci": {
            "ecosystem": "actions",
            "kind": "malware",
            "split": "heldout",
            "sealed": True,
        },
        "agent-threat-rules": {
            "ecosystem": "agents",
            "kind": "malware",
            "split": "work",
            "sealed": False,
        },
    }
    _scanner: ClassVar[Any] = None

    @classmethod
    def _described(cls, pool_id: str) -> dict[str, Any]:
        if pool_id not in cls.CORPORA:
            raise ValueError(f"{pool_id} is not a named corpus")
        return cls.CORPORA[pool_id]

    @staticmethod
    def ids(pool_id: str, count: int) -> list[str]:
        return [f"{pool_id}-{index:05d}" for index in range(count)]

    @classmethod
    def manifest(cls, pool_id: str, count: int) -> dict[str, Any]:
        listed = "\n".join(cls.ids(pool_id, count)).encode("utf-8")
        return {
            "pool_id": pool_id,
            **cls._described(pool_id),
            "units": count,
            "list_sha256": hashlib.sha256(listed).hexdigest(),
        }

    @staticmethod
    def finding(f: Any) -> list[Any]:
        """One finding in the shape every scan row keeps: rule, severity, confidence, category, path, line, detector."""
        return [
            str(f.rule_id),
            str(f.severity.name).lower(),
            str(f.confidence.name).lower(),
            str(f.category.value),
            str(f.location.path),
            int(f.location.line or 0),
            str(f.detector or ""),
        ]

    @classmethod
    def scanned(cls, folder: Path) -> tuple[int, bool, list[Any]]:
        """The scanner as the CLI decides: the policy gate's exit status, completeness and the findings."""
        if cls._scanner is None:
            sys.path.insert(0, str(ROOT / "src"))
            from cordon_scanner import Scanner
            from cordon_scanner.foundation.config.settings import Config

            cls._scanner = Scanner(Config.default().with_overrides(use_cache=False))
        from cordon_scanner import PolicyGate

        result = cls._scanner.scan(folder)
        exit_code = int(PolicyGate.evaluate(result, cls._scanner.config.policy).exit_code)
        return exit_code, bool(result.content_complete), list(result.findings)

    @classmethod
    def rows(
        cls, pool_id: str, folders: list[Path], scan: Scan | None = None
    ) -> list[dict[str, Any]]:
        cls._described(pool_id)
        scan = scan or cls.scanned
        out = []
        for unit, folder in zip(cls.ids(pool_id, len(folders)), folders, strict=True):
            try:
                exit_code, complete, findings = scan(folder)
                row = {"file": unit, "exit": exit_code, "content_complete": complete}
                row["findings"] = [cls.finding(f) for f in findings]
            except ImportError:
                # The bench itself is broken, not the unit: every row would read unscored, so the run stops.
                raise
            except Exception:  # noqa: BLE001 - a unit the scan could not finish is unscored, never clear
                row = {"file": unit, "exit": 2, "content_complete": False, "findings": []}
            out.append(row)
        return out

    @classmethod
    def run(cls, pool_id: str, listing: Path, out: Path, scan: Scan | None = None) -> int:
        folders = [
            Path(line.strip())
            for line in listing.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rows = cls.rows(pool_id, folders, scan)
        target = out / pool_id
        target.mkdir(parents=True, exist_ok=True)
        (target / "manifest.json").write_text(
            json.dumps(cls.manifest(pool_id, len(folders))), encoding="utf-8"
        )
        (target / "rows.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
        )
        blocked = sum(r["exit"] == 1 for r in rows)
        failed = sum(r["exit"] not in (0, 1) or r["content_complete"] is False for r in rows)
        print(f"{pool_id}: units {len(rows)} exit-blocked {blocked} incomplete {failed}")
        return 0

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument("--pool", required=True, choices=sorted(cls.CORPORA))
        parser.add_argument("--list", required=True, type=Path)
        parser.add_argument("--out", required=True, type=Path)
        args = parser.parse_args(argv)
        return cls.run(args.pool, args.list, args.out)


if __name__ == "__main__":
    sys.exit(CorpusRows.main())
