"""The scheduled dataset export: the Cloud's retained, labelled releases in, each due area's train, eval and fresh lists out.

    python -m bench.cdi.export_schedule --manifest MANIFEST.jsonl --families FAMILIES.json --out DIR \\
        --fresh-after YYYY-MM-DD [--now ISO-TIME]

The manifest is what `manage.py retained_export` writes (one release a line: ecosystem, sha256, retained_at, the label store's state
and tier, ...). A release enters only when the label store calls it `confirmed_malicious` at tier `confirmed` or `corroborated`
(`CaptureIntake.labelled`): a silver or unlabelled release never does, so an upload cannot label itself into a dataset.

A unit's family is not in the manifest: it is read from the families file (`{sha256: family}`), which is written where the units
themselves are read (the family rule needs their content and campaign fingerprints). A labelled release with no family there is
counted as `no_family` and kept out of every list, never put in train.

Each unit is `{"digest": sha256, "family", "first_seen": the date it was retained}`, and its area is its ecosystem. An area is due when
it has never run or its last run is `SCHEDULE[area]` days old or more; a due area is exported by `DatasetExport.export` into
`<out>/<area>` (its eval list frozen once written), and the run is recorded in `<out>/<area>/run.json`. An area the schedule does not
hold is counted and left alone. Only counts are printed or recorded, never a digest or a family name.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from bench.cdi.capture import CaptureIntake
from bench.cdi.export import DatasetExport

from cordon_scanner.ecosystems.registry import EcosystemRegistry


class ExportSchedule:
    #: Days between exports of an area.
    EVERY_DAYS: ClassVar[int] = 7
    #: Every ecosystem the scanner knows, from its registry, and the loop's own areas beside them; a release in any
    #: other area is counted as unscheduled and not exported.
    SCHEDULE: ClassVar[dict[str, int]] = dict.fromkeys(
        [*EcosystemRegistry.BY_ID, "mcp", "skills"], EVERY_DAYS
    )

    def __init__(self, out: Path, now: datetime) -> None:
        self.out = out
        self.now = now

    def last_run(self, area: str) -> dict[str, Any] | None:
        path = self.out / area / "run.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def due(self, area: str) -> bool:
        last = self.last_run(area)
        if last is None:
            return True
        ran = datetime.fromisoformat(str(last["ran_at"]))
        return self.now - ran >= timedelta(days=self.SCHEDULE[area])

    @staticmethod
    def units(
        manifest: Path, families: dict[str, str]
    ) -> tuple[dict[str, list[dict[str, Any]]], int]:
        """The labelled releases as units by area, and how many had no family."""
        by_area: dict[str, list[dict[str, Any]]] = {}
        no_family = 0
        for row in CaptureIntake.labelled(manifest):
            family = families.get(row["sha256"])
            if not family:
                no_family += 1
                continue
            by_area.setdefault(str(row["ecosystem"]), []).append(
                {
                    "digest": row["sha256"],
                    "family": family,
                    "first_seen": str(row["retained_at"])[:10],
                }
            )
        return by_area, no_family

    def run(
        self, manifest: Path, families: dict[str, str], fresh_after: str
    ) -> dict[str, Any]:
        by_area, no_family = self.units(manifest, families)
        exported: dict[str, dict[str, int]] = {}
        not_due: list[str] = []
        for area in sorted(self.SCHEDULE):
            if not self.due(area):
                not_due.append(area)
                continue
            counts = DatasetExport.export(
                by_area.get(area, []), self.out / area, area, fresh_after
            )
            (self.out / area / "run.json").write_text(
                json.dumps(
                    {
                        "ran_at": self.now.isoformat(),
                        "fresh_after": fresh_after,
                        **counts,
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            exported[area] = counts
        unscheduled = sum(
            len(units) for area, units in by_area.items() if area not in self.SCHEDULE
        )
        return {
            "exported": exported,
            "not_due": not_due,
            "no_family": no_family,
            "unscheduled": unscheduled,
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(
            prog="python -m bench.cdi.export_schedule",
            description="Export each due area's train, eval and fresh lists from the retained, labelled releases.",
        )
        parser.add_argument(
            "--manifest",
            required=True,
            type=Path,
            help="retained_export's manifest.jsonl",
        )
        parser.add_argument(
            "--families",
            required=True,
            type=Path,
            help="a JSON object: sha256 -> family",
        )
        parser.add_argument(
            "--out",
            required=True,
            type=Path,
            help="the datasets folder; one folder per area",
        )
        parser.add_argument(
            "--fresh-after",
            required=True,
            help="the date (YYYY-MM-DD) from which a unit is fresh",
        )
        parser.add_argument(
            "--now", help="the time of this run (ISO); now when not given"
        )
        args = parser.parse_args(argv)
        now = datetime.fromisoformat(args.now) if args.now else datetime.now(UTC)
        families = {
            str(k): str(v)
            for k, v in json.loads(args.families.read_text(encoding="utf-8")).items()
        }
        result = ExportSchedule(args.out, now).run(
            args.manifest, families, args.fresh_after
        )
        print(json.dumps(result, sort_keys=True))
        return 0


if __name__ == "__main__":
    sys.exit(ExportSchedule.main())
