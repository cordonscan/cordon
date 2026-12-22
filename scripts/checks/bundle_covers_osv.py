#!/usr/bin/env python3
"""A release check: the bundled intel holds every malicious-package record OSV publishes for npm and PyPI.

    python3 scripts/checks/bundle_covers_osv.py --osv npm=PATH/npm.zip --osv pypi=PATH/PyPI.zip

Each PATH is OSV's own bulk export of one ecosystem (one JSON file per record, https://osv.dev/docs/#section/Data-dumps),
fetched by the release job. A record counts when its id is in OpenSSF's malicious-package namespace (`MAL-`), it is not
withdrawn, and it affects a package of that ecosystem. The check reads the advisories this checkout ships
(`ShippedAdvisories`) and prints, for each ecosystem, how many such records OSV has, how many the bundle holds and how
many it misses. Counts only: no record id or package name is printed.

Exit 0: none missing. 1: at least one record is missing from the bundle. 2: an export could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.intel.advisories.osv_import import ECOSYSTEM_OSV_NAMES, OsvImport

#: The ecosystems the release bar names. Others ship advisories too; this check is about the malicious-package bar.
ECOSYSTEMS: tuple[str, ...] = ("npm", "pypi")


class OsvMalicious:
    """The `MAL-` records of one ecosystem's OSV export that a bundle must hold."""

    @staticmethod
    def ids(ecosystem: str, records: Iterable[Mapping[str, Any]]) -> set[str]:
        osv_name = ECOSYSTEM_OSV_NAMES[ecosystem]
        wanted: set[str] = set()
        for record in records:
            identifier = str(record.get("id", ""))
            if not identifier.startswith("MAL-") or record.get("withdrawn"):
                continue
            affected = record.get("affected")
            if not isinstance(affected, list):
                continue
            for entry in affected:
                package = entry.get("package") if isinstance(entry, dict) else None
                if (
                    isinstance(package, dict)
                    and isinstance(package.get("name"), str)
                    and package["name"]
                    and OsvImport._same_osv_ecosystem(str(package.get("ecosystem", "")), osv_name)
                ):
                    wanted.add(identifier)
                    break
        return wanted

    @staticmethod
    def records(export: Path) -> Iterable[Mapping[str, Any]]:
        with zipfile.ZipFile(export) as archive:
            for name in archive.namelist():
                if name.endswith(".json"):
                    loaded = json.loads(archive.read(name))
                    if isinstance(loaded, dict):
                        yield loaded


class Bundle:
    """The ids the bundle this checkout ships holds for one ecosystem."""

    @staticmethod
    def ids(ecosystem: str) -> set[str]:
        from cordon_scanner.intel.advisories.shipped import ShippedAdvisories

        return {
            str(r.get("id"))
            for found in ShippedAdvisories.records(ecosystem).values()
            for r in found
        }


class Main:
    USAGE: ClassVar[str] = "--osv ECOSYSTEM=PATH, once for each of " + ", ".join(ECOSYSTEMS)

    @staticmethod
    def run(
        exports: Mapping[str, Path], bundled: Callable[[str], set[str]] = Bundle.ids
    ) -> tuple[int, list[str]]:
        lines: list[str] = []
        missing_any = False
        for ecosystem in ECOSYSTEMS:
            wanted = OsvMalicious.ids(ecosystem, OsvMalicious.records(exports[ecosystem]))
            held = wanted & bundled(ecosystem)
            missing = len(wanted) - len(held)
            missing_any = missing_any or missing > 0
            lines.append(
                f"{ecosystem}: OSV malicious records {len(wanted)}, in the bundle {len(held)}, missing {missing}"
            )
        return (1 if missing_any else 0), lines

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument(
            "--osv", action="append", default=[], metavar="ECOSYSTEM=PATH", help=Main.USAGE
        )
        args = parser.parse_args(argv)
        exports: dict[str, Path] = {}
        for item in args.osv:
            ecosystem, _, path = item.partition("=")
            exports[ecosystem.strip().lower()] = Path(path)
        if set(exports) != set(ECOSYSTEMS):
            print(f"bundle_covers_osv: give {Main.USAGE}", file=sys.stderr)
            return 2
        try:
            code, lines = Main.run(exports)
        except (OSError, zipfile.BadZipFile, ValueError) as exc:
            print(
                f"bundle_covers_osv: an export could not be read ({type(exc).__name__})",
                file=sys.stderr,
            )
            return 2
        print("\n".join(lines))
        return code


if __name__ == "__main__":
    sys.exit(Main.main())
