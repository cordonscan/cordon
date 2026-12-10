#!/usr/bin/env python3
"""Every recorded scanner output is valid against the shipped schemas (BP-21-1).

A recorded row is one line of a scan record (`file`, `complete`, `findings` as `[rule, severity, confidence, category, path,
line, detector]`). Each is built into the `scan/v1` in-toto statement the platform stores and checked against the
envelope schema and the predicate schema, with the repository's own checker (`Statements.validate`). Prints counts only:
rows, findings, valid, invalid and the kinds of violation. Never a file name, path or rule.

Run it in a `--network none` container with the record volume mounted read-only:

    recorded_rows_schema.py ROWS.jsonl [MORE.jsonl ...]            exit 0 only when every row is valid
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any


class RecordedRows:
    @staticmethod
    def statement(row: dict[str, Any]) -> dict[str, Any]:
        """The `scan/v1` statement one recorded row stands for."""
        name = str(row.get("file", ""))
        findings = []
        for f in row.get("findings") or []:
            rule, severity, confidence, category, path, line = (list(f) + [None] * 6)[:6]
            entry: dict[str, Any] = {
                "rule_id": rule,
                "severity": severity,
                "confidence": confidence,
                "category": category,
                "location": {"path": path or ""},
            }
            if isinstance(line, int) and line >= 0:
                entry["location"]["line"] = line
            findings.append(entry)
        return {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": name or "unnamed",
                    "digest": {"sha256": hashlib.sha256(name.encode()).hexdigest()},
                }
            ],
            "predicateType": "https://cordonscan.com/scan/v1",
            "predicate": {
                "findings": findings,
                "completeness": {"complete": row.get("complete") is True},
            },
        }

    @staticmethod
    def rows(paths: Iterable[Path]) -> Iterator[dict[str, Any]]:
        for path in paths:
            with path.open(encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        yield json.loads(line)

    @classmethod
    def check(cls, rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
        from cordon_scanner.contracts.schemas import Statements

        total = findings = invalid = 0
        shapes: Counter[str] = Counter()
        for row in rows:
            if "parse_error" in row:
                continue  # a scan with no output has no output to validate
            total += 1
            statement = cls.statement(row)
            findings += len(statement["predicate"]["findings"])
            problems = Statements.validate(statement)
            if problems:
                invalid += 1
                for problem in problems:
                    shapes[problem.split(":")[0][:80]] += 1
        return {
            "rows": total,
            "findings": findings,
            "valid": total - invalid,
            "invalid": invalid,
            "shapes": dict(shapes),
        }

    @classmethod
    def main(cls, argv: list[str]) -> int:
        if not argv:
            print("usage: recorded_rows_schema.py ROWS.jsonl [...]", file=sys.stderr)
            return 2
        result = cls.check(cls.rows(Path(a) for a in argv))
        print(json.dumps(result, sort_keys=True))
        return 0 if result["rows"] and not result["invalid"] else 1


if __name__ == "__main__":
    raise SystemExit(RecordedRows.main(sys.argv[1:]))
