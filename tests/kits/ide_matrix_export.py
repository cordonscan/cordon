"""Writes the 1,000-case matrix of row BP-0-2 as one JSON line per case for the editor extensions' own test (BP-8-1).

Each line holds the question the extension sends to `cordon-scanner decide --point ide`, the answer the command line's own
point (`cli`) gives for it, reduced to what the extension reads (state, reason codes and the one-line summary), and the
command's own answer at the IDE point as the text it prints (`ide_output`), for a reader that cannot start the scanner.
Run from the scanner repository with `PYTHONPATH=src:tests`:

    python tests/kits/ide_matrix_export.py <output.jsonl>

The cases are the committed determinism goldens (decision-library fixtures); nothing here reads a package or a sample.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from unit.cli.test_decide_command import Ask
from unit.decide.decision.test_points_matrix import Matrix


class IdeMatrixExport:
    @staticmethod
    def line(index: int) -> dict[str, object]:
        question = Ask.question(index)
        _, cli = Ask.run(question, "cli")
        _, ide = Ask.run(question, "ide")
        explanation = cli.get("explanation") or {}
        return {
            "case": index,
            "question": question,
            "ide_output": json.dumps(ide, sort_keys=True),
            "expected": {
                "state": cli["state"],
                "reason_codes": [str(code) for code in cli["reason_codes"]],
                "summary": explanation.get("summary", "") if isinstance(explanation, dict) else "",
            },
        }

    @classmethod
    def write(cls, target: Path) -> int:
        indexes = Matrix.indexes()
        with target.open("w", encoding="utf-8") as out:
            for index in indexes:
                out.write(json.dumps(cls.line(index), sort_keys=True) + "\n")
        return len(indexes)


if __name__ == "__main__":
    print(IdeMatrixExport.write(Path(sys.argv[1])))
