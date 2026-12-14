"""The non-sealed list's shape, counts and field names only (the list is of units, so a value is never printed).
usage: sealed_schema.py <path>"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


class SealedSchema:
    @staticmethod
    def shape(lines: list[str]) -> tuple[int, dict[str, int]]:
        """(row count, {field label: rows holding it among the first 200}); a field name that is not lower-case letters
        and underscores is shown as ODD."""
        rows = [json.loads(x) for x in lines if x.strip()]
        names: dict[str, int] = {}
        for row in rows[:200]:
            for key in row if isinstance(row, dict) else {}:
                label = key.upper() if re.fullmatch(r"[a-z_]{1,24}", key) else "ODD"
                names[label] = names.get(label, 0) + 1
        return len(rows), names

    @classmethod
    def main(cls) -> None:
        count, fields = cls.shape(Path(sys.argv[1]).read_text(encoding="utf-8").splitlines())
        print(f"LINES {count}")
        for label, n in sorted(fields.items()):
            print(f"FIELD {label} IN {n}")


if __name__ == "__main__":
    SealedSchema.main()
