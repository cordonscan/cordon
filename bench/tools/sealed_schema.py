"""The non-sealed list's shape, counts and field names only (the list is of units, so a value is never printed). usage: sealed_schema.py <path>"""
import json
import re
import sys
from pathlib import Path


def shape(lines):
    """(row count, {field label: rows holding it among the first 200}); a field name that is not lower-case letters and underscores is shown as ODD."""
    rows = [json.loads(x) for x in lines if x.strip()]
    names = {}
    for row in rows[:200]:
        for key in row if isinstance(row, dict) else {}:
            label = key.upper() if re.fullmatch(r"[a-z_]{1,24}", key) else "ODD"
            names[label] = names.get(label, 0) + 1
    return len(rows), names


if __name__ == "__main__":
    count, fields = shape(Path(sys.argv[1]).read_text().splitlines())
    print(f"LINES {count}")
    for label, n in sorted(fields.items()):
        print(f"FIELD {label} IN {n}")
