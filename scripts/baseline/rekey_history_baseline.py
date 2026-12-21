"""Rewrite a history baseline's commit-keyed fingerprints to the blob-keyed ones the scanner now gives.

A history secret finding used to be keyed by the commit that introduced its blob, and that commit depends on which
branches a clone holds, so deleting a branch turned a baselined credential into a new finding. It is now keyed by the
blob. Run this once, in a clone that still holds the commits the old entries were written under (every branch and tag
of the time). It reads the whole history, with no time budget, and writes nothing unless it read every blob; it
rewrites each entry it can match and keeps every other entry as it is. With the package installed (pip install -e .):

    python scripts/baseline/rekey_history_baseline.py --root . --baseline cordon-history-baseline.json

Prints counts only: entries read, rewritten, kept, and written (an old entry becomes one per blob it covers).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cordon_scanner.detect.secrets.history import HistorySecretScan
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.rules.loader import RuleLoader, RuleSet


class RekeyHistoryBaseline:
    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
        parser.add_argument("--root", default=".", type=Path)
        parser.add_argument("--baseline", required=True, type=Path)
        parser.add_argument(
            "--output", type=Path, help="where to write it; the baseline itself by default"
        )
        args = parser.parse_args(argv)
        data = json.loads(args.baseline.read_text(encoding="utf-8"))
        scan = HistorySecretScan(
            args.root,
            Config.default(),
            RuleSet(RuleLoader.load_builtin()),
            keep_candidates=True,
            time_budget=float("inf"),
        )
        scan.run()
        if scan.history is None or not scan.history.coverage.complete:
            print("refused: the history walk did not read every blob, so nothing is written")
            return 1
        read = list(data.get("entries") or [])
        entries, changed = scan.rekeyed(read)
        listed, _ = scan.rekeyed([{"fingerprint": f} for f in data.get("fingerprints") or []])
        fingerprints = sorted({entry["fingerprint"] for entry in listed})
        out = {**data, "fingerprints": fingerprints, "entries": entries}
        (args.output or args.baseline).write_text(
            json.dumps(out, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f"read {len(read)} rewritten {changed} kept {len(read) - changed} written {len(entries)}"
        )
        return 0


if __name__ == "__main__":
    sys.exit(RekeyHistoryBaseline.main())
