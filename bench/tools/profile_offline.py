"""The profile feature vector of a unit under any limits, from the per-file record (no scan): the same two loops as the
engine's, in the same unit order.
A record file is [size, flags, code, labels, download, reach]: flags bit 0 install, 1 import, 2 agent, 3 closure (the
reached-flow place `library_closure_paths - entries`); code 1 when the file is a readable kind of code (an extension
`ReachedFlows.CODE`); labels None when the capability labelling raised or gave none; download 0 or 1; reach the
reached-flow suffixes of the file. Counts, sizes, flags and capability names only: no path, no text."""

from __future__ import annotations

import hashlib
import json
from typing import Any, ClassVar


class ProfileOffline:
    PLACES: ClassVar[tuple[tuple[str, int], ...]] = (("install", 1), ("import", 2), ("agent", 4))
    REACHED: ClassVar[tuple[tuple[str, int], ...]] = (("install", 1), ("import", 2), ("closure", 8))

    @classmethod
    def offline(cls, files: list[Any], max_bytes: int, max_files: int) -> dict[str, float]:
        out: dict[str, float] = {}
        for place, bit in cls.PLACES:
            held: set[str] = set()
            read = 0
            for size, flags, _code, labels, download, _reach in files:
                if not flags & bit or size > max_bytes:
                    continue
                if read >= max_files:
                    break
                read += 1
                if labels is None:
                    continue
                held |= set(labels)
                if download:
                    held.add("runs_download")
            out[f"{place}_files"] = float(read)
            out[f"{place}_capabilities"] = float(len(held))
            out.update({f"{place}_can_{name}": 1.0 for name in held})
        for place, bit in cls.REACHED:
            read = 0
            for size, flags, code, _labels, _download, reach in files:
                if read >= max_files:
                    break
                if not flags & bit or not code or size > max_bytes:
                    continue
                read += 1
                for suffix in reach:
                    out[f"{place}_{suffix}"] = 1.0
        return out

    @staticmethod
    def digest(
        vector: dict[str, float],
        prefixes: tuple[str, ...] = ("install_", "import_", "agent_", "closure_"),
    ) -> str:
        keep = {k: v for k, v in vector.items() if k.startswith(prefixes)}
        return hashlib.sha1(
            json.dumps(sorted(keep.items()), sort_keys=True).encode(), usedforsecurity=False
        ).hexdigest()[:12]
