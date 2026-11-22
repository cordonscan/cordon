"""The profile feature vector of a unit under any limits, from the per-file record (no scan): the same two loops as the engine's, in the same unit order.
A record file is [size, flags, code, labels, download, reach]: flags bit 0 install, 1 import, 2 agent, 3 closure (the reached-flow place `library_closure_paths - entries`);
code 1 when the file is a readable kind of code (an extension `ReachedFlows.CODE`); labels None when the capability labelling raised or gave none; download 0 or 1;
reach the reached-flow suffixes of the file. Counts, sizes, flags and capability names only: no path, no text."""
import hashlib
import json

PLACES = (("install", 1), ("import", 2), ("agent", 4))
REACHED = (("install", 1), ("import", 2), ("closure", 8))


def offline(files, max_bytes, max_files):
    out = {}
    for place, bit in PLACES:
        held, read = set(), 0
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
    for place, bit in REACHED:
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


def digest(vector, prefixes=("install_", "import_", "agent_", "closure_")):
    keep = {k: v for k, v in vector.items() if k.startswith(prefixes)}
    return hashlib.sha1(json.dumps(sorted(keep.items()), sort_keys=True).encode()).hexdigest()[:12]
