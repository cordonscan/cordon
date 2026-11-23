"""Measure-only features of a package's manifest, written on a recorded row beside the scan's own.

The scan's verdict features are fixed by the schema id the shipped model was fitted on, so nothing here is part of them: these are
computed by the recorder from the manifest on disk and kept in the row's `measure` object, to be measured for value (an ablation, a
refit) before any model reads one. For a `package.json`:

    hooks            the lifecycle scripts present (preinstall, install, postinstall, prepare, ...) and, for each, the programs it
                     runs: the first word of each command segment, never an argument or a path
    dependencies     the count of each kind (production, development, peer, optional) and the total
    remote           dependencies that name a git repository, a URL, a file path or a bare `owner/repo`, not a registry range
    names            the least edit distance from the package's name to a name in a list of popular packages (when one is given)
    unused, unknown  declared dependencies no source file imports (when the names the sources import are given), and the ones a list
                     of known registry names does not hold (when it is given)
    layout           the shape of `bin` and of `exports`, and whether `main` is set

Nothing here reads a source file or runs a script; a manifest that cannot be read gives no features, never a guess."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, ClassVar

from cordon_scanner.foundation.formats.scanned_json import ScannedJson


class MeasureFeatures:
    HOOKS: ClassVar[tuple[str, ...]] = (
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublish",
        "prepublishOnly",
        "preuninstall",
        "postuninstall",
    )
    KINDS: ClassVar[tuple[str, ...]] = (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    )
    REMOTE: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?:git\+|git://|git@|github:|gitlab:|bitbucket:|gist:|https?://|file:|link:|\.{0,2}/|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$)"
    )
    SEGMENT: ClassVar[re.Pattern[str]] = re.compile(r"\s*(?:&&|\|\||;|\||&)\s*")
    PROGRAM: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.+-]{1,40}$")

    @staticmethod
    def programs(command: str) -> list[str]:
        """The first word of each segment of a shell command line, only when it looks like a program name (an argument, a path, a
        variable assignment or a redirection is dropped)."""
        found = []
        for segment in MeasureFeatures.SEGMENT.split(command.strip()):
            words = segment.split()
            while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
                words = words[1:]
            if words and MeasureFeatures.PROGRAM.fullmatch(words[0]):
                found.append(words[0])
        return found

    @staticmethod
    def distance(a: str, b: str) -> int:
        """The edit distance between two names (insert, delete, substitute)."""
        previous = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            current = [i]
            for j, cb in enumerate(b, 1):
                current.append(
                    min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb))
                )
            previous = current
        return previous[-1]

    @classmethod
    def manifest(
        cls,
        data: bytes,
        *,
        popular: Iterable[str] = (),
        imported: Iterable[str] | None = None,
        known: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """The features of a `package.json`'s bytes, or an empty object when it cannot be read as one."""
        try:
            manifest = ScannedJson.loads(data)
        except (ValueError, RecursionError):
            return {}
        if not isinstance(manifest, dict):
            return {}
        scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
        hooks = {
            name: sorted(set(cls.programs(str(scripts[name]))))
            for name in cls.HOOKS
            if isinstance(scripts.get(name), str)
        }
        kinds = {kind: cls._declared(manifest.get(kind)) for kind in cls.KINDS}
        every = {name: spec for declared in kinds.values() for name, spec in declared.items()}
        features: dict[str, Any] = {
            "hooks": hooks,
            "hook_programs": sorted({p for programs in hooks.values() for p in programs}),
            "dependency_counts": {kind: len(declared) for kind, declared in kinds.items()},
            "dependency_total": len(every),
            "remote_dependencies": sum(1 for spec in every.values() if cls.REMOTE.match(spec)),
            "bin": cls._bin(manifest.get("bin")),
            "exports": cls._exports(manifest.get("exports")),
            "main": isinstance(manifest.get("main"), str) and bool(manifest.get("main")),
        }
        names = [str(p) for p in popular]
        own = str(manifest.get("name", ""))
        if names and own:
            features["name_distance_to_popular"] = (
                min(cls.distance(own, n) for n in names if n != own)
                if any(n != own for n in names)
                else None
            )
        if imported is not None:
            used = {str(i) for i in imported}
            features["unused_dependencies"] = sum(
                1 for name in kinds["dependencies"] if name not in used
            )
        if known is not None:
            registry = {str(k) for k in known}
            features["unknown_dependencies"] = sum(1 for name in every if name not in registry)
        return features

    @staticmethod
    def _declared(value: Any) -> dict[str, str]:
        if not isinstance(value, dict):
            return {}
        return {str(name): str(spec) for name, spec in value.items() if isinstance(name, str)}

    @staticmethod
    def _bin(value: Any) -> dict[str, Any]:
        if isinstance(value, str):
            return {"shape": "string", "count": 1}
        if isinstance(value, dict):
            return {"shape": "map", "count": len(value)}
        return {"shape": "none", "count": 0}

    @classmethod
    def _exports(cls, value: Any) -> dict[str, Any]:
        if isinstance(value, str):
            return {"shape": "string", "entries": 1, "conditions": 0}
        if isinstance(value, dict):
            conditional = [k for k in value if isinstance(k, str) and not k.startswith(".")]
            subpaths = [k for k in value if isinstance(k, str) and k.startswith(".")]
            return {"shape": "map", "entries": len(subpaths) or 1, "conditions": len(conditional)}
        if isinstance(value, list):
            return {"shape": "list", "entries": len(value), "conditions": 0}
        return {"shape": "none", "entries": 0, "conditions": 0}

    @classmethod
    def row(cls, manifest_bytes: bytes | None, **given: Any) -> Mapping[str, Any]:
        """The `measure` object of a row: the manifest's features, or an empty manifest object when there is none to read."""
        return {
            "manifest": cls.manifest(manifest_bytes, **given) if manifest_bytes is not None else {}
        }


class Shallowest:
    """Finds the manifest of an unpacked package: the `package.json` nearest its root, outside any `node_modules`."""

    LIMIT: ClassVar[int] = 2_000_000
    DEPTH: ClassVar[int] = 4
    #: The most archive members looked at, so a huge archive costs a bounded read.
    MEMBERS: ClassVar[int] = 20_000

    @classmethod
    def _wanted(cls, name: str) -> tuple[int, str] | None:
        parts = [p for p in name.replace("\\", "/").split("/") if p and p != "."]
        if (
            not parts
            or parts[-1] != "package.json"
            or "node_modules" in parts
            or len(parts) > cls.DEPTH
        ):
            return None
        return len(parts), "/".join(parts)

    @classmethod
    def _tar(cls, path: Any) -> bytes | None:
        import tarfile

        best: tuple[tuple[int, str], Any] | None = None
        with tarfile.open(path, "r:*") as archive:
            for count, member in enumerate(archive, 1):
                if count > cls.MEMBERS:
                    break
                key = (
                    cls._wanted(member.name)
                    if member.isfile() and member.size <= cls.LIMIT
                    else None
                )
                if key is None:
                    continue
                if best is None or key < best[0]:
                    best = (key, archive.extractfile(member).read())
                if key[0] <= 2:
                    break
        return None if best is None else best[1]

    @classmethod
    def _zip(cls, path: Any) -> bytes | None:
        import zipfile

        with zipfile.ZipFile(path) as archive:
            found = [
                (key, info)
                for info in archive.infolist()[: cls.MEMBERS]
                if not info.is_dir()
                and info.file_size <= cls.LIMIT
                and (key := cls._wanted(info.filename))
            ]
            return archive.read(min(found, key=lambda kv: kv[0])[1]) if found else None

    @classmethod
    def read(cls, root: Any) -> bytes | None:
        from pathlib import Path

        base = Path(root)
        if base.is_file():
            import tarfile
            import zipfile

            try:
                if zipfile.is_zipfile(base):
                    return cls._zip(base)
                if tarfile.is_tarfile(base):
                    return cls._tar(base)
            except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile):
                return None
            return None
        best: tuple[int, str] | None = None
        for path in base.rglob("package.json"):
            parts = path.relative_to(base).parts
            if "node_modules" in parts or len(parts) > cls.DEPTH or not path.is_file():
                continue
            key = (len(parts), path.as_posix())
            if best is None or key < best:
                best = key
        if best is None:
            return None
        path = Path(best[1])
        return path.read_bytes() if path.stat().st_size <= cls.LIMIT else None


class Incomplete:
    """What a scan could not finish, from the rule ids of its operational findings: which limit was crossed and how often,
    and whether the scan read all of the content. Counts and rule ids only."""

    PREFIX: ClassVar[str] = "OPERATIONAL."

    @classmethod
    def of(cls, rule_ids: Iterable[str], content_complete: bool) -> dict[str, Any]:
        crossed: dict[str, int] = {}
        for rule in rule_ids:
            if rule.startswith(cls.PREFIX):
                crossed[rule] = crossed.get(rule, 0) + 1
        return {
            "content_complete": bool(content_complete),
            "crossed": dict(sorted(crossed.items())),
            "crossed_total": sum(crossed.values()),
        }
