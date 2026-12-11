"""No code in the model trainer or the learning loop names some of the scanner's ecosystems and stops there.

The guard reads the code: it walks the syntax tree of every non-test file in `bench/model` and `bench/cdi` and finds each
place that treats some ecosystems as a closed set: a set, a tuple, a list or the keys of a dict whose members are all
ecosystem names, or a comparison of an ecosystem against one such name. The ecosystems are the scanner's own
(`EcosystemRegistry.BY_ID`, their package URL types, and the names the benchmark and the platform also use). A place is
complete when it covers all of them. There is no list of places that are allowed to stay narrow: a list of ecosystems comes
from the registry or it is not written."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.ecosystems.registry import EcosystemRegistry

from support import ROOT


class Universe:
    ECOSYSTEMS: ClassVar[frozenset[str]] = frozenset(EcosystemRegistry.BY_ID)
    #: Other names the benchmark, the corpora and the platform give the same ecosystems.
    ALIASES: ClassVar[dict[str, str]] = {
        "go": "gomod",
        "golang": "gomod",
        "crates": "cargo",
        "crates.io": "cargo",
        "packagist": "composer",
        "openvsx": "vscode",
        "gem": "rubygems",
        "docker": "image",
    }

    #: What the loop calls an area beside the ecosystems: a list of these and some ecosystems is as narrow as one of
    #: ecosystems alone.
    LOOP_AREAS: ClassVar[frozenset[str]] = frozenset({"mcp", "skill", "skills", "live-capture"})

    @classmethod
    def ecosystem(cls, name: str) -> str | None:
        key = name.strip().lower()
        if key in cls.ECOSYSTEMS:
            return key
        key = cls.ALIASES.get(key, key)
        if key in cls.ECOSYSTEMS:
            return key
        return next((e.id for e in EcosystemRegistry.ECOSYSTEMS if e.purl_type == key), None)


class Walker:
    DIRECTORIES: ClassVar[tuple[str, ...]] = ("bench/model", "bench/cdi")

    @classmethod
    def files(cls) -> list[Path]:
        found = [p for d in cls.DIRECTORIES for p in (ROOT / d).rglob("*.py")]
        return sorted(p for p in found if not p.name.startswith(("test_", "conftest")))

    @classmethod
    def places(cls, paths: list[Path] | None = None) -> dict[tuple[str, int, str], tuple[str, ...]]:
        found: dict[tuple[str, int, str], tuple[str, ...]] = {}
        for path in paths if paths is not None else cls.files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            relative = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
            for node in ast.walk(tree):
                members = cls._members(node)
                if members is not None:
                    found[(relative, node.lineno, type(node).__name__)] = members
        return found

    @classmethod
    def _members(cls, node: ast.AST) -> tuple[str, ...] | None:
        if isinstance(node, (ast.Set, ast.Tuple, ast.List)):
            return cls._narrow([e for e in node.elts])
        if isinstance(node, ast.Dict):
            if cls._alias_table(node):
                return None
            return cls._narrow([k for k in node.keys if k is not None])
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return cls._comparison(node)
        return None

    @staticmethod
    def _alias_table(node: ast.Dict) -> bool:
        """A name to registry id table (`{"go": "gomod"}`): a name that is not itself an id, mapped to ids only."""
        keys = [
            k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)
        ]
        values = [
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        return (
            len(keys) == len(node.keys) == len(values)
            and all(v in Universe.ECOSYSTEMS for v in values)
            and any(k not in Universe.ECOSYSTEMS for k in keys)
        )

    @classmethod
    def _narrow(cls, elements: list[ast.expr]) -> tuple[str, ...] | None:
        names = [
            e.value for e in elements if isinstance(e, ast.Constant) and isinstance(e.value, str)
        ]
        if len(names) < 2 or len(names) != len(elements):
            return None
        mapped = {Universe.ecosystem(n) if n not in Universe.LOOP_AREAS else n for n in names}
        real = mapped - Universe.LOOP_AREAS
        if None in mapped or len(real) < 2 or real >= Universe.ECOSYSTEMS:
            return None
        return tuple(sorted(mapped))

    @classmethod
    def _comparison(cls, node: ast.Compare) -> tuple[str, ...] | None:
        if isinstance(node.ops[0], (ast.In, ast.NotIn)) and isinstance(
            node.comparators[0], (ast.Tuple, ast.Set, ast.List)
        ):
            return None  # the collection is found by itself
        sides = [node.left, node.comparators[0]]
        text = next(
            (s for s in sides if isinstance(s, ast.Constant) and isinstance(s.value, str)), None
        )
        other = next((s for s in sides if s is not text), None)
        if text is None or other is None or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return None
        label = other.attr if isinstance(other, ast.Attribute) else getattr(other, "id", "")
        eco = Universe.ecosystem(text.value)
        return (
            (eco,) if eco and ("ecosystem" in label.lower() or label in ("eco", "area")) else None
        )


class TestNoNarrowEcosystemList:
    def test_the_universe_is_the_registry(self) -> None:
        assert (
            len(Universe.ECOSYSTEMS) >= 28
            and {"npm", "pypi", "actions", "image", "vscode"} <= Universe.ECOSYSTEMS
        )

    def test_no_place_in_the_trainer_or_the_loop_names_some_ecosystems_and_stops(self) -> None:
        found = Walker.places()
        assert not found, (
            "a list of some ecosystems: cover every one from the registry, or do not write it:\n"
            + "\n".join(
                f"  {file}:{line} ({kind}): {', '.join(names)}"
                for (file, line, kind), names in sorted(found.items())
            )
        )


class TestTheWalkerFindsWhatItIsMeantTo:
    @staticmethod
    def found(source: str, tmp_path: Path) -> dict:
        path = tmp_path / "x.py"
        path.write_text(source, encoding="utf-8")
        return Walker.places([path])

    @pytest.mark.parametrize(
        "source",
        [
            'for e in ("npm", "pypi"):\n    pass\n',
            'ok = eco not in ("npm", "pypi", "openvsx")\n',
            'AREAS = {"npm", "pypi", "openvsx", "actions"}\n',
            'M = {"npm": 1, "pypi": 2}\n',
            'M = {"npm": "npm", "pypi": "pypi"}\n',
            'ok = ecosystem == "npm"\n',
            'AREAS = ("npm", "pypi", "mcp", "skills", "live-capture")\n',
            'first = ("skill", "mcp", "npm", "pypi", "openvsx")\n',
        ],
    )
    def test_a_closed_set_of_some_ecosystems_is_found(self, source: str, tmp_path: Path) -> None:
        assert self.found(source, tmp_path)

    @pytest.mark.parametrize(
        "source",
        [
            "for e in EcosystemRegistry.BY_ID:\n    pass\n",
            'ALIAS = {"go": "gomod", "crates": "cargo"}\n',
            'X = ("npm", "mcp")\n',
            'X = ("install", "build")\n',
            'ok = kind == "npm"\n',
        ],
    )
    def test_a_registry_list_or_a_list_that_is_not_ecosystems_is_not(
        self, source: str, tmp_path: Path
    ) -> None:
        assert not self.found(source, tmp_path)

    def test_every_ecosystem_listed_is_not_narrow(self, tmp_path: Path) -> None:
        listed = ", ".join(repr(e) for e in sorted(Universe.ECOSYSTEMS))
        assert not self.found(f"ALL = ({listed})\n", tmp_path)
