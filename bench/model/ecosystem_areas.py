"""The areas the trainer and the loop train and measure, and where each stands.

An ecosystem is an area because the scanner's registry lists it, never because someone remembered it here. An area with too few
labelled samples to train is not left out: it is a measured state, `waiting for labelled samples: N of M`."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, ClassVar

from cordon_scanner.ecosystems.registry import EcosystemRegistry


class Areas:
    #: The areas of the loop that are not package ecosystems.
    EXTRA: ClassVar[tuple[str, ...]] = ("mcp", "skills", "live-capture")
    #: What the corpora and benchmarks call an ecosystem, as the registry's id.
    ALIASES: ClassVar[dict[str, str]] = {
        "go": "gomod",
        "golang": "gomod",
        "crates": "cargo",
        "crates.io": "cargo",
        "packagist": "composer",
        "openvsx": "vscode",
        "gem": "rubygems",
    }
    #: The one ecosystem the scanner's verdict model names differently from the registry.
    SCANNER_NAME: ClassVar[dict[str, str]] = {"vscode": "openvsx"}

    @classmethod
    def all(cls) -> list[str]:
        """Every ecosystem the registry lists."""
        return sorted(EcosystemRegistry.BY_ID)

    @classmethod
    def canonical(cls, name: str) -> str | None:
        """The registry's id for what a corpus or benchmark calls an ecosystem, or None when it names none."""
        key = cls.ALIASES.get(name.strip().lower(), name.strip().lower())
        return key if key in EcosystemRegistry.BY_ID else None

    @classmethod
    def trainer_area(cls, name: str) -> str | None:
        """The area name the verdict model uses for an ecosystem, or None when `name` is not a registry ecosystem."""
        eco = cls.canonical(name)
        return None if eco is None else cls.SCANNER_NAME.get(eco, eco)

    @classmethod
    def trainer_areas(cls) -> frozenset[str]:
        return frozenset(cls.SCANNER_NAME.get(e, e) for e in cls.all())

    @staticmethod
    def state(area: str, *, labelled: int, needed: int) -> dict[str, Any]:
        ready = labelled >= needed
        return {
            "area": area,
            "state": "ready" if ready else "waiting",
            "labelled": labelled,
            "needed": needed,
            "text": "ready" if ready else f"waiting for labelled samples: {labelled} of {needed}",
        }

    @classmethod
    def states(
        cls, labelled: Mapping[str, int], *, needed: int, areas: Iterable[str] | None = None
    ) -> list[dict[str, Any]]:
        """One state per area, the ones with no labelled samples at all included."""
        return [
            cls.state(a, labelled=labelled.get(a, 0), needed=needed)
            for a in (cls.all() if areas is None else areas)
        ]
