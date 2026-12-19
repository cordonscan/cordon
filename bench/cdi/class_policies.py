"""One promotion policy per detector class and channel (CDI mandate section 4).

A candidate is judged by the policy of its pair: the class of the rules it adds (the `RulePrefixes` classes) and the
area it ships to (the gate's areas). Each pair is its own policy id, `gate-policy/2/<class>/<area>`, with the values of
`gate-policy/2` and its own digest pinned in `preregistration.py`, so a later change of one pair's value is a new
registration with its own digest, never an edit in place. A pair that is not listed is refused."""

from __future__ import annotations

from typing import Any, Final

from bench.cdi.rule_prefixes import ADVISORY, CONTENT, OPERATIONAL, POLICY

from cordon_scanner.ecosystems.registry import EcosystemRegistry

CLASSES: Final = (CONTENT, POLICY, ADVISORY, OPERATIONAL)
LOOP_AREAS: Final = ("mcp", "skills", "live-capture")
"""The areas of the loop that are not package ecosystems."""
AREAS: Final = (*sorted(EcosystemRegistry.BY_ID), *LOOP_AREAS)
"""Every ecosystem the scanner's registry lists, then the loop's own areas: a pair exists for each, registered in `preregistration.py`."""
BASE: Final = "gate-policy/2"


class UnknownPair(ValueError):
    """The candidate names a class and area that have no registered policy."""


class ClassPolicies:
    @staticmethod
    def policy_id(detector_class: str, area: str) -> str:
        return f"{BASE}/{detector_class}/{area}"

    @classmethod
    def ids(cls) -> list[str]:
        return [cls.policy_id(c, a) for c in CLASSES for a in AREAS]

    @classmethod
    def policy(cls, detector_class: str, area: str) -> dict[str, Any]:
        """The policy of a pair: the values of `gate-policy/2` under the pair's own id."""
        if detector_class not in CLASSES or area not in AREAS:
            raise UnknownPair(
                f"no policy is registered for class {detector_class!r} in area {area!r}"
            )
        from bench.cdi.gate import DEFAULT_POLICY

        return {**DEFAULT_POLICY, "policy_id": cls.policy_id(detector_class, area)}
