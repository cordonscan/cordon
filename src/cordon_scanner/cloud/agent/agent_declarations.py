"""What an agent product declares it can do, as the organisation's agent registry says, read from the held policy bundle.

The platform signs, in each policy bundle, the declared capabilities of every agent product with a registry record in
force (`agents`, beside `lists`: product to names, in `AgentCapabilities.NAMES`). The bundle is taken only when its
signature verifies, so a declaration changed on the device is refused with the whole bundle, and a declaration that
shrinks is a loosening (`Loosening`), taken only under a signed one. A product the registry has no record for is
unknown (`None`), never "declares nothing": an empty list is a declaration, and only the registry makes one.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

from cordon_scanner.decide.decision.capabilities import AgentCapabilities


class AgentDeclarations:
    FIELD: ClassVar[str] = "agents"

    @classmethod
    def of(cls, bundle: Mapping[str, Any] | None, product: str) -> tuple[str, ...] | None:
        """The capabilities `product` declares, in the vocabulary's order; `None` when the bundle says nothing of it, or
        says it in a shape or with a name the vocabulary does not have (unknown, not read as less than it said)."""
        agents = bundle.get(cls.FIELD) if isinstance(bundle, Mapping) else None
        declared = agents.get(product) if isinstance(agents, Mapping) and product else None
        if not isinstance(declared, list) or not all(isinstance(name, str) for name in declared):
            return None
        if AgentCapabilities.unknown(tuple(declared)):
            return None
        return tuple(name for name in AgentCapabilities.NAMES if name in declared)


__all__ = ["AgentDeclarations"]
