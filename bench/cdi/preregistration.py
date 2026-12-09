"""Every threshold and operating line is written down here, in code, before any sealed or fresh number is seen.

A threshold chosen after a number is a threshold chosen to fit the number. So the gate does not read a policy it has not
been told about: each policy id is listed below with the digest of its values, and a policy whose values differ from the
registered ones, or whose id is not listed, is refused. To change a threshold, register a new policy id with its digest in
a change that is reviewed on its own, before the numbers it will judge exist; the old id keeps its old digest, so the
numbers already recorded under it still mean what they meant.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Final

REGISTERED: Final[dict[str, str]] = {
    "gate-policy/1": "dea013b4995c55885cf268a587a96bdbc327e9e3f83afe6bb60b88a2f992211c",
    "gate-policy/2": "2405af066f605fa60ff63d3c1066a8cd67453858511cc5472e9eb0205991762e",
    "gate-policy/2/content/npm": "c1d71ff0057638d9f10e9c253ca535512e7632a6018c8ca51775ca1d097fc57b",
    "gate-policy/2/content/pypi": "b842731bf8872fd814945eade320455986cc167edaa0f5d570971a175bc7522d",
    "gate-policy/2/content/mcp": "f40e7bd382206bb86b34cbccde44658f567e96041af8e4a799cf40b5616875bf",
    "gate-policy/2/content/skills": "50182b117c8694661533bef245c88040090bdb750c9d0650312e4a58336e3426",
    "gate-policy/2/content/live-capture": "e9e2f91c0e4a2a765309c8882c4d62840138608d0aebeaba9273154b35c9b387",
    "gate-policy/2/policy/npm": "560bfc912dfbc2ea647b07d5e0ada7250fe8a42bb952531192f92ad8af143097",
    "gate-policy/2/policy/pypi": "68ce8b060be1d00feeaad96bdd16c9e88148f3cc1b75f2f376ae2ff39c810397",
    "gate-policy/2/policy/mcp": "bb52b07703507567b93007f7c7cac4b5f2ae9e9f9829fdeb852f627b48c0f9ac",
    "gate-policy/2/policy/skills": "31969c35bcdb54c3d595585c70fcc692c312794dbf802754b28f551f930abeee",
    "gate-policy/2/policy/live-capture": "6f9e7ce8579ede2ec1487d65b3bcba3e4fe39732e8af2e661d8b266331079d95",
    "gate-policy/2/advisory/npm": "a39395391d343c6db4e9787f167d65b2f3540d56fdf429845b2938ab93cc2b1b",
    "gate-policy/2/advisory/pypi": "387fd1ad8b104980e7c2d0affb31bf252b355cfd85b6db7295bc164c3bd99f07",
    "gate-policy/2/advisory/mcp": "f7a47b568386d42daac395b135880ad1a4972ccc95e1dec4581858693dcc31af",
    "gate-policy/2/advisory/skills": "dec0d0af7f660cd728a2f3911ecf8cd81a8be1a171b8dff95794f5c44a6b8b13",
    "gate-policy/2/advisory/live-capture": "70c37d6b0bb219756542edfe1d9386e696d0e425be0fb994a99ff4dc70896e3c",
    "gate-policy/2/operational/npm": "7fb7e5bda9a0658d2ba4d47115cbbb25827d6f67fbd19c5d80b4826351ad4111",
    "gate-policy/2/operational/pypi": "2b584bb0325a9a7d614088bc14ce1d3a27397742e79396b348ce534c52be4fb4",
    "gate-policy/2/operational/mcp": "6806c9520d24c94db215672339c1bbfbecf3edcdb2982c3861038481a4ebaf5f",
    "gate-policy/2/operational/skills": "ae0f4c9757556829bfba64d12b04506ad4cb324f73c89b6f63e079d279ab1fad",
    "gate-policy/2/operational/live-capture": "74e2dea20f33f16b96ae34533dc6cb6a98c1d104430cfec2183b89a705e23c85",
}
"""Policy id -> sha256 of the policy's canonical JSON (sorted keys, no whitespace)."""


class ThresholdChanged(ValueError):
    """A policy was offered whose thresholds are not the ones registered for its id."""


class Preregistration:
    @staticmethod
    def digest(policy: dict[str, Any]) -> str:
        body = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
        return hashlib.sha256(body).hexdigest()

    @classmethod
    def check(cls, policy: dict[str, Any]) -> str:
        """The policy's digest when it is exactly a registered one, else `ThresholdChanged`."""
        policy_id = policy.get("policy_id")
        registered = REGISTERED.get(policy_id) if isinstance(policy_id, str) else None
        if registered is None:
            raise ThresholdChanged(
                f"the policy {policy_id!r} is not pre-registered: register it before using it"
            )
        digest = cls.digest(policy)
        if digest != registered:
            changed = ", ".join(sorted(cls.differences(policy)))
            raise ThresholdChanged(
                f"the policy {policy_id} no longer has the thresholds it was registered with ({changed or 'values'}): "
                "a threshold changed after numbers were recorded under it is refused; register a new policy id"
            )
        return digest

    @staticmethod
    def differences(policy: dict[str, Any]) -> list[str]:
        """The keys of `policy` that are not what the default registered under the same id holds (best effort, for the
        message)."""
        from bench.cdi.gate import DEFAULT_POLICY

        keys = set(policy) | set(DEFAULT_POLICY)
        return [key for key in keys if policy.get(key) != DEFAULT_POLICY.get(key)]
