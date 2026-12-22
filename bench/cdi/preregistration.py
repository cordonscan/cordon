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
    "gate-policy/2/content/actions": "fdd51a2111e4d46ded3e312543986b8f2fb585c2c0dbfa2573c41867530653df",
    "gate-policy/2/policy/actions": "c8b326e20d7ca7477b2e9c72016d992660d8391f9a1b4137a2b08a735f11ca13",
    "gate-policy/2/advisory/actions": "793e65c9b78b29c9675c0233301f4be94c34d41750d579c24117f55b16f3d800",
    "gate-policy/2/operational/actions": "67e3e8b6b24df3491a333a97eeaf317e0e38e4878402c6943ab538e96817e6c6",
    "gate-policy/2/content/ansible": "56aa8262fba8c79a9ffc3cf2c979e133aeed731db9f0e3623abbc9c81417732d",
    "gate-policy/2/policy/ansible": "48cca35a1dafcbf359b894fcb8f130e51dbdb92ee14af5fb83ba5110d71d9602",
    "gate-policy/2/advisory/ansible": "0fdc0b6ad9038265eb684a2e8763de3002a763c7102e733219898982e1cb360b",
    "gate-policy/2/operational/ansible": "095c6b8af8871616975e1d80fe2c61520bcdf02b7f62441bd52a915bd2a41e12",
    "gate-policy/2/content/bazel": "bbcc39057cbee777ef7b010197362f89750ae2e82526f10d6901800cecfc91f8",
    "gate-policy/2/policy/bazel": "3d2d7ba62afc595ec3d9c866aa3efee8708230e5249a3699d0f1a8e2bc6db480",
    "gate-policy/2/advisory/bazel": "358f5a12f6b68f6af9bb3d077a574f18f5fc0ca15a1806fb6c9295bbcd76ef5b",
    "gate-policy/2/operational/bazel": "2628874a9c17a72b71cebe6e2b7546dc7ff8c9fe82a83236fc6b99285e0ee9f8",
    "gate-policy/2/content/cargo": "135f38d34cd746124d71dd6a861645c76cab9c8d1b8d58dac8edc44996fbf0d1",
    "gate-policy/2/policy/cargo": "02c90fee755c4c099fe9e9654c8999ebb553ab52c74eb3c18a62bf986bc2f0f2",
    "gate-policy/2/advisory/cargo": "76c7f43c165acd2e9a04d4a238ad659891cb56db9a6844da1a224b63f8c0784b",
    "gate-policy/2/operational/cargo": "5d7b625781df429b9e9dfc30a1d5d1fef211d8836e9d924179e676a8b8e553d9",
    "gate-policy/2/content/cocoapods": "0c9155ce9f8010a7bf55e5b22fac3c77d29fd56a357f110d9ff6d9dd83986466",
    "gate-policy/2/policy/cocoapods": "5f2bc79a5c2ff7ba80d117e6646421100691d7cc09550aa80620107d7acb494c",
    "gate-policy/2/advisory/cocoapods": "6e7da675b2d9bdd3993cf612b45dcab44a38ab97f7062e509ee9c983bea67803",
    "gate-policy/2/operational/cocoapods": "15ff8d13d27684e2ac2bfdb89403349dcf60e00a5f0c1f792f83bc1530660328",
    "gate-policy/2/content/composer": "5bc6b36907b8b9abeb7e876c8422e2c0f6672ac526ec2f2d812ecd0b184fcf4b",
    "gate-policy/2/policy/composer": "258684aea70251b83d4b29c9571005ff347f3382858d5c0b17c90a848fa02f1e",
    "gate-policy/2/advisory/composer": "0da3e20395b1669a171c2eb6968d614c085d025152f450cf40bcb9472c538393",
    "gate-policy/2/operational/composer": "bac4ba8b24b5ce393f401f6401a2e40fe8a7230dfcf658ca1d2d97323802ecac",
    "gate-policy/2/content/conan": "e51d61f0007d57ea8e6330137779672e10f2eb0c85802db23469b3ff967d61db",
    "gate-policy/2/policy/conan": "a54d7c3f468116647035384526c3b51f35634395c645195608332332c37b5f4d",
    "gate-policy/2/advisory/conan": "277661c61de81715ca2bf7105d102175a602f8d596f5f72104e22638c9c7be96",
    "gate-policy/2/operational/conan": "68dff893fe9ce674a3b37281f632eb5d1713fbe3d9842c0f6dc3aab9bc1414f1",
    "gate-policy/2/content/conda": "3c58694bff078a817b5ab674847869a2a25dd88ab1493655dc5efb3abe16babc",
    "gate-policy/2/policy/conda": "9ea621a726966ed023d288892c3a3bf6347610863dcd0c60e4bc48940d498137",
    "gate-policy/2/advisory/conda": "3383002ad574c5b8ab9965fce34b6f1e2d26b66d81355c11cbe99b82da56239d",
    "gate-policy/2/operational/conda": "5703987681913993d38511154633d0685174c70679d17f5621257c2dfc480b7b",
    "gate-policy/2/content/cran": "8ae1ac7bcc3f3a43ea64730987191584e6d17a51bfc18e50bdd7532bd46e3331",
    "gate-policy/2/policy/cran": "36cac1e0916edbdccfdaae67a9e720e0493da74202125fffe659d6b623895ce5",
    "gate-policy/2/advisory/cran": "6856cce1206f28190d17bec6133be69c93acaa521285236e147a4094fd42bd5b",
    "gate-policy/2/operational/cran": "337d46174d8e723918e56409ebe9c87db28f470dd0c66f7d07d9f28b1a594d3b",
    "gate-policy/2/content/gomod": "4134b75ab7a6e0531fa9d89e4e015093a072f9e34f65deb876a5224503d5f022",
    "gate-policy/2/policy/gomod": "311a5eedebcdf94e7a634c7ebc344693443ecb0d6c6c5281debc2c7f380795c9",
    "gate-policy/2/advisory/gomod": "6324116291b97922bdc0b1c31bfd812591df595c3804ce3afb79f689cb1a0296",
    "gate-policy/2/operational/gomod": "473349bf7cad9d65070368b3fb03cb11e01d251029cca62b455e63376eddfcd5",
    "gate-policy/2/content/gradle": "9db1e0885f9de469f0dcff8dc66064106b34bacd42506286fd0991b6a014a1f1",
    "gate-policy/2/policy/gradle": "f285b40025188c1d7564b818e43a5709fc6afbc55125a2ac89a243ba1a916d55",
    "gate-policy/2/advisory/gradle": "45e1108a22d9173b1d90559d447b9e18b29376b93ae1f37ff0f9967c207d9b93",
    "gate-policy/2/operational/gradle": "8e91494408de606face0f38e4289dcfe4404e5e071c64f8eee04ad83117de0eb",
    "gate-policy/2/content/hackage": "06e53ccf926fece4c312e98524f744f4fcbffd55d5874dbd66caea3caa570ada",
    "gate-policy/2/policy/hackage": "411241d3807e5bc9aae039f4c05be1e002edc2ea8a5dfebc2a2eaece411a6287",
    "gate-policy/2/advisory/hackage": "64bcef90374d54b39e1f18b6a4abef3cdc573da4db2ba71dcefcaf4c98b74b28",
    "gate-policy/2/operational/hackage": "e43697097e6b2c29fb9210acc0c4773145e209c19242b2e6d722fc664ec7960e",
    "gate-policy/2/content/helm": "1b11e8e1d38042dd54c8ccd9e7b0a0a84c3275cc557d8e22bc14528cc0c79503",
    "gate-policy/2/policy/helm": "f99a725193c790a5cfbd348f386bbdc0e58605acd236410b4d29d3ac9fb775bf",
    "gate-policy/2/advisory/helm": "50b376a1dc8deb1afca03c0a0fd94296246cdb046a241807cb2438223eb46c5f",
    "gate-policy/2/operational/helm": "6bfa8e9759144eb125be615b88978538b295c57bcf9fc1db3f99e6416acdf33b",
    "gate-policy/2/content/hex": "fb39ca7f6a4b399ca4bfb1546890c31caa4aea93c81a53a02706fe37ad8b25a9",
    "gate-policy/2/policy/hex": "a6f1f4fe409a9a1f48fb8d26a61f36bdd73fb9e84b5302614d42633dc6a8f25f",
    "gate-policy/2/advisory/hex": "bf1ed49a4fedea13db3965b62720d1072901ecc128ff679c1c873412bc70369a",
    "gate-policy/2/operational/hex": "ce2cda275342c107e3e6b636ff469a5ecdcd417a520198b362a3b17b8a97a1e2",
    "gate-policy/2/content/homebrew": "0eaa190594b1d1b4783861c0e1ef8ed50600217636244fdefbc1984bdb10e82e",
    "gate-policy/2/policy/homebrew": "959570458c99baef0d4181125072109042cf4ee88f075dbe320538dcfee5db4c",
    "gate-policy/2/advisory/homebrew": "d50a90db2f40b055a449e713c5c640e5c52d4e1cfbed82727fd9d527ead2a59f",
    "gate-policy/2/operational/homebrew": "9660bd792905f47ba9327b868624154cc3ca9668c38a4eec7e625107b7c3deaf",
    "gate-policy/2/content/image": "7af66f07af194a60602732badde2e108be76e5703ad9d899cde3efdd1368afe5",
    "gate-policy/2/policy/image": "d22a4d387aaae1a8b4732ff768bf93e9399d4470d1ca22e320fb16f82cb71860",
    "gate-policy/2/advisory/image": "fe4b7907f9eabf55e327e2d5757fc0b2fb79f7eb2bbd4381e73013d03f301cfb",
    "gate-policy/2/operational/image": "c949f42c25ab33b92e19822c67a6932f7fda5dd0ec24c17daf05575aa5cb666d",
    "gate-policy/2/content/julia": "2fea06686f403a1047a7531105462a6f411a9caa2bb4cab23606bd90827f7eda",
    "gate-policy/2/policy/julia": "3ded80db3997df0a83011687353e88a991bfc62f0caf94443141330ee6c10c13",
    "gate-policy/2/advisory/julia": "d781c4692d807cbd146f88bbf7741b8a2973ba7e26c6445e8f2a0929a1221a6e",
    "gate-policy/2/operational/julia": "234193aadfc4611934b515f0fa28e39f37b8f1f55f0a2b415761725e65dbedd9",
    "gate-policy/2/content/maven": "45b1a3d39d6e3862a298ad76b99b969d1fc84d46a7b568b5417dd9ad972a3e98",
    "gate-policy/2/policy/maven": "b605ee3006153076409027a7e10a84a6074aff2df7aa3a2467086a7431a1c585",
    "gate-policy/2/advisory/maven": "cc1be7c190755806bb0b90575d5c01925ac35b2af7ad8a31dd26a4d42ebc722f",
    "gate-policy/2/operational/maven": "11df46bce6ac4e14cb7d02ecfeb75e7efe436336b0cafe09216454a8f7320c1f",
    "gate-policy/2/content/nix": "9af196a57e007e426ca2eeff4af084dd0f639718b3fcb977821da5ec786bf219",
    "gate-policy/2/policy/nix": "3779825d66661e576532594cda5845489f942c4acea5c08b44a8c0b5aa4549da",
    "gate-policy/2/advisory/nix": "5eaec46b6cac566efb8810564d30d3614e19ba75c01024103659cebe96fe4138",
    "gate-policy/2/operational/nix": "86fdf545e031f77d9e2829d76969016d9491f1642184c27da0f2673cdc1748ab",
    "gate-policy/2/content/nuget": "0e0a2f4d68063540a817143fd6ec459b3beae80583f3e81c93a970e934498547",
    "gate-policy/2/policy/nuget": "38b7541bac5164285b20e1e3fe68273f4c7819d21c3032e17e276e22632ad763",
    "gate-policy/2/advisory/nuget": "230deb9f8dd8ba8863d29a37e154ec79a6811969b4335e37bb2ca5b574eaedbf",
    "gate-policy/2/operational/nuget": "28822479163f31cfb8c043c67b9b58d09dcbfda2c12233fdeeff916bb88fa219",
    "gate-policy/2/content/opam": "51df59edd3ec742404089d16d905c77a190ebe51f7047d738d51324b655fd16f",
    "gate-policy/2/policy/opam": "55f77016e11dba9df938a66a5cffadbf7bb091b6a4e3e557473887d7dd5cb022",
    "gate-policy/2/advisory/opam": "e5a90c683617f5a9fdde88072086ccc6232618cc030b7f19e160d3b9d5ac17b0",
    "gate-policy/2/operational/opam": "157b059fac167ecfb3645a2e0736218dd1546c864c0fedcaef1fc79a1ad101a3",
    "gate-policy/2/content/pub": "d6a8884ef0f5e5fea09cf9bda82b77881b4315fce93c475438e26da3d9b2a0c4",
    "gate-policy/2/policy/pub": "81a430ad4d64b316334279bd85ae74d3fdda47558777e1dcc0468c99527a838c",
    "gate-policy/2/advisory/pub": "3ca6ec52b4f31ae72a90a7b7c5392f82600e066732c43a66c9452925d877e9f6",
    "gate-policy/2/operational/pub": "ad41993947eebdd739e01b860d5590d30ab8b2496ee69951c5d1bf82c78d6879",
    "gate-policy/2/content/rubygems": "d6323ca88d63dcdb198a365f0e993b52739cbc3171ba49c5c53a97028f250b5f",
    "gate-policy/2/policy/rubygems": "7152e233b00e98440e9783618389a5d0251a4a8248a5014d092e94c6783d42f2",
    "gate-policy/2/advisory/rubygems": "e2cc7a2e6cf9fa1f3f4a8fe9a1c1bca14b9a81a0c072b24a9fb21c951658ee0a",
    "gate-policy/2/operational/rubygems": "51754251594a652e53615c1e050baa79851e50720886a0df363ee31601f39366",
    "gate-policy/2/content/swift": "85143d3c9674c0aa92ed9fe2302df0fe0c04b79c581323bc1a3d88bdc15ffff3",
    "gate-policy/2/policy/swift": "a4679a836ff2fe015692f32ae01affead0f74476d348d51dfb9aea6ac2251f30",
    "gate-policy/2/advisory/swift": "0e52d9f31ccdd3768136da14b6469073c7ef1a07562c0141c1b1dd5daabf0216",
    "gate-policy/2/operational/swift": "9ae0abac6a5fd20790fd54ec0d51e6128e02951a133dc0ccb3d5c2b6afba3324",
    "gate-policy/2/content/terraform": "4e37dfcef021224f3cc1ae6899cedf4af32ce34b5d8c2c8227a4b6cb9a9cd923",
    "gate-policy/2/policy/terraform": "93134e31254a8daafe786ed084aed3bb0301462b417e265974bcd5a366acf1d4",
    "gate-policy/2/advisory/terraform": "a66e0c65b21bb2c6cd11d07f79892509715c4a59214e216aa37e1a60ae93c09b",
    "gate-policy/2/operational/terraform": "bfbaca22d129bed852c5ae819dcb94dc23232d48c2b5c2468c330851a6e6fb70",
    "gate-policy/2/content/vcpkg": "cc5f76431d51c9a3b765d7a32764766454210e0c4c6eb93cc5950f8d108752c8",
    "gate-policy/2/policy/vcpkg": "7a7da6dd115bd453cdb83556ce24ef5d450c1b97d47d5fc25d813e7c04af7bcb",
    "gate-policy/2/advisory/vcpkg": "b384b819b19f3f3abd66730fd6d425401e1f078f9d7fbbd62a9041bae2bbad78",
    "gate-policy/2/operational/vcpkg": "728c15cee50a7ba8a46edd5f52ee5dcf8d9b1253f8dbcf3c177ebd35de687c39",
    "gate-policy/2/content/vscode": "2afd758a8b05fe7936117572734aca25f2b97bdb8fdfd64163de6dca50958e27",
    "gate-policy/2/policy/vscode": "c03194027e8d3c6a9cc8440259339907cad600007a7386c811f3404b41a2fcf7",
    "gate-policy/2/advisory/vscode": "f04284b915cc6fa7bc9fd927942cf727821b802d725423d49f920e4e154d1860",
    "gate-policy/2/operational/vscode": "d4906dc9a0bf575a541733fac2c8e1ad3a66aa433f15227fa9aa9f78f5b86716",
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
