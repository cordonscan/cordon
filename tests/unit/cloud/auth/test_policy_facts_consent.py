"""The organisation's consent to share the hosts of a scan is the signed policy bundle's `facts.silver`: only a bundle that says
`true` gives it; one without the section, or with anything else in it, gives none."""

from __future__ import annotations

from typing import Any

import pytest

from cordon_scanner.cloud import policy

NOW = 1_800_000_000.0


class Kit:
    @staticmethod
    def parsed(**more: Any) -> policy.PolicyBundle:
        body = {"org": "acme", "version": 1, "issued_at": NOW, "expires_at": NOW + 60, **more}
        return policy.CloudPolicy._parse(body, "fetched")


class TestTheConsentInTheBundle:
    def test_a_bundle_that_says_true_gives_it(self) -> None:
        assert Kit.parsed(facts={"silver": True}).facts_silver is True

    def test_a_bundle_without_the_section_gives_none(self) -> None:
        assert Kit.parsed().facts_silver is False

    def test_a_bundle_that_says_false_gives_none(self) -> None:
        assert Kit.parsed(facts={"silver": False}).facts_silver is False

    @pytest.mark.parametrize("silver", ["true", "yes", 1, None, [], {}])
    def test_anything_but_a_real_true_gives_none(self, silver: object) -> None:
        assert Kit.parsed(facts={"silver": silver}).facts_silver is False

    @pytest.mark.parametrize("section", ["silver", ["silver"], True, 1, None])
    def test_a_section_that_is_not_a_mapping_gives_none(self, section: object) -> None:
        assert Kit.parsed(facts=section).facts_silver is False

    def test_the_consent_changes_nothing_else_the_bundle_says(self) -> None:
        with_it, without = Kit.parsed(facts={"silver": True}), Kit.parsed()
        assert (with_it.org, with_it.version, with_it.gates) == (
            without.org,
            without.version,
            without.gates,
        )


class TestTheHostKeyInTheBundle:
    """The epoch and key to hash hosts with come only in a bundle that consents, and only in their shape: a month as YYYYMM
    and 32 bytes of lower-case hex."""

    KEY = "ab" * 32

    def test_a_consenting_bundle_gives_the_epoch_and_the_key(self) -> None:
        parsed = Kit.parsed(facts={"silver": True, "epoch": 202612, "host_key": self.KEY})
        assert (parsed.facts_epoch, parsed.facts_host_key) == (202612, self.KEY)

    def test_a_bundle_that_consents_to_nothing_gives_no_key_even_if_it_carries_one(self) -> None:
        parsed = Kit.parsed(facts={"silver": False, "epoch": 202612, "host_key": self.KEY})
        assert (parsed.facts_epoch, parsed.facts_host_key) == (0, "")

    def test_a_consenting_bundle_without_a_key_has_the_consent_and_no_key(self) -> None:
        parsed = Kit.parsed(facts={"silver": True})
        assert parsed.facts_silver is True and (parsed.facts_epoch, parsed.facts_host_key) == (
            0,
            "",
        )

    @pytest.mark.parametrize(
        "epoch", [202613, 202600, 190001, 300001, "202612", True, None, 202612.0]
    )
    def test_an_epoch_that_is_not_a_month_gives_no_key(self, epoch: object) -> None:
        parsed = Kit.parsed(facts={"silver": True, "epoch": epoch, "host_key": self.KEY})
        assert (parsed.facts_epoch, parsed.facts_host_key) == (0, "")

    @pytest.mark.parametrize("key", ["ab" * 31, "ab" * 33, "AB" * 32, "zz" * 32, 5, None, ""])
    def test_a_key_that_is_not_32_bytes_of_lower_case_hex_gives_no_key(self, key: object) -> None:
        parsed = Kit.parsed(facts={"silver": True, "epoch": 202612, "host_key": key})
        assert (parsed.facts_epoch, parsed.facts_host_key) == (0, "")
