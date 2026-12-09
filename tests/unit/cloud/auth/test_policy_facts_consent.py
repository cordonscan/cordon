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
