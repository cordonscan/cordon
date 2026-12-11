"""The page for learned detectors (LL-59) exists, is linked, and names what the code really has."""

from __future__ import annotations

from dataclasses import fields

from cordon_scanner.foundation.config.settings import Config
from support import ROOT


class Page:
    PATH = ROOT / "docs" / "18-LEARNED-DETECTORS.md"

    @classmethod
    def text(cls) -> str:
        return cls.PATH.read_text(encoding="utf-8")


class TestTheLearnedDetectorsPage:
    def test_it_exists_and_the_documentation_index_links_it(self) -> None:
        assert Page.PATH.is_file()
        index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        assert "(18-LEARNED-DETECTORS.md)" in index

    def test_the_setting_it_tells_a_reader_to_change_is_a_real_policy_field(self) -> None:
        assert "min_confidence_to_fail" in {f.name for f in fields(Config.default().policy)}
        assert "min_confidence_to_fail" in Page.text()

    def test_it_names_each_field_the_finding_explanation_carries(self) -> None:
        text = Page.text()
        for name in ("families", "legit_rate", "interval", "batch", "facts", "n"):
            assert f"`{name}`" in text or f"{name}=" in text, name
