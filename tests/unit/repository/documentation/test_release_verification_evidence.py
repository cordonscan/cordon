"""SI-S10: every check in docs/17-VERIFYING-A-RELEASE.md says what to run and where its output is kept.

Each `##` section is one check. Its **Evidence:** line names at least one command in backticks and a file under
`release-evidence/<version>/`, so a release is not verified until each check has output kept beside it."""

from __future__ import annotations

import re

from support import ROOT


class Checks:
    DOC = ROOT / "docs" / "17-VERIFYING-A-RELEASE.md"
    LINE = re.compile(r"(?m)^\*\*Evidence:\*\* (?P<text>.+)$")
    COMMAND = re.compile(r"`[^`<]*(?:cordon-scanner|gh |cosign|sigstore|python3)[^`]*`")
    KEPT = re.compile(r"`release-evidence/<version>/[a-z0-9-]+\.txt`")

    @classmethod
    def sections(cls) -> dict[str, str]:
        text = cls.DOC.read_text(encoding="utf-8")
        parts = re.split(r"(?m)^## ", text)[1:]
        return {part.split("\n", 1)[0].strip(): part for part in parts}

    @classmethod
    def lacking(cls, sections: dict[str, str]) -> list[str]:
        bad = []
        for title, body in sections.items():
            found = cls.LINE.findall(body)
            ok = len(found) == 1
            ok = ok and bool(cls.COMMAND.search(found[0]))
            ok = ok and bool(cls.KEPT.search(found[0]))
            if not ok:
                bad.append(title)
        return bad


class TestEveryReleaseCheckHasEvidence:
    def test_the_checker_names_a_section_with_no_evidence_line(self) -> None:
        kept = "kept in `release-evidence/<version>/a.txt`."
        good = f"A check.\n\n**Evidence:** `cosign verify x`; {kept}\n"
        assert Checks.lacking({"good": good}) == []
        for bad in (
            "A check.\n",
            f"A check.\n\n**Evidence:** {kept}\n",
            "A check.\n\n**Evidence:** `cosign verify x`.\n",
            good + "\n**Evidence:** `cosign verify y`; `release-evidence/<version>/b.txt`\n",
        ):
            assert Checks.lacking({"bad": bad}) == ["bad"]

    def test_every_section_of_the_release_verification_page_has_one(self) -> None:
        sections = Checks.sections()
        assert len(sections) >= 6
        assert Checks.lacking(sections) == []
