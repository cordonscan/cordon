"""An artifact is a package unless its ecosystem has a row: actions are CI actions, images container images."""

from __future__ import annotations

import pytest

from cordon_scanner.ecosystems.subject_forms import SubjectForms


class TestSubjectForms:
    @pytest.mark.parametrize(
        ("ecosystem", "name", "kind", "subject"),
        [
            ("actions", "actions/checkout", "ci_action", "ci:github/actions/checkout"),
            ("image", "library/node", "container_image", "pkg:oci/library/node"),
            ("npm", "left-pad", "package", "pkg:npm/left-pad"),
            ("pypi", "requests", "package", "pkg:pypi/requests"),
        ],
    )
    def test_each_ecosystem_has_its_kind_and_subject_id(
        self, ecosystem: str, name: str, kind: str, subject: str
    ) -> None:
        form = SubjectForms.of(ecosystem)
        assert (form.kind, form.subject_id(ecosystem, name)) == (kind, subject)

    def test_an_ecosystem_with_no_row_is_a_package(self) -> None:
        assert SubjectForms.of("a-new-ecosystem").kind == "package"
