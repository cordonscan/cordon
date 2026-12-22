"""Every ecosystem the scanner knows has a subject form; an unknown one is an error, never a package by default."""

from __future__ import annotations

import pytest

from cordon_scanner.ecosystems.registry import EcosystemRegistry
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

    def test_every_known_ecosystem_has_a_form_and_no_other_does(self) -> None:
        assert set(SubjectForms.FORMS) == set(EcosystemRegistry.BY_ID)

    def test_only_actions_and_images_are_not_packages(self) -> None:
        apart = {e for e, form in SubjectForms.FORMS.items() if form.kind != "package"}
        assert apart == {"actions", "image"}

    def test_an_ecosystem_with_no_row_is_refused_not_taken_for_a_package(self) -> None:
        with pytest.raises(KeyError, match="no subject form"):
            SubjectForms.of("a-new-ecosystem")
