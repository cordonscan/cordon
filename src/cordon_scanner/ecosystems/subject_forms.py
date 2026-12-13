"""The subject an ecosystem's artifacts are: the kind, and the canonical id formed from a name.

Every ecosystem the scanner knows has a row. An action is a CI action named by owner and repository, an image a
container image in the OCI namespace, and every other ecosystem's artifact a package."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class SubjectForm:
    kind: str
    id_template: str

    def subject_id(self, ecosystem: str, name: str) -> str:
        return self.id_template.format(ecosystem=ecosystem, name=name)


class SubjectForms:
    PACKAGE: ClassVar[SubjectForm] = SubjectForm("package", "pkg:{ecosystem}/{name}")
    ACTION: ClassVar[SubjectForm] = SubjectForm("ci_action", "ci:github/{name}")
    IMAGE: ClassVar[SubjectForm] = SubjectForm("container_image", "pkg:oci/{name}")
    FORMS: ClassVar[dict[str, SubjectForm]] = {
        "npm": PACKAGE,
        "pypi": PACKAGE,
        "cargo": PACKAGE,
        "gomod": PACKAGE,
        "maven": PACKAGE,
        "gradle": PACKAGE,
        "nuget": PACKAGE,
        "composer": PACKAGE,
        "rubygems": PACKAGE,
        "hex": PACKAGE,
        "pub": PACKAGE,
        "swift": PACKAGE,
        "cocoapods": PACKAGE,
        "conda": PACKAGE,
        "cran": PACKAGE,
        "hackage": PACKAGE,
        "julia": PACKAGE,
        "opam": PACKAGE,
        "conan": PACKAGE,
        "vcpkg": PACKAGE,
        "actions": ACTION,
        "vscode": PACKAGE,
        "ansible": PACKAGE,
        "bazel": PACKAGE,
        "helm": PACKAGE,
        "homebrew": PACKAGE,
        "nix": PACKAGE,
        "terraform": PACKAGE,
        "image": IMAGE,
    }

    @classmethod
    def of(cls, ecosystem: str) -> SubjectForm:
        """The form of a known ecosystem; one with no row is an error, never a package by default."""
        try:
            return cls.FORMS[ecosystem]
        except KeyError:
            raise KeyError(
                f"no subject form for the ecosystem {ecosystem!r}: add its row"
            ) from None
