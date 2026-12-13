"""The subject an ecosystem's artifacts are: the kind, and the canonical id formed from a name.

An action is a CI action named by owner and repository, an image a container image in the OCI
namespace, and any other ecosystem's artifact a package: only the first two have a row here."""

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
    OTHER: ClassVar[dict[str, SubjectForm]] = {
        "actions": SubjectForm("ci_action", "ci:github/{name}"),
        "image": SubjectForm("container_image", "pkg:oci/{name}"),
    }

    @classmethod
    def of(cls, ecosystem: str) -> SubjectForm:
        return cls.OTHER.get(ecosystem, cls.PACKAGE)
