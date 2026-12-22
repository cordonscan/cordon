"""Every container image a workflow runs is named by digest, and the installed package goes to both outside scanners.

A tag moves: the same workflow could run a different scanner tomorrow, and a scan that passes on a weaker one proves
nothing. `image:` (a service or a job's container), `container:` and a `docker run` line in a workflow each name an
image that must carry `@sha256:`; an expression such as `${{ matrix.image }}` is resolved where the matrix names it,
which is checked in the same way."""

from __future__ import annotations

import re

from support import ROOT

WORKFLOWS = ROOT / ".github" / "workflows"
TRIVY = "ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"


class Images:
    IMAGE_KEY = re.compile(r"^\s*(?:-[ \t]+)?(?:image|container):[ \t]*(\S+)", re.M)
    DOCKER_RUN = re.compile(r"docker run\b(?:[^\n]|(?<=\\)\n)*", re.M)

    @classmethod
    def named(cls, text: str) -> list[str]:
        """The image references a workflow's text names, expressions left out."""
        found = [m for m in cls.IMAGE_KEY.findall(text) if not m.startswith("${{")]
        for run in cls.DOCKER_RUN.findall(text):
            found += re.findall(
                r"\b[\w.-]+(?:\.[\w.-]+)?/[\w./-]+:[\w.-]+(?:@sha256:[0-9a-f]{64})?",
                run.replace("\\\n", " "),
            )
        return found

    @classmethod
    def unpinned(cls, text: str) -> list[str]:
        return [ref for ref in cls.named(text) if not re.search(r"@sha256:[0-9a-f]{64}$", ref)]


class TestEveryWorkflowImageIsPinnedByDigest:
    def test_the_workflows_are_found(self) -> None:
        assert len(list(WORKFLOWS.glob("*.y*ml"))) > 5

    def test_none_names_an_image_by_tag_alone(self) -> None:
        bad = {
            p.name: Images.unpinned(p.read_text(encoding="utf-8")) for p in WORKFLOWS.glob("*.y*ml")
        }
        assert {name: refs for name, refs in bad.items() if refs} == {}

    def test_the_scan_finds_a_tag_alone(self) -> None:
        assert Images.unpinned("    image: python:3.12\n") == ["python:3.12"]
        assert Images.unpinned(
            "      - run: docker run --rm \\\n          ghcr.io/x/y:1.0 fs /scan\n"
        ) == ["ghcr.io/x/y:1.0"]
        assert Images.unpinned("    image: python@sha256:" + "a" * 64 + "\n") == []

    def test_the_installed_package_is_also_scanned_by_trivy_at_the_pinned_digest(self) -> None:
        text = (WORKFLOWS / "checks.yml").read_text(encoding="utf-8")
        assert TRIVY in text and "--exit-code 1" in text and "installed-venv" in text

    def test_the_installed_package_is_also_read_by_clamav_and_an_unreachable_daemon_fails_the_step(
        self,
    ) -> None:
        text = (WORKFLOWS / "checks.yml").read_text(encoding="utf-8")
        step = text[
            text.index("name: cordon scans an installed cordon") : text.index(
                "name: trivy scans an installed cordon"
            )
        ]
        assert "--clamav tcp://127.0.0.1:3310" in step and "--fail-on high" in step
        assert "grep -q OPERATIONAL.CLAMAV.STATUS installed-scan.json" in step
        assert "! grep -q OPERATIONAL.CLAMAV.UNAVAILABLE installed-scan.json" in step

    def test_every_scan_that_asks_for_clamav_fails_when_clamav_did_not_check_the_files(
        self,
    ) -> None:
        text = (WORKFLOWS / "checks.yml").read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        steps = [step for step in code.split("      - ") if "--clamav" in step]
        assert len(steps) == 3
        for step in steps:
            report = re.search(r"--format json:(\S+)", step)
            assert report, step[:80]
            assert f"grep -q OPERATIONAL.CLAMAV.STATUS {report.group(1)}" in step
            assert f"! grep -q OPERATIONAL.CLAMAV.UNAVAILABLE {report.group(1)}" in step
