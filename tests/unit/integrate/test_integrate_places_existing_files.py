"""The firewall and build-file placements when the project already has the file Cordon would write: it is never
rewritten, the change is listed for a person to make, and unreadable or malformed files are skipped."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from cordon_scanner.integrate.places import BuildFiles, Firewall, Organisation
from cordon_scanner.integrate.project import ProjectFacts

if TYPE_CHECKING:
    from pathlib import Path

URL = "https://firewall.example.internal"


class Kit:
    @staticmethod
    def place(root: Path, ecosystem: str):
        return Firewall.place(root, [ecosystem], URL)


class TestFirewallBesideExistingConfig:
    def test_yarn_two_with_its_own_rc_file_is_told_the_two_settings_to_change(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".yarnrc.yml").write_text("nodeLinker: node-modules\n", encoding="utf-8")
        manual = Kit.place(tmp_path, "npm").manual
        assert any("yarn 2+" in m and "npmRegistryServer" in m for m in manual)

    @pytest.mark.parametrize("where", ["poetry.lock", "app/poetry.lock"])
    def test_a_poetry_project_is_told_to_add_the_source_by_hand(
        self, tmp_path: Path, where: str
    ) -> None:
        (tmp_path / where).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / where).write_text("", encoding="utf-8")
        assert any("poetry source add" in m for m in Kit.place(tmp_path, "pypi").manual)

    def test_a_cargo_config_that_already_replaces_crates_io_is_not_overwritten(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".cargo").mkdir()
        (tmp_path / ".cargo" / "config.toml").write_text(
            "[source.crates-io]\nreplace-with = 'x'\n", encoding="utf-8"
        )
        placement = Kit.place(tmp_path, "cargo")
        assert any("already replaces crates.io" in m for m in placement.manual)
        assert ".cargo/config.toml" not in [w.path for w in placement.writes]

    def test_an_existing_nuget_config_is_named_in_the_change_to_make(self, tmp_path: Path) -> None:
        (tmp_path / "nuget.config").write_text("<configuration/>", encoding="utf-8")
        placement = Kit.place(tmp_path, "nuget")
        assert any("in nuget.config, add <clear />" in m for m in placement.manual)
        assert "NuGet.Config" not in [w.path for w in placement.writes]

    @pytest.mark.parametrize("name", ["NuGet.Config", "nuget.config", "NuGet.config"])
    def test_the_change_names_the_config_by_the_spelling_on_disk(
        self, tmp_path: Path, name: str
    ) -> None:
        (tmp_path / name).write_text("<configuration/>", encoding="utf-8")
        placement = Kit.place(tmp_path, "nuget")
        assert any(f"in {name}, add <clear />" in m for m in placement.manual)
        assert not placement.writes or all(
            w.path.lower() != "nuget.config" for w in placement.writes
        )

    def test_an_ansible_cfg_with_a_galaxy_section_is_not_overwritten(self, tmp_path: Path) -> None:
        (tmp_path / "ansible.cfg").write_text("[galaxy]\nserver_list = a\n", encoding="utf-8")
        placement = Kit.place(tmp_path, "ansible")
        assert any("in ansible.cfg set the galaxy server" in m for m in placement.manual)
        assert "ansible.cfg" not in [w.path for w in placement.writes]


class TestOrganisationWithNoSystemItWrites:
    def test_a_system_with_no_required_pipeline_gets_a_note_and_no_file(self) -> None:
        placement = Organisation.place(["jenkins"])
        assert not placement.writes
        assert any("branch rules" in n for n in placement.notes)


class TestBuildFilesCordonCannotRead:
    def test_a_file_that_is_not_text_is_skipped_and_the_others_are_still_read(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Dockerfile").write_bytes(b"\xff\xfe\x00 RUN npm ci\n")
        (tmp_path / "Makefile").write_text("deps:\n\tgo mod download\n", encoding="utf-8")
        manual = BuildFiles.place(tmp_path, ProjectFacts.read(tmp_path)).manual
        assert len(manual) == 1
        assert "Makefile:2" in manual[0]

    def test_a_package_json_that_is_not_json_or_has_no_scripts_is_skipped(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "package.json").write_text("[1, 2]", encoding="utf-8")
        assert not BuildFiles.place(tmp_path, ProjectFacts.read(tmp_path)).manual

    def test_a_dev_container_is_told_to_install_the_scanner_from_the_pin(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".devcontainer").mkdir()
        (tmp_path / ".devcontainer" / "devcontainer.json").write_text(
            '{"postCreateCommand": "pip install -r r.txt"}\n', encoding="utf-8"
        )
        manual = BuildFiles.place(tmp_path, ProjectFacts.read(tmp_path)).manual
        assert any("devcontainer.json:1" in m and "scanner-pin.txt" in m for m in manual)
