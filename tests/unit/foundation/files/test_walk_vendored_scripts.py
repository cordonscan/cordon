"""A dependency copied into `node_modules` is read where it runs code on install.

`node_modules` is pruned: it is where an installed package's code sits, and reading all of it is the cost of a scan of the
dependencies, not of the repository. A dependency that declares a preinstall, install or postinstall script is the part of
it that runs without anyone reading it, so the walk goes into that package for its manifest and the files the script names,
and nothing else; the rest of `node_modules` stays pruned and the scan still says so.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from cordon_scanner.foundation.files.walk import Walker


class Tree:
    @staticmethod
    def package(root: Path, name: str, scripts: dict[str, str], files: dict[str, str]) -> None:
        folder = root / "node_modules" / name
        folder.mkdir(parents=True)
        (folder / "package.json").write_text(
            json.dumps({"name": name, "version": "1.0.0", "scripts": scripts}), encoding="utf-8"
        )
        for relative, text in files.items():
            target = folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")

    @staticmethod
    def names(walker: Walker, root: Path) -> set[str]:
        return {entry.rel_path for entry in walker.walk(root)}


class TestAnInstallScriptInADependency:
    def test_the_manifest_and_the_script_it_names_are_read(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "left-padd", {"postinstall": "node scripts/install.js"},
                     {"scripts/install.js": "run()\n", "index.js": "module.exports = 1\n", "lib/more.js": "1\n"})  # fmt: skip
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/left-padd/package.json" in found
        assert "node_modules/left-padd/scripts/install.js" in found
        assert "node_modules/left-padd/index.js" not in found
        assert "node_modules/left-padd/lib/more.js" not in found

    def test_a_scoped_package_is_read_the_same_way(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "@scope/tool", {"install": "node install.js"}, {"install.js": "1\n"})
        assert "node_modules/@scope/tool/install.js" in Tree.names(Walker(), tmp_path)

    def test_a_package_without_an_install_hook_is_not_entered(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "left-pad", {"test": "node test.js"}, {"index.js": "1\n", "test.js": "1\n"})  # fmt: skip
        found = Tree.names(Walker(), tmp_path)
        assert not any(name.startswith("node_modules/") for name in found)

    def test_a_script_that_leaves_the_package_is_not_followed(self, tmp_path: Path) -> None:
        (tmp_path / "outside.js").write_text("secret\n", encoding="utf-8")
        Tree.package(tmp_path, "evil", {"postinstall": "node ../../outside.js"}, {})
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/evil/package.json" in found
        assert not any(name.endswith("outside.js") and "node_modules" in name for name in found)

    def test_the_rest_of_node_modules_stays_pruned_and_is_said(self, tmp_path: Path) -> None:
        Tree.package(
            tmp_path, "left-padd", {"postinstall": "node install.js"}, {"install.js": "1\n"}
        )
        Tree.package(tmp_path, "other", {}, {"index.js": "1\n"})
        walker = Walker()
        Tree.names(walker, tmp_path)
        assert walker.stats.pruned_dirs.get("node_modules") == 1
        assert walker.stats.vendored_packages_read == 1

    def test_it_can_be_switched_off(self, tmp_path: Path) -> None:
        Tree.package(
            tmp_path, "left-padd", {"postinstall": "node install.js"}, {"install.js": "1\n"}
        )
        found = Tree.names(Walker(vendored_scripts=False), tmp_path)
        assert not any(name.startswith("node_modules/") for name in found)

    def test_a_manifest_that_is_not_json_is_skipped(self, tmp_path: Path) -> None:
        folder = tmp_path / "node_modules" / "broken"
        folder.mkdir(parents=True)
        (folder / "package.json").write_text("{not json", encoding="utf-8")
        assert not any(n.startswith("node_modules/") for n in Tree.names(Walker(), tmp_path))


class TestWhatTheWalkCannotReadOrWillNotRead:
    def test_hidden_folders_are_not_packages(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "tool", {"install": "node i.js"}, {"i.js": "1\n"})
        Tree.package(tmp_path, ".bin", {"install": "node i.js"}, {"i.js": "1\n"})
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/tool/i.js" in found
        assert not any(name.startswith("node_modules/.bin/") for name in found)

    def test_a_node_modules_that_cannot_be_listed_is_an_error_not_a_crash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Tree.package(tmp_path, "tool", {"install": "node i.js"}, {"i.js": "1\n"})
        real = Path.iterdir

        def iterdir(self: Path) -> Iterator[Path]:
            if self.name == "node_modules":
                raise PermissionError(13, "denied")
            return real(self)

        monkeypatch.setattr(Path, "iterdir", iterdir)
        walker = Walker()
        found = Tree.names(walker, tmp_path)
        assert not any("tool" in name for name in found)
        assert any("node_modules" in error.path for error in walker.stats.errors)

    def test_a_scope_that_cannot_be_listed_is_passed_over(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Tree.package(tmp_path, "@scope/tool", {"install": "node i.js"}, {"i.js": "1\n"})
        Tree.package(tmp_path, "plain", {"install": "node i.js"}, {"i.js": "1\n"})
        real = Path.iterdir

        def iterdir(self: Path) -> Iterator[Path]:
            if self.name == "@scope":
                raise PermissionError(13, "denied")
            return real(self)

        monkeypatch.setattr(Path, "iterdir", iterdir)
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/plain/i.js" in found
        assert not any("@scope" in name for name in found)

    def test_more_packages_than_the_walk_reads_hooks_of_is_an_error_naming_the_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("a", "b", "c"):
            Tree.package(tmp_path, name, {"install": "node i.js"}, {"i.js": "1\n"})
        monkeypatch.setattr(Walker, "MAX_VENDORED_PACKAGES", 1)
        walker = Walker()
        found = Tree.names(walker, tmp_path)
        assert "node_modules/a/i.js" in found
        assert "node_modules/b/i.js" not in found
        assert any(
            "more packages than the walk reads" in error.detail for error in walker.stats.errors
        )

    def test_a_manifest_that_is_a_link_or_too_large_is_not_read(self, tmp_path: Path) -> None:
        Tree.package(tmp_path, "linked", {"install": "node i.js"}, {"i.js": "1\n"})
        manifest = tmp_path / "node_modules" / "linked" / "package.json"
        real = tmp_path / "elsewhere.json"
        manifest.rename(real)
        manifest.symlink_to(real)
        Tree.package(tmp_path, "huge", {"install": "node i.js"}, {"i.js": "1\n"})
        huge = tmp_path / "node_modules" / "huge" / "package.json"
        huge.write_text(
            json.dumps({"scripts": {"install": "node i.js"}, "pad": "x" * 300_000}),
            encoding="utf-8",
        )
        found = Tree.names(Walker(), tmp_path)
        assert not any(
            name.startswith(("node_modules/linked/", "node_modules/huge/")) for name in found
        )

    def test_a_script_that_names_a_file_that_is_not_there_adds_only_the_manifest(
        self, tmp_path: Path
    ) -> None:
        Tree.package(tmp_path, "tool", {"install": "node missing.js"}, {})
        found = Tree.names(Walker(), tmp_path)
        assert "node_modules/tool/package.json" in found
        assert "node_modules/tool/missing.js" not in found
