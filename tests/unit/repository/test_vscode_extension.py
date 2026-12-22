"""The VS Code extension's manifest: its version, and the settings that keep a workspace from
choosing what it runs."""

from __future__ import annotations

import json

from cordon_scanner.version import __version__
from support import ROOT as REPO

MANIFEST = json.loads((REPO / "editors" / "vscode" / "package.json").read_text("utf-8"))


class TestVscodeExtension:
    """The tests of test_vscode_extension.py that stood alone."""

    def test_it_ships_with_the_package_version(self) -> None:
        assert MANIFEST["version"] == __version__

    def test_a_workspace_cannot_choose_the_executable(self) -> None:
        assert (
            MANIFEST["contributes"]["configuration"]["properties"]["cordon.path"]["scope"]
            == "machine"
        )

    def test_an_untrusted_workspace_gets_only_the_install_check_and_cannot_steer_it(self) -> None:
        # The install check runs in every window; scanning the workspace and the MCP server wait for trust
        # (`workspace.isTrusted` in the extension). What the install check reads, a workspace may not set.
        assert MANIFEST["capabilities"]["untrustedWorkspaces"]["supported"] == "limited"
        settings = MANIFEST["contributes"]["configuration"]["properties"]
        for name in ("cordon.path", "cordon.extensionInstalls", "cordon.installFailMode"):
            assert settings[name]["scope"] == "machine", name

    def test_it_has_no_runtime_dependencies(self) -> None:
        assert "dependencies" not in MANIFEST
