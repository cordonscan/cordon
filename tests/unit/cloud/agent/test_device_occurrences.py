"""BP-11-2: the device agent reports each MCP config and each extension as one occurrence, with a digest of what was reported.

A fixture device has two MCP servers in one config and one editor extension. Each is one entry with a `digest` that is the sha256 of
the entry as it leaves the machine, so a changed server is another digest, a secret in its environment changes nothing (it is not reported),
and the same device reads the same on every run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cordon_scanner.cloud.device import DeviceInventory
from cordon_scanner.contracts.digests import ArtifactDigests


class Device:
    @staticmethod
    def home(root: Path, env_value: str = "value-one", command: str = "@acme/docs-mcp") -> Path:
        (root / ".cursor").mkdir(parents=True, exist_ok=True)
        servers = {
            "docs": {"command": "npx", "args": ["-y", command], "env": {"TOKEN": env_value}},
            "web": {"url": "https://mcp.example.com/sse"},
        }
        (root / ".cursor" / "mcp.json").write_text(
            json.dumps({"mcpServers": servers}), encoding="utf-8"
        )
        folder = root / ".vscode" / "extensions" / "acme.thing-1.2.3"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "package.json").write_text(
            json.dumps({"name": "thing", "publisher": "acme", "version": "1.2.3"}),
            encoding="utf-8",
        )
        return root

    @staticmethod
    def inventory(home: Path) -> dict[str, Any]:
        return DeviceInventory.collect(home)["inventory"]


class TestOneOccurrenceEach:
    def test_each_server_and_each_extension_is_one_entry_with_a_digest(
        self, tmp_path: Path
    ) -> None:
        inventory = Device.inventory(Device.home(tmp_path))
        entries = [*inventory["mcp_servers"], *inventory["installed_extensions"]]
        assert [e.get("name") or e["id"] for e in entries] == ["docs", "web", "acme.thing"]
        assert all(ArtifactDigests.is_digest(e["digest"]) for e in entries)
        assert len({e["digest"] for e in entries}) == 3

    def test_the_digest_is_the_sha256_of_the_entry_as_reported(self, tmp_path: Path) -> None:
        inventory = Device.inventory(Device.home(tmp_path))
        for entry in [*inventory["mcp_servers"], *inventory["installed_extensions"]]:
            bare = {k: v for k, v in entry.items() if k != "digest"}
            assert entry["digest"] == ArtifactDigests.of_bytes(ArtifactDigests.canonical_json(bare))

    def test_a_changed_server_is_another_digest_and_the_others_stay(self, tmp_path: Path) -> None:
        before = Device.inventory(Device.home(tmp_path / "a"))["mcp_servers"]
        after = Device.inventory(Device.home(tmp_path / "b", command="@acme/other-mcp"))[
            "mcp_servers"
        ]
        assert before[0]["digest"] != after[0]["digest"]
        assert before[1]["digest"] == after[1]["digest"]

    def test_a_secret_in_the_environment_changes_nothing_and_is_not_reported(
        self, tmp_path: Path
    ) -> None:
        one = DeviceInventory.collect(Device.home(tmp_path / "a", env_value="secret-one"))
        two = DeviceInventory.collect(Device.home(tmp_path / "b", env_value="secret-two"))
        assert one["inventory"]["mcp_servers"] == two["inventory"]["mcp_servers"]
        assert "secret-one" not in json.dumps(one)

    def test_the_same_device_reads_the_same_twice(self, tmp_path: Path) -> None:
        home = Device.home(tmp_path)
        assert Device.inventory(home) == Device.inventory(home)
