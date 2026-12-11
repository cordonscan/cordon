"""BP-11-2: the device agent reports each MCP server and each extension as one entry with a digest.

An MCP server's digest is the sha256 of the canonical JSON of its declaration (name, transport, command, arguments, URL, and the names
of its `env` and `headers` keys, sorted; never their values). An extension's is the sha256 of its manifest file's bytes, and an extension
with no manifest has no `digest` key. A fixture home with two servers and one extension sends three entries."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from cordon_scanner.cloud.device import DeviceInventory


class Device:
    @staticmethod
    def home(
        root: Path,
        env_value: str = "value-one",
        command: str = "@acme/docs-mcp",
        url: str = "https://mcp.example.com/sse",
        env_key: str = "TOKEN",
        program: str = "npx",
        docs_url: str | None = None,
    ) -> Path:
        (root / ".cursor").mkdir(parents=True, exist_ok=True)
        servers = {
            "docs": (
                {"url": docs_url, "env": {env_key: env_value}}
                if docs_url
                else {"command": program, "args": ["-y", command], "env": {env_key: env_value}}
            ),
            "web": {"url": url},
        }
        (root / ".cursor" / "mcp.json").write_text(
            json.dumps({"mcpServers": servers}), encoding="utf-8"
        )
        folder = root / ".vscode" / "extensions" / "acme.thing-1.2.3"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "package.json").write_text(
            MANIFEST,
            encoding="utf-8",
        )
        return root

    @staticmethod
    def inventory(home: Path) -> dict[str, Any]:
        return DeviceInventory.collect(home)["inventory"]


HEX = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = json.dumps({"name": "thing", "publisher": "acme", "version": "1.2.3"})


class TestOneEntryEach:
    def test_two_servers_and_an_extension_are_three_entries_each_with_a_digest(
        self, tmp_path: Path
    ) -> None:
        inventory = Device.inventory(Device.home(tmp_path))
        entries = [*inventory["mcp_servers"], *inventory["installed_extensions"]]
        assert [e.get("name") or e["id"] for e in entries] == ["docs", "web", "acme.thing"]
        assert all(HEX.fullmatch(e["digest"]) for e in entries)
        assert len({e["digest"] for e in entries}) == 3

    def test_the_extension_digest_is_the_sha256_of_its_manifest_bytes(self, tmp_path: Path) -> None:
        inventory = Device.inventory(Device.home(tmp_path))
        (extension,) = inventory["installed_extensions"]
        assert extension["digest"] == "sha256:" + hashlib.sha256(MANIFEST.encode()).hexdigest()

    def test_an_extension_with_no_manifest_has_no_digest_key(self, tmp_path: Path) -> None:
        home = Device.home(tmp_path)
        (home / ".vscode" / "extensions" / "acme.thing-1.2.3" / "package.json").unlink()
        (extension,) = Device.inventory(home)["installed_extensions"]
        assert "digest" not in extension and extension["id"] == "acme.thing"

    def test_changing_an_argument_changes_that_servers_digest_and_only_that_one(
        self, tmp_path: Path
    ) -> None:
        before = Device.inventory(Device.home(tmp_path / "a"))["mcp_servers"]
        after = Device.inventory(Device.home(tmp_path / "b", command="@acme/other-mcp"))[
            "mcp_servers"
        ]
        assert before[0]["digest"] != after[0]["digest"]
        assert before[1]["digest"] == after[1]["digest"]

    def test_changing_only_the_command_changes_that_servers_digest_and_no_other(
        self, tmp_path: Path
    ) -> None:
        before = Device.inventory(Device.home(tmp_path / "a"))["mcp_servers"]
        after = Device.inventory(Device.home(tmp_path / "b", program="pnpx"))["mcp_servers"]
        assert before[0]["digest"] != after[0]["digest"]
        assert before[1]["digest"] == after[1]["digest"]

    def test_a_stdio_server_given_a_url_is_another_digest(self, tmp_path: Path) -> None:
        before = Device.inventory(Device.home(tmp_path / "a"))["mcp_servers"][0]
        after = Device.inventory(
            Device.home(tmp_path / "b", docs_url="https://docs.example.com/mcp")
        )["mcp_servers"][0]
        assert before["transport"] == "stdio" and after["transport"] == "http"
        assert before["digest"] != after["digest"]

    def test_changing_a_url_changes_that_servers_digest(self, tmp_path: Path) -> None:
        before = Device.inventory(Device.home(tmp_path / "a"))["mcp_servers"]
        after = Device.inventory(Device.home(tmp_path / "b", url="https://mcp.example.com/other"))[
            "mcp_servers"
        ]
        assert before[1]["digest"] != after[1]["digest"]
        assert before[0]["digest"] == after[0]["digest"]

    def test_an_environment_value_changes_nothing_and_never_leaves_the_machine(
        self, tmp_path: Path
    ) -> None:
        one = DeviceInventory.collect(Device.home(tmp_path / "a", env_value="secret-one"))
        two = DeviceInventory.collect(Device.home(tmp_path / "b", env_value="secret-two"))
        assert one["inventory"]["mcp_servers"] == two["inventory"]["mcp_servers"]
        assert "secret-one" not in json.dumps(one) and "secret-two" not in json.dumps(two)

    def test_an_environment_key_name_is_part_of_the_digest(self, tmp_path: Path) -> None:
        one = Device.inventory(Device.home(tmp_path / "a", env_key="TOKEN"))["mcp_servers"][0]
        two = Device.inventory(Device.home(tmp_path / "b", env_key="OTHER"))["mcp_servers"][0]
        assert one["digest"] != two["digest"]

    def test_the_same_device_reads_the_same_twice(self, tmp_path: Path) -> None:
        home = Device.home(tmp_path)
        assert Device.inventory(home) == Device.inventory(home)
