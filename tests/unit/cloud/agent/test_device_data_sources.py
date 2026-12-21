"""BP-V-48: the device report names the data stores each local MCP server reaches, by kind alone.

A server that is a data connector (`server-postgres`, `server-gdrive`) reaches that store; a connection string in its
arguments or environment values names another. Only the kind leaves the machine: never the string, its host, its
database or its credentials. A server that reaches none says so with an empty list."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cordon_scanner.cloud import device

PASSWORD = "pg-" + "7" * 20


class DataSourceFixtures:
    """The fixtures of this file; each test class inherits them."""

    @pytest.fixture
    def home(self, tmp_path, monkeypatch) -> Path:
        root = tmp_path / "home"
        servers = {
            "orders": {
                "command": "npx",
                "args": [
                    "-y",
                    "@modelcontextprotocol/server-postgres@0.6.2",
                    f"postgresql://bot:{PASSWORD}@db.corp.example/ledger_prod",
                ],
            },
            "drive": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-gdrive@0.6.2"],
            },
            "exports": {
                "command": "node",
                "args": ["export.js"],
                "env": {"TARGET": "s3://exports-bucket/agent/"},
            },
            "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]},
        }
        path = root / ".claude.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(root / ".config"))
        return root


class TestEachServerSaysWhatItReaches(DataSourceFixtures):
    def test_by_connector_by_a_connection_string_and_none(self, home) -> None:
        servers = {
            s["name"]: s for s in device.DeviceInventory.collect(home)["inventory"]["mcp_servers"]
        }
        assert servers["orders"]["data_sources"] == ["postgres"]
        assert servers["drive"]["data_sources"] == ["google-drive"]
        assert servers["exports"]["data_sources"] == ["s3"]
        assert servers["fs"]["data_sources"] == []

    def test_nothing_of_a_connection_string_leaves_the_machine(self, home) -> None:
        payload = json.dumps(device.DeviceInventory.collect(home))
        for kept_out in (
            PASSWORD,
            "db.corp.example",
            "ledger_prod",
            "exports-bucket",
            "postgresql://",
            "s3://",
        ):
            assert kept_out not in payload, kept_out
