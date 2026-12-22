"""BP-V-48: the AI bill of materials names an agent's framework and version and the data sources it reaches.

The framework is the agent-framework dependency the repository resolves to, with its version. A data source is the
kind of store the agent reaches (`postgres`, `s3`, `google-drive`), read from a connection string in its code or in an
MCP server's arguments and environment, or from an MCP server that is a data connector. Only the kind is kept: never
the host, path or credentials of the string. A repository that declares neither has no framework and no data source
entry, which the platform shows as "not declared"."""

from __future__ import annotations

import json
from pathlib import Path

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.detect.agents.declared.data_sources import DataSources
from cordon_scanner.report.aibom import AiBom

SECRET = "s3cr3t-pw"

DECLARES: dict[str, str] = {
    "agent.py": (
        "from langgraph.graph import StateGraph\n"
        f'DB = "postgresql://bot:{SECRET}@db.internal.example:5432/orders"\n'
    ),
    ".mcp.json": json.dumps(
        {
            "mcpServers": {
                "drive": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-gdrive@0.6.2"],
                },
                "exports": {
                    "command": "uvx",
                    "args": ["mcp-exporter==1.0.0"],
                    "env": {"TARGET": "s3://exports-bucket/agent/"},
                },
            }
        }
    ),
    "requirements.txt": "langgraph==0.2.14\n",
}
DECLARES_NOTHING: dict[str, str] = {
    "app.py": 'print("hello")\n',
    "requirements.txt": "requests==2.32.3\n",
}


class Build:
    @staticmethod
    def document(tmp_path: Path, files: dict[str, str]) -> dict:
        for name, text in files.items():
            path = tmp_path / "repo" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        out = tmp_path / "ai.cdx.json"
        argv = ["sbom", "generate", str(tmp_path / "repo"), "--ai", "--output", str(out)]
        assert CommandLine.main(argv) == 0
        return json.loads(out.read_text(encoding="utf-8"))

    @staticmethod
    def prop(entry: dict, name: str) -> str | None:
        return next((p["value"] for p in entry.get("properties", ()) if p["name"] == name), None)

    @staticmethod
    def of_kind(document: dict, kind: str) -> list[dict]:
        everything = [*document.get("components", ()), *document.get("services", ())]
        return [c for c in everything if Build.prop(c, "cordon:ai:kind") == kind]


class TestTheFrameworkAndItsVersion:
    def test_the_agent_framework_dependency_is_named_with_the_version_it_resolves_to(
        self, tmp_path
    ) -> None:
        document = Build.document(tmp_path, DECLARES)
        [sdk] = [c for c in Build.of_kind(document, "ai-sdk") if c["name"] == "langgraph"]
        assert Build.prop(sdk, "cordon:ai:framework") == "LangGraph"
        assert sdk["version"] == "0.2.14"

    def test_an_ai_sdk_that_is_not_an_agent_framework_names_none(self, tmp_path) -> None:
        files = {**DECLARES_NOTHING, "requirements.txt": "openai==1.40.0\n"}
        [sdk] = Build.of_kind(Build.document(tmp_path, files), "ai-sdk")
        assert sdk["name"] == "openai" and Build.prop(sdk, "cordon:ai:framework") is None


class TestTheDataSourcesItReaches:
    def test_each_store_is_named_by_kind_from_code_an_mcp_environment_and_a_connector(
        self, tmp_path
    ) -> None:
        document = Build.document(tmp_path, DECLARES)
        assert sorted(c["name"] for c in Build.of_kind(document, "data-source")) == [
            "google-drive",
            "postgres",
            "s3",
        ]

    def test_no_host_path_or_credential_of_a_connection_string_is_copied(self, tmp_path) -> None:
        text = json.dumps(Build.document(tmp_path, DECLARES))
        for kept_out in (SECRET, "db.internal.example", "exports-bucket", "orders"):
            assert kept_out not in text, kept_out

    def test_a_repository_that_declares_neither_has_no_framework_and_no_data_source(
        self, tmp_path
    ) -> None:
        document = Build.document(tmp_path, DECLARES_NOTHING)
        assert Build.of_kind(document, "data-source") == []
        assert all(
            Build.prop(c, "cordon:ai:framework") is None for c in Build.of_kind(document, "ai-sdk")
        )


class TestWhatCountsAsAConnectionString:
    def test_a_scheme_inside_a_longer_word_or_without_a_target_is_not_a_store(self) -> None:
        from cordon_scanner.report.aibom import AiInventory

        found = AiInventory()
        AiBom._data_uris(
            found, "x.py", 'note = "mys3://x" ; url = "postgres://" ; ok = "Redis://cache:6379"'
        )
        assert [c["name"] for c in found.components] == ["redis"]

    def test_a_connector_package_is_read_by_its_own_name_scope_and_version_dropped(self) -> None:
        assert DataSources.of_connector("@modelcontextprotocol/server-postgres@0.6.2") == "postgres"
        assert DataSources.of_connector("mcp-server-sqlite==0.6.2") == "sqlite"
        assert DataSources.of_connector("@acme/not-a-connector@1") == ""
