"""The data stores an agent reaches, by kind alone (`postgres`, `s3`, `google-drive`): read from a connection string an
agent's code or MCP configuration names, or from an MCP server that is a data connector. Only the kind is ever kept:
never the host, path, database or credentials in the string, so nothing of a customer's connection leaves the
machine. Used by the AI bill of materials and the device report."""

from __future__ import annotations

import re
from typing import Final

#: A data store an agent reaches, by the scheme of a connection string it names: only the kind of store is kept,
#: never the host, path or credentials in the string.
DATA_SCHEMES: Final = {
    "postgres": "postgres", "postgresql": "postgres", "mysql": "mysql", "mariadb": "mysql",
    "mongodb": "mongodb", "mongodb+srv": "mongodb", "redis": "redis", "rediss": "redis",
    "s3": "s3", "s3a": "s3", "gs": "gcs", "abfss": "azure-storage", "wasbs": "azure-storage",
    "sqlserver": "sqlserver", "mssql": "sqlserver", "snowflake": "snowflake", "bigquery": "bigquery",
    "clickhouse": "clickhouse", "neo4j": "neo4j", "cassandra": "cassandra",
}  # fmt: skip
_URI: Final = re.compile(
    r"(?<![\w+.-])("
    + "|".join(re.escape(s) for s in sorted(DATA_SCHEMES, key=len, reverse=True))
    + r")://[^\s\"'`]",
    re.IGNORECASE,
)
#: An MCP server whose package is a data connector reaches that store: by the package's own name, scope dropped.
DATA_CONNECTORS: Final = {
    "server-postgres": "postgres", "mcp-server-postgres": "postgres", "postgres-mcp": "postgres",
    "server-sqlite": "sqlite", "mcp-server-sqlite": "sqlite",
    "server-gdrive": "google-drive", "mcp-server-gdrive": "google-drive",
    "server-redis": "redis", "mcp-server-redis": "redis",
    "mcp-server-mysql": "mysql", "server-mysql": "mysql",
    "mcp-server-mongodb": "mongodb", "mongodb-mcp-server": "mongodb",
    "server-aws-kb-retrieval": "aws-knowledge-base", "mcp-server-bigquery": "bigquery",
    "mcp-server-snowflake": "snowflake", "server-slack": "slack",
    "server-github": "github", "server-gitlab": "gitlab", "mcp-server-notion": "notion", "notion-mcp-server": "notion",
}  # fmt: skip


class DataSources:
    @staticmethod
    def in_text(text: str) -> list[str]:
        """The kinds of store the text names a connection string for, each once, in the order first named."""
        return list(dict.fromkeys(DATA_SCHEMES[m.group(1).lower()] for m in _URI.finditer(text)))

    @staticmethod
    def of_connector(spec: str) -> str:
        """The store an MCP data connector package reaches, or "" (`@scope/server-postgres@1` reads as postgres)."""
        name = spec.rsplit("/", 1)[-1]
        name = re.split(r"@|==|>=|<=|~=", name, maxsplit=1)[0].lower()
        return DATA_CONNECTORS.get(name, "")


__all__ = ["DATA_CONNECTORS", "DATA_SCHEMES", "DataSources"]
