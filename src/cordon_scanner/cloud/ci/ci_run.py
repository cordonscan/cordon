"""Tells the cloud which run of which pipeline built and used which files, by hash."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud.auth import Credentials
from cordon_scanner.cloud.transport import CloudTransport, Transport

MAX_ARTIFACTS = 1000
MAX_STEP = 120
CHUNK = 1 << 20


class CiRunReport:
    @staticmethod
    def step(name: str) -> str:
        """The CI step that used the files, as the cloud takes it: 1 to 120 characters, no control characters, not
        padded with spaces."""
        if (
            not name
            or len(name) > MAX_STEP
            or name != name.strip()
            or any(ord(c) < 32 or ord(c) == 127 for c in name)
        ):
            raise CloudError(f"a step is 1 to {MAX_STEP} characters with no control characters")
        return name

    @staticmethod
    def artifact(spec: str) -> dict[str, str]:
        """`NAME=PATH` becomes `{name, sha256}` of the file's bytes; a bare path is named by its file name."""
        name, sep, path = spec.partition("=")
        if not sep:
            name, path = Path(spec).name, spec
        target = Path(path)
        if not name or not target.is_file():
            raise CloudError(f"`{spec}` is not NAME=PATH of a file")
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
        return {"name": name, "sha256": f"sha256:{digest.hexdigest()}"}

    @staticmethod
    def body(
        pipeline: str,
        run: str,
        built: list[str],
        used: list[str],
        revision: str = "",
        step: str | None = None,
    ) -> dict[str, Any]:
        if len(built) > MAX_ARTIFACTS or len(used) > MAX_ARTIFACTS:
            raise CloudError(
                f"a run lists at most {MAX_ARTIFACTS} built and {MAX_ARTIFACTS} used files"
            )
        named = CiRunReport.step(step) if step is not None else None
        if named and not used:
            raise CloudError("a step names what used the files; give the files with --used")
        extra = {"step": named} if named else {}
        body: dict[str, Any] = {
            "pipeline": pipeline,
            "run": run,
            "built": [CiRunReport.artifact(spec) for spec in built],
            "used": [{**CiRunReport.artifact(spec), **extra} for spec in used],
        }
        if revision:
            body["revision"] = revision
        return body

    @staticmethod
    def send(
        credentials: Credentials, body: dict[str, Any], *, transport: Transport | None = None
    ) -> dict[str, Any]:
        response = CloudTransport.request(
            "POST",
            f"{credentials.url}/v1/ci/runs",
            json_body=body,
            token=credentials.access_token,
            transport=transport,
        )
        if response.status not in (200, 201):
            raise CloudError(f"the run was refused: {CloudTransport.error_text(response)}")
        data = response.body.get("data", response.body)
        return data if isinstance(data, dict) else {}
