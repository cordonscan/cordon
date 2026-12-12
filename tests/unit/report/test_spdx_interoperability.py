"""An SPDX document this scanner writes is one this scanner reads: `sbom generate --format spdx` over a project, then
`cordon scan` of that document, gives back the components the project's lockfile pins, by name, version and
ecosystem. Both halves run through their real entry points: the command line for the writer, the scanner for the
reader."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config


class Project:
    PINNED: ClassVar[dict[str, str]] = {"left-pad": "1.3.0", "is-number": "7.0.0"}

    @classmethod
    def make(cls, root: Path) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "app", "version": "1.0.0", "dependencies": dict(cls.PINNED)}),
            encoding="utf-8",
        )
        packages: dict[str, dict[str, Any]] = {
            "": {"name": "app", "version": "1.0.0", "dependencies": dict(cls.PINNED)}
        }
        for name, version in cls.PINNED.items():
            packages[f"node_modules/{name}"] = {
                "version": version,
                "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
                "integrity": "sha512-" + "A" * 86 + "==",
            }
        (root / "package-lock.json").write_text(
            json.dumps(
                {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": packages}
            ),
            encoding="utf-8",
        )
        return root

    @staticmethod
    def spdx(project: Path, out: Path) -> dict[str, Any]:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "cordon_scanner",
                "sbom",
                "generate",
                str(project),
                "--format",
                "spdx",
                "-o",
                str(out),
            ],
            check=True,
            capture_output=True,
        )
        document: dict[str, Any] = json.loads(out.read_text(encoding="utf-8"))
        return document

    @staticmethod
    def read_back(document: Path) -> set[tuple[str, str, str | None]]:
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(document)
        return {(d.ecosystem, d.name, d.version) for d in result.dependencies}


class TestWrittenThenRead:
    def test_the_document_is_spdx_and_lists_each_pinned_component(self, tmp_path: Path) -> None:
        document = Project.spdx(Project.make(tmp_path / "app"), tmp_path / "app.spdx.json")
        assert document["spdxVersion"] in ("SPDX-2.2", "SPDX-2.3")
        listed = {(p["name"], p.get("versionInfo")) for p in document["packages"]}
        assert set(Project.PINNED.items()) <= listed

    def test_scanning_the_written_document_gives_back_the_lockfile(self, tmp_path: Path) -> None:
        out = tmp_path / "app.spdx.json"
        Project.spdx(Project.make(tmp_path / "app"), out)
        read = Project.read_back(out)
        assert {(n, v) for _, n, v in read} == set(Project.PINNED.items())
        assert {e for e, _, _ in read} == {"npm"}
