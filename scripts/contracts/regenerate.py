"""Rewrite the generated contract files (reason codes, templates, vectors, subject kinds, obligations) and the manifest
from the registries, after a registry changes. A test fails while the shipped files differ from what this writes.

    PYTHONPATH=src python3 scripts/contracts/regenerate.py
"""

from __future__ import annotations

from cordon_scanner.contracts.manifest import ContractData
from cordon_scanner.foundation.paths import PackagePaths


class Regenerate:
    @staticmethod
    def main() -> int:
        for path in ContractData.write(PackagePaths.root() / "contracts"):
            print(f"wrote contracts/{path}")
        return 0


if __name__ == "__main__":
    raise SystemExit(Regenerate.main())
