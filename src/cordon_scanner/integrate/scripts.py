"""The repository's own Cordon scripts, the way Cordon's own repositories keep them.

- `.cordon/bin/scan.sh`: the scan defined once. The git hooks and a developer's own runs call it, so they
  cannot drift from each other, and it refuses to scan with a scanner other than the pinned release:
  a different rulepack finds different things, and the weaker scanner passing is the failure that hides.
- `.cordon/bin/scan-image.sh IMAGE`: a built container image, layer by layer, nothing run. Findings at
  or above the threshold fail; an incomplete image scan (large static binaries, packages that need the
  network) is printed as a warning with its reasons, never hidden, and never passes a finding.
- `.cordon/bin/reports.sh DIR`: the records of a release besides the gate: CycloneDX SBOM with its
  vulnerabilities, SPDX SBOM, AI bill of materials, inventory, dependency graph, the configuration as
  Cordon reads it and the intel's age. What the EU Cyber Resilience Act asks a manufacturer to keep.

Each is run as `bash .cordon/bin/<name>.sh`, so none needs an executable bit or a `#!` line (the file
starts with Cordon's marker).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.integrate.explained import Line
from cordon_scanner.integrate.places import Placement, Write

if TYPE_CHECKING:
    from pathlib import Path

    from cordon_scanner.integrate.project import ProjectFacts

SCAN = ".cordon/bin/scan.sh"
IMAGE = ".cordon/bin/scan-image.sh"
REPORTS = ".cordon/bin/reports.sh"


class Scripts:
    #: A step Cordon cannot write for an ecosystem, said to the developer when the project has it (a table, so a new row is a new note).
    MANUAL_STEPS: ClassVar[dict[str, str]] = {
        "image": (
            "images: after the pipeline builds an image, scan it before it is pushed: "
            f"`bash {IMAGE} <image:tag>` (a finding at or above high fails the step)"
        ),
    }

    @classmethod
    def place(cls, root: Path, facts: ProjectFacts) -> Placement:
        placement = Placement(
            writes=[
                Write(SCAN, "#", cls._scan(), "the scan, defined once for hooks and developers"),
                Write(IMAGE, "#", cls._image(), "a built container image, scanned layer by layer"),
                Write(REPORTS, "#", cls._reports(), "a release's SBOMs, AI-BOM and records"),
            ]
        )
        placement.manual.extend(
            note for ecosystem, note in cls.MANUAL_STEPS.items() if ecosystem in facts.ecosystems
        )
        placement.manual.append(
            "guard: run `cordon-scanner guard update` and commit `.cordon-guard.sha256`; the CI job "
            "then fails if a guarded file (the CI job, the hooks, cordon.yaml, baselines) changes "
            "without the manifest changing in the same reviewed commit"
        )
        return placement

    @staticmethod
    def _scan() -> tuple[Line, ...]:
        return (
            Line("set -uo pipefail"),
            Line(
                'root="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "cordon: not inside a git '
                'repository" >&2; exit 3; }',
                "Always the repository root, wherever it is called from.",
            ),
            Line('cd "$root" || exit 3'),
            Line(
                'command -v cordon-scanner >/dev/null || { echo "cordon: cordon-scanner is not installed; '
                'pip install --require-hashes --no-deps -r .cordon/scanner-pin.txt" >&2; exit 2; }',
                "A missing scanner is a failure, not a skip: removing the thing looking for it is the "
                "first thing a payload that wants to survive would do.",
            ),
            Line(
                "pinned=\"$(sed -n 's/^cordon-scanner==\\([^ \\\\]*\\).*/\\1/p' .cordon/scanner-pin.txt | head -1)\""
            ),
            Line(
                "running=\"$(cordon-scanner --version 2>/dev/null | sed -n 's/^cordon-scanner \\([^ ]*\\).*/\\1/p' | head -1)\""
            ),
            Line(
                'if [ -n "$pinned" ] && [ "$pinned" != "$running" ]; then',
                "Refuses a scanner other than the pinned release: a different rulepack finds different "
                "things, and the weaker one passing is the failure that hides.",
            ),
            Line(
                '  echo "cordon: cordon-scanner is $running, but this repository pins $pinned:" >&2'
            ),
            Line(
                '  echo "  pip install --require-hashes --no-deps -r .cordon/scanner-pin.txt" >&2'
            ),
            Line("  exit 2"),
            Line("fi"),
            Line(
                'exec cordon-scanner scan . --fail-on-incomplete --no-color "$@"',
                "The caller adds what differs (--staged in the commit hook, --fail-on, formats).",
            ),
        )

    @staticmethod
    def _image() -> tuple[Line, ...]:
        return (
            Line("set -uo pipefail"),
            Line('image="${1:?usage: bash .cordon/bin/scan-image.sh <image:tag>}"'),
            Line('threshold="${CORDON_FAIL_ON:-high}"'),
            Line(
                'command -v cordon-scanner >/dev/null || { echo "cordon-scanner is not installed" >&2; exit 2; }'
            ),
            Line(
                'work="$(mktemp -d "${TMPDIR:-/tmp}/cordon-image.XXXXXX")" || exit 2',
                "A folder, then the tar inside it: an empty path would scan the current directory in "
                "the image's place and pass every image.",
            ),
            Line("trap 'rm -rf \"$work\"' EXIT"),
            Line(
                'docker save "$image" -o "$work/image.tar" || { echo "could not save $image" >&2; exit 2; }',
                "The image as built, every layer, without running anything in it.",
            ),
            Line(
                '[ -s "$work/image.tar" ] || { echo "saving $image produced no archive" >&2; exit 2; }'
            ),
            Line(
                'cordon-scanner scan "$work/image.tar" --fail-on "$threshold" --no-color '
                '--format text --format "json:$work/result.json"'
            ),
            Line("code=$?"),
            Line(
                'if [ "$code" -eq 4 ]; then',
                "Incomplete: an image often is (large static binaries, packages that need the network). "
                "The verdict then comes from the findings themselves, and the reasons are printed.",
            ),
            Line('  python3 - "$work/result.json" "$threshold" <<\'PY\''),
            Line("import json, sys"),
            Line('order = ["info", "low", "medium", "high", "critical"]'),
            Line("result = json.load(open(sys.argv[1]))"),
            Line("floor = order.index(sys.argv[2])"),
            Line(
                'blocking = [f for f in result["findings"] if "suppressed" not in f and '
                '(f.get("category") == "malicious" or order.index(f["severity"]) >= floor)]'
            ),
            Line('for gap in result.get("content_gaps") or []:'),
            Line(
                '    print(f"warning: the image scan did not read everything: {gap}", file=sys.stderr)'
            ),
            Line("sys.exit(1 if blocking else 0)"),
            Line("PY"),
            Line("  exit $?"),
            Line("fi"),
            Line('exit "$code"'),
        )

    @staticmethod
    def _reports() -> tuple[Line, ...]:
        return (
            Line("set -euo pipefail"),
            Line('out="${1:?usage: bash .cordon/bin/reports.sh <out-dir>}"'),
            Line('root="$(git rev-parse --show-toplevel)"'),
            Line('mkdir -p "$out"'),
            Line('name="$(basename "$root")"'),
            Line(
                'version="${CORDON_RELEASE_VERSION:-$(git -C "$root" describe --tags --always)}"',
                "The release these records describe: the tag, or the commit when there is none.",
            ),
            Line(
                'cordon-scanner sbom generate --format cyclonedx --vulnerabilities --name "$name" '
                '--component-version "$version" -o "$out/sbom.cdx.json" "$root"',
                "CycloneDX SBOM with each component's known vulnerabilities, exploited ones marked.",
            ),
            Line(
                'cordon-scanner sbom generate --format spdx --name "$name" --component-version "$version" '
                '-o "$out/sbom.spdx.json" "$root"'
            ),
            Line(
                'cordon-scanner sbom generate --ai --name "$name" --component-version "$version" '
                '-o "$out/aibom.cdx.json" "$root"',
                "The AI bill of materials: agent instructions, skills, MCP servers, models and AI SDKs.",
            ),
            Line('cordon-scanner inventory --format json "$root" > "$out/inventory.json"'),
            Line('cordon-scanner deps --format json "$root" > "$out/deps.json"'),
            Line(
                '{ cordon-scanner config explain "$root/cordon.yaml" 2>&1 || true; '
                'cordon-scanner intel status; } > "$out/config.txt"',
                "How Cordon read this repository's settings, and how old its intel was.",
            ),
            Line('echo "Cordon records for $name@$version in $out"'),
        )


__all__ = ["IMAGE", "REPORTS", "SCAN", "Scripts"]
