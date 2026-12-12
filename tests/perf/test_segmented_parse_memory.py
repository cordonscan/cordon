"""A dense 25 MB file is parsed a statement segment at a time: the real scan's peak memory stays
under half of what a whole-file parse of the same file needs.

The file is generated here, never read from a corpus. Each side runs in its own child process and
the peak is that child's own `ru_maxrss`.

A peak-memory assertion cannot share a machine with parallel workers, so this is a `perf` test: it is out of the unit
run (`-n auto` workers) and runs alone, one test at a time, in the latency workflow's `pytest -m perf tests/perf/`."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.perf

#: Statements with arrays, objects and strings (many nodes) and a call every fifty (few calls): the
#: nodes, not the calls, are what a whole parse holds.
STATEMENT = 'v{i}=[{i},{i}+1,"s{i}"];w{i}={{a:v{i},b:{i}}};\n'
WHOLE_PARSE = (
    "import sys\n"
    "from cordon_scanner.analysis.shared import ast_providers\n"
    "text = open(sys.argv[1], encoding='utf-8').read()\n"
    "calls = ast_providers.AstProviders.ast_provider_for('javascript').resolve_calls(text)\n"
    "print(len(calls))\n"
)
SCAN = ["-m", "cordon_scanner", "scan", "--offline", "--no-color", "--quiet", "--format", "json"]


class Dense:
    @staticmethod
    def write(path: Path, size: int) -> int:
        written, i = 0, 0
        with path.open("w", encoding="utf-8") as out:
            while written < size:
                line = STATEMENT.format(i=i)
                if i % 50 == 0:
                    line += f"f(v{i});\n"
                out.write(line)
                written += len(line)
                i += 1
        return path.stat().st_size


class Peak:
    @staticmethod
    def of(argv: list[str]) -> int:
        """The child's own peak resident set in MiB; the child must have finished its work."""
        env = dict(os.environ, PYTHONHASHSEED="0")
        with subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env
        ) as proc:
            assert proc.stdout is not None
            proc.stdout.read()
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        assert proc.returncode in (0, 1, 2), f"the child ended with {proc.returncode}"
        divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
        return usage.ru_maxrss // divisor


class TestAFileFarPastTheSegmentIsParsedInBoundedMemory:
    def test_the_scan_of_25_mb_peaks_below_half_of_a_whole_parse(self, tmp_path: Path) -> None:
        package = tmp_path / "pkg"
        package.mkdir()
        (package / "package.json").write_text('{"name": "dense", "version": "1.0.0"}\n', "utf-8")
        big = package / "bundle.js"
        assert Dense.write(big, 25 * 1024 * 1024) >= 25 * 1024 * 1024
        whole = Peak.of([sys.executable, "-c", WHOLE_PARSE, str(big)])
        scan = Peak.of([sys.executable, *SCAN, "--jobs", "1", str(package)])
        assert scan * 2 < whole, f"scan {scan} MiB against a whole parse {whole} MiB"
