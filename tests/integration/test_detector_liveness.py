"""No detector ships without ever running.

A detector that never fires is indistinguishable, in a report, from one that ran
and found nothing. That makes a dead detector the most expensive kind of bug
here: it looks exactly like coverage.

This test asserts every shipped detector produces at least one finding somewhere
in the corpus, with a short list of documented exceptions -- each of which needs
input the corpus cannot hold, and each of which is exercised by its own unit
tests instead. Adding a detector without a sample that proves it works fails
here rather than quietly adding a name to `cordon rules list`.

It found two things when it was written: four detectors that had never been
exercised by the corpus at all, and a VCS detector reporting files outside the
directory it was asked to scan.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from cordon_scanner import Scanner
from cordon_scanner.engine.registry import Registry
from cordon_scanner.foundation.config.settings import Config
from support import ROOT, requires_malicious_corpus

CORPUS = ROOT / "corpus"

#: One share of the cases, scanned in a process of its own: `sys.argv` is the tree, this share's index and the number
#: of shares. On stderr it says only how many cases its share holds and how many it has finished.
CHILD = """
import json, sys
from collections import Counter
from pathlib import Path
from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config

root, share, shares = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
config = Config.default()
scanner = Scanner(config.with_overrides(limits=config.limits.merged(max_workers=1)))
cases = [c for g in sorted(root.iterdir()) if g.is_dir() for c in sorted(g.iterdir()) if c.is_dir()]
cases = cases[share::shares]
print(f"cases {len(cases)}", file=sys.stderr, flush=True)
seen = Counter()
for done, case in enumerate(cases, 1):
    for finding in scanner.scan(case).findings:
        seen[finding.detector] += 1
    print(f"done {done}", file=sys.stderr, flush=True)
print(json.dumps(seen))
"""


class ChildScan:
    """Every case of a corpus-shaped tree scanned in child processes, a share each, at once; findings counted per
    detector. CI ends a test still running after ten minutes by ending its whole worker, which reports nothing but
    "crashed": each share has its own deadline below that, and a share that fails or runs out says how far it got."""

    #: Below CI's ten-minute limit for one test (`faulthandler_timeout=600`), so this test says why first.
    DEADLINE = 540.0

    #: An exception's class as a traceback's line names it; its message is never read (it can quote a case).
    EXCEPTION = re.compile(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt))\b")

    @staticmethod
    def shares() -> int:
        return max(1, min(4, os.cpu_count() or 1))

    @staticmethod
    def run(root: Path, code: str = CHILD, deadline: float = DEADLINE) -> Counter[str]:
        # The inherited PYTHONPATH first: the suite puts its site hooks there, so a child judges intel as the test does.
        inherited = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
        env = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join([*inherited, *(p for p in sys.path if p)]),
        }
        count = ChildScan.shares()
        children = [
            subprocess.Popen(
                [sys.executable, "-c", code, str(root), str(share), str(count)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            for share in range(count)
        ]
        seen: Counter[str] = Counter()
        problems: list[str] = []
        for share, child in enumerate(children):
            try:
                out, err = child.communicate(timeout=deadline)
            except subprocess.TimeoutExpired:
                child.kill()
                out, err = child.communicate()
                problems.append(f"share {share}: " + ChildScan.why(None, err))
                continue
            if child.returncode != 0:
                problems.append(f"share {share}: " + ChildScan.why(child.returncode, err))
                continue
            seen.update(json.loads(out.strip().splitlines()[-1]))
        if problems:
            raise AssertionError("; ".join(problems))
        return seen

    @staticmethod
    def why(code: int | None, stderr: str) -> str:
        """How a share's process ended, in counts and names only: its exit code (and the Windows status it stands for)
        or that it ran out of time, how many cases it finished of how many, and the class of the last exception it
        raised."""
        total = re.findall(r"^cases (\d+)$", stderr, re.MULTILINE)
        finished = re.findall(r"^done (\d+)$", stderr, re.MULTILINE)
        classes = [
            m.group(1) for line in stderr.splitlines() if (m := ChildScan.EXCEPTION.match(line))
        ]
        ended = "ran out of time" if code is None else f"exited {code} (0x{code & 0xFFFFFFFF:08X})"
        return (
            f"the scan process {ended} after {finished[-1] if finished else 0} of "
            f"{total[-1] if total else '?'} cases; last exception class: {classes[-1] if classes else 'none'}"
        )


NEEDS_INPUT_THE_CORPUS_CANNOT_HOLD = {
    # Fires only on a file whose fingerprint the shipped reuse index holds: a code file, or an install
    # hook's shape, of earlier real malware. A corpus sample that fired would have to BE that malware's
    # code, which this repository does not ship and never authors. Exercised against a synthetic index
    # built in the test from inert bytes (tests/unit/intel/malware/test_reuse_index.py: a code file and
    # an install hook, in a directory and a package).
    "code-reuse",
    # Requires an advisory database, which is supplied by the operator rather
    # than committed. Exercised in the advisory unit tests.
    "advisory",
    # Requires a git repository with specific recent history, which a corpus of
    # plain directories cannot be: a nested `.git` is not something this repository
    # can commit.
    #
    # It was passing here, and passing for the wrong reason. The corpus samples sit
    # inside Cordon's own checkout, so `GitRepository.discover` finds THIS
    # repository and `recent_paths` returns whatever Cordon's last commits touched.
    # The detector therefore fired whenever a recent commit happened to touch a
    # corpus path of the right shape, and went silent when the next few commits did
    # not -- so whether this assertion held depended on Cordon's own git history
    # rather than on anything in the corpus. That is worse than an exception: it is
    # an exception that reports itself as coverage and fails in somebody else's
    # unrelated pull request.
    #
    # `tests/unit/detect/source/test_vcs.py` builds a real repository with `git init` and commits
    # into it, and covers both rules plus the unreadable-history case. That is the
    # deterministic version of what this was approximating.
    "vcs",
    # Requires a live registry: it fetches the
    # sigstore bundle a release advertises and verifies it. Exercised in
    # tests/unit/detect/supply/test_provenance.py against a substituted registry and verifier,
    # for the same reason the registry detector is -- a suite that reaches the
    # network and a trust root fails when either is slow or unreachable.
    "provenance",
    # Runs only the rules a rule pack declares without a capability, and no bundled rule has that
    # shape: such packs arrive through the signed feed (`intel/malware/feed_rules.py`), which a
    # committed corpus does not hold. Exercised in tests/unit/detect/code/test_pack_rules.py, and
    # end to end, a delivered shadow pack's finding included, in
    # tests/unit/intel/malware/test_feed_rules.py.
    "pack-rules",
}


class DetectorLivenessFixtures:
    """Fixtures for the tests in test_detector_liveness.py; every test class here inherits them."""

    @pytest.fixture(scope="module")
    def findings_by_detector(self) -> Counter[str]:
        # One worker a scan (in `CHILD`): this asks whether each detector fires, not how a scan spreads over workers, and
        # a scan starts its pool afresh. Where workers cannot be forked from a template (Windows), a full pool started
        # for each of the corpus's cases took the module past the ten minutes a test may run; the cases are now shared
        # among a few processes at once, each with a deadline that reports how far it got.
        return ChildScan.run(CORPUS)


@requires_malicious_corpus
class TestEveryDetectorRuns(DetectorLivenessFixtures):
    def test_the_corpus_exercises_every_detector(self, findings_by_detector) -> None:
        detectors = Registry().detectors()
        registered = {d.id for d in detectors}
        # A detector that declares it needs the network cannot run on an offline corpus by
        # construction; each is exercised against a substituted client in its unit tests
        # (`registry` in tests/unit/intel/registries/test_registry_detector.py, `provenance`,
        # `mcp-packages` in test_agents.py).
        networked = {d.id for d in detectors if d.requires.network}
        # Likewise a detector the operator must switch on and point at a service (ClamAV).
        operator_enabled = {d.id for d in detectors if getattr(d, "operator_enabled", False)}
        # And a detector that only matches what the feed already condemned (`requires.condemned`):
        # the corpus would have to hold a condemned release, or a new variant of a real campaign
        # written for it, which this project never does. Each is exercised against a substituted
        # index (`recipe-digest` in test_recipe_digests.py, `campaign-sibling` in
        # test_campaign_sibling.py).
        condemned = {d.id for d in detectors if d.requires.condemned}
        expected = (
            registered
            - NEEDS_INPUT_THE_CORPUS_CANNOT_HOLD
            - networked
            - operator_enabled
            - condemned
        )
        silent = sorted(d for d in expected if not findings_by_detector.get(d))
        assert not silent, (
            f"these detectors ship and never fire on the corpus: {silent}. "
            f"A detector that cannot be shown to work is indistinguishable "
            f"from one that found nothing. Add a sample, or document it in "
            f"NEEDS_INPUT_THE_CORPUS_CANNOT_HOLD with the reason."
        )

    def test_the_exception_list_is_not_a_dumping_ground(self) -> None:
        """Every name on it must still be a real detector, and the list must
        stay short enough to read."""
        registered = {d.id for d in Registry().detectors()}
        assert registered >= NEEDS_INPUT_THE_CORPUS_CANNOT_HOLD
        # Five: the four that need input the repository cannot commit, and code-reuse, whose only
        # trigger is earlier real malware's code, which the corpus must never hold.
        assert len(NEEDS_INPUT_THE_CORPUS_CANNOT_HOLD) <= 5

    def test_it_is_not_vacuous(self, findings_by_detector) -> None:
        assert sum(findings_by_detector.values()) > 40


@requires_malicious_corpus
class TestFindingsStayInsideTheScanTarget(DetectorLivenessFixtures):
    """A scan answers about what it was pointed at.

    The VCS detector reads `git log`, which answers about the whole repository,
    and the target is frequently a subdirectory of one -- so scanning
    `packages/api` reported binaries added under `packages/web`. That is noise,
    and it is also an answer to a question nobody asked.
    """

    def test_no_finding_names_a_path_outside_the_target(self) -> None:
        target = CORPUS / "benign" / "ops"
        result = Scanner().scan(target)
        outside = [
            f.location.path
            for f in result.findings
            if f.location.path and not (target / f.location.path).exists()
        ]
        assert not outside, f"findings about files outside the scan target: {outside}"


class Shares:
    """A small tree of cases this file builds itself, and children that end the way a share can."""

    @staticmethod
    def tree(root: Path) -> Path:
        for group, case, name, body in (
            ("a", "one", "setup.py", "import os\nos.system('echo hi')\n"),
            ("a", "two", "index.js", "require('child_process').exec('ls')\n"),
            ("b", "three", "app.py", "print('hello')\n"),
            ("b", "four", "package.json", '{"name": "x", "version": "1.0.0"}\n'),
        ):
            (root / group / case).mkdir(parents=True)
            (root / group / case / name).write_text(body, encoding="utf-8")
        return root

    #: Finishes its first case, then ends with exit code 3.
    EXITS = "import sys\nprint('cases 2', file=sys.stderr)\nprint('done 1', file=sys.stderr)\nsys.exit(3)\n"
    #: Raises with a message that must never be shown.
    RAISES = "import sys\nprint('cases 2', file=sys.stderr, flush=True)\nraise ValueError('text of a case')\n"
    #: Never finishes.
    HANGS = "import sys, time\nprint('cases 2', file=sys.stderr, flush=True)\ntime.sleep(60)\n"


class TestTheSharedScanSaysHowItEnded:
    def test_the_shares_count_what_one_scan_of_every_case_counts(self, tmp_path: Path) -> None:
        root = Shares.tree(tmp_path)
        config = Config.default()
        scanner = Scanner(config.with_overrides(limits=config.limits.merged(max_workers=1)))
        alone: Counter[str] = Counter()
        for case in sorted(c for g in sorted(root.iterdir()) for c in sorted(g.iterdir())):
            alone.update(f.detector for f in scanner.scan(case).findings)
        assert ChildScan.run(root) == alone

    def test_a_share_that_exits_says_its_code_and_how_far_it_got(self, tmp_path: Path) -> None:
        with pytest.raises(AssertionError, match=r"exited 3 \(0x00000003\) after 1 of 2 cases"):
            ChildScan.run(tmp_path, code=Shares.EXITS)

    def test_a_share_that_raises_names_the_class_and_never_the_message(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(AssertionError) as raised:
            ChildScan.run(tmp_path, code=Shares.RAISES)
        assert "last exception class: ValueError" in str(raised.value)
        assert "text of a case" not in str(raised.value)

    def test_a_share_past_its_deadline_says_it_ran_out_of_time(self, tmp_path: Path) -> None:
        with pytest.raises(AssertionError, match=r"ran out of time after 0 of 2 cases"):
            ChildScan.run(tmp_path, code=Shares.HANGS, deadline=2.0)
