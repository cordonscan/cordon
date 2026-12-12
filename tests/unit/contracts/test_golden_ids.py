"""The golden file of canonical ids (design spec 21.2 M0): the inputs and ids stay what they were.

`golden_ids.json` holds 2,000 benign inputs across every kind (built by `tests/kits/contract_goldens.py`
from the popularity lists in `intel/data` and a fixed list of well-known names; nothing from a corpus) and
the canonical id of each. A change to a canonical form shows as a changed golden file in review.
"""

from __future__ import annotations

import json

from cordon_scanner.contracts.subjects import CanonicalIds, SubjectKind
from support import ROOT

GOLDEN = ROOT / "tests" / "unit" / "contracts" / "golden_ids.json"


class TestTheGoldenIds:
    def test_there_are_two_thousand_inputs_across_every_kind(self) -> None:
        rows = json.loads(GOLDEN.read_text(encoding="utf-8"))
        assert len(rows) == 2000
        assert {row["kind"] for row in rows} == {kind.value for kind in SubjectKind}

    def test_every_id_is_what_canonical_id_returns_now_and_on_a_second_run(self) -> None:
        for row in json.loads(GOLDEN.read_text(encoding="utf-8")):
            first = CanonicalIds.canonical_id(SubjectKind(row["kind"]), row["parts"])
            second = CanonicalIds.canonical_id(
                SubjectKind(row["kind"]), dict(reversed(list(row["parts"].items())))
            )
            assert first == second == row["id"], row

    def test_the_ids_are_distinct_enough_to_tell_the_subjects_apart(self) -> None:
        rows = json.loads(GOLDEN.read_text(encoding="utf-8"))
        assert len({row["id"] for row in rows}) > 1500


class TestTheThirdPartyIntegrationIds:
    """The `third_party_integration` kind: `int:<vendor>/<integration>`, the same in two separate interpreter runs."""

    CODE = (
        "import json, sys\n"
        "from cordon_scanner.contracts.subjects import CanonicalIds, SubjectKind\n"
        "rows = json.load(open(sys.argv[1]))\n"
        "print(json.dumps([CanonicalIds.canonical_id(SubjectKind(r['kind']), r['parts']) for r in rows if r['kind'] == 'third_party_integration']))\n"
    )

    @staticmethod
    def rows() -> list[dict[str, object]]:
        return [
            row
            for row in json.loads(GOLDEN.read_text(encoding="utf-8"))
            if row["kind"] == "third_party_integration"
        ]

    def test_the_golden_file_holds_integration_rows_with_the_int_prefix(self) -> None:
        rows = self.rows()
        assert len(rows) >= 10 and all(str(row["id"]).startswith("int:") for row in rows)

    def test_two_separate_runs_with_different_hash_seeds_give_the_golden_ids(self) -> None:
        import os
        import subprocess
        import sys

        golden = [row["id"] for row in self.rows()]
        runs = []
        for seed in ("0", "12345"):
            done = subprocess.run(
                [sys.executable, "-c", self.CODE, str(GOLDEN)],
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONHASHSEED": seed},
                check=True,
            )
            runs.append(json.loads(done.stdout))
        assert runs[0] == runs[1] == golden

    def test_case_and_runs_of_blanks_do_not_change_the_id(self) -> None:
        plain = CanonicalIds.canonical_id(
            SubjectKind.THIRD_PARTY_INTEGRATION, {"vendor": "slack", "integration": "web-api"}
        )
        spelled = CanonicalIds.canonical_id(
            SubjectKind.THIRD_PARTY_INTEGRATION, {"vendor": "  Slack ", "integration": "Web   API"}
        )
        assert plain == spelled == "int:slack/web-api"
