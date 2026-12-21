"""The evaluation gate decides from archived scans alone (CDI §4, §9.6, §9.7)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from bench.cdi.gate import DEFAULT_POLICY, Gate
from bench.cdi.preregistration import REGISTERED, Preregistration

from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

MAL = [["MALWARE.DROPPER.001", "critical", "high", "malicious"]]
SECRET = [["SECRET.AWS.ACCESS_KEY.001", "high", "high", "suspicious"]]


class GateKit:
    @staticmethod
    def scans(path: Path, rows: dict[str, tuple[object, list[list[str]], float]]) -> str:
        path.write_text(
            "".join(
                json.dumps({"file": f, "exit": e, "findings": fs, "seconds": s}) + "\n"
                for f, (e, fs, s) in rows.items()
            ),
            encoding="utf-8",
        )
        return str(path)

    @staticmethod
    def spec(tmp_path: Path, mal_on: dict, ben_on: dict, **extra) -> dict:
        mal_off = {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}
        ben_off = {f"b{i}": (0, [], 1.0) for i in range(5)}
        scans = GateKit.scans
        return {
            "candidate_id": "cand:1",
            "sets": [
                {
                    "name": "mal",
                    "kind": "malware",
                    "area": "pypi",
                    "off": scans(tmp_path / "mo", mal_off),
                    "on": scans(tmp_path / "mn", mal_on),
                },
                {
                    "name": "ben",
                    "kind": "benign",
                    "area": "pypi",
                    "off": scans(tmp_path / "bo", ben_off),
                    "on": scans(tmp_path / "bn", ben_on),
                },
            ],
            **extra,
        }


BEN_CLEAN = {f"b{i}": (0, [], 1.0) for i in range(5)}


class TestTheGates:
    def test_a_gain_with_nothing_lost_earns_shadow_never_blocking(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN)
        )
        assert decision["outcome"] == "shadow"
        assert decision["gates"]["lose_zero"]["result"] == "pass"

    def test_losing_one_caught_sample_rejects(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (0, [], 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN)
        )
        assert (
            decision["outcome"] == "reject" and decision["gates"]["lose_zero"]["result"] == "fail"
        )

    def test_a_new_benign_block_rejects_and_is_listed(self, tmp_path: Path) -> None:
        ben = {**BEN_CLEAN, "b0": (1, MAL, 1.0)}
        run, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, ben)
        )
        assert decision["gates"]["new_benign"]["result"] == "fail" and run["new_benign_blocks"] == [
            "ben:b0"
        ]

    def test_a_secret_only_block_is_not_a_malware_false_block(self, tmp_path: Path) -> None:
        ben = {**BEN_CLEAN, "b0": (1, SECRET, 1.0)}
        _, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, ben)
        )
        assert decision["gates"]["new_benign"]["result"] == "pass"

    def test_training_on_an_eval_sample_rejects(self, tmp_path: Path) -> None:
        (tmp_path / "train").write_text("k1\nk2\n", encoding="utf-8")
        (tmp_path / "held").write_text("k2\nk3\n", encoding="utf-8")
        lineage = {"train_keys": str(tmp_path / "train"), "eval_keys": [str(tmp_path / "held")]}
        _, decision = Gate.evaluate(
            GateKit.spec(
                tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN, lineage=lineage
            )
        )
        assert decision["gates"]["lineage"]["result"] == "fail"

    def test_a_slower_candidate_past_the_ratio_rejects(self, tmp_path: Path) -> None:
        slow = {"m1": (1, MAL, 9.0), "m2": (0, [], 9.0)}
        _, decision = Gate.evaluate(GateKit.spec(tmp_path, slow, BEN_CLEAN))
        assert decision["gates"]["runtime"]["result"] == "fail"

    def test_a_small_benign_set_is_reported_as_insufficient_evidence(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN)
        )
        assert decision["gates"]["benign_bar_evidence"]["result"] == "insufficient"


class TestTheSignature:
    SEED = "11" * 32

    #: A gate decision signed once with `SEED`, kept as a fixed vector, so the check runs with the verifier the
    #: scanner ships and no signing library.
    SIGNED = Path(__file__).with_name("test_gate_signed_decision.json")

    def test_a_signed_decision_verifies_and_any_edit_breaks_it(self) -> None:
        from cordon_scanner.intel.provenance import _ed25519

        signed = json.loads(self.SIGNED.read_text(encoding="utf-8"))
        public = signed["signature"]["public"]
        sig = bytes.fromhex(signed["signature"]["sig"])
        assert Ed25519Signer(bytes.fromhex(self.SEED)).public.hex() == public
        assert (
            signed["signature"]["keyid"] == hashlib.sha256(bytes.fromhex(public)).hexdigest()[:16]
        )
        assert _ed25519.Ed25519.verify(bytes.fromhex(public), Gate.canonical(signed), sig)
        assert Gate.trusted_decision(signed, [public])
        for edit in ({"outcome": "block"}, {"candidate_id": "cand:2"}, {"gates": {}}):
            forged = {**signed, **edit}
            assert not _ed25519.Ed25519.verify(
                bytes.fromhex(public), Gate.canonical(forged), sig
            ), edit
            assert not Gate.trusted_decision(forged, [public]), edit

    def test_a_signature_by_a_key_not_trusted_is_refused(self) -> None:
        signed = json.loads(self.SIGNED.read_text(encoding="utf-8"))
        other = Ed25519Signer(b"\x22" * 32).public.hex()
        assert not Gate.trusted_decision(signed, [other])

    def test_the_decision_names_the_run_it_came_from(self, tmp_path: Path) -> None:
        import hashlib

        run, decision = Gate.evaluate(GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0)}, BEN_CLEAN))
        assert decision["evaluation_run_sha256"] == hashlib.sha256(Gate.canonical(run)).hexdigest()


GAIN = {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}


class TestReach:
    """A rule pack fires wherever its text appears: its reach in benign content of every area."""

    def test_a_pack_whose_reach_was_not_measured_is_rejected(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(GateKit.spec(tmp_path, GAIN, BEN_CLEAN, requires_reach=True))
        assert decision["outcome"] == "reject"
        assert "not measured" in decision["gates"]["reach"]["reason"]

    def test_a_match_in_an_area_no_benign_set_covers_rejects(self, tmp_path: Path) -> None:
        reach = {"npm": {"units": 1000, "matched": 40}, "pypi": {"units": 1000, "matched": 0}}
        _, decision = Gate.evaluate(GateKit.spec(tmp_path, GAIN, BEN_CLEAN, reach=reach))
        assert decision["outcome"] == "reject"
        assert "npm 40/1000" in decision["gates"]["reach"]["reason"]

    def test_a_match_only_where_a_benign_set_measures_it_is_left_to_those_gates(
        self, tmp_path: Path
    ) -> None:
        reach = {"pypi": {"units": 1000, "matched": 3}, "npm": {"units": 1000, "matched": 0}}
        _, decision = Gate.evaluate(GateKit.spec(tmp_path, GAIN, BEN_CLEAN, reach=reach))
        assert decision["gates"]["reach"]["result"] == "pass"
        assert decision["outcome"] == "shadow"


class TestOnlyTheGateKeyPublishes:
    """Role matrix: the generation role cannot publish a gate decision, because only the separate gate key is trusted."""

    GATE = "11" * 32
    GENERATION = "22" * 32

    def signed(self, tmp_path: Path, seed: str) -> dict[str, Any]:
        """The decision signed the way `Gate.sign` does, with the scanner's own Ed25519 so the test needs no other library."""
        _, decision = Gate.evaluate(GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0)}, BEN_CLEAN))
        signer = Ed25519Signer(bytes.fromhex(seed))
        return {
            **decision,
            "signature": {
                "keyid": hashlib.sha256(signer.public).hexdigest()[:16],
                "public": signer.public.hex(),
                "sig": signer.sign(Gate.canonical(decision)).hex(),
            },
        }

    def test_a_decision_signed_by_the_gate_key_is_trusted(self, tmp_path: Path) -> None:
        gate = self.signed(tmp_path, self.GATE)
        assert Gate.trusted_decision(gate, {gate["signature"]["public"]})

    def test_a_decision_signed_by_the_generation_key_is_not(self, tmp_path: Path) -> None:
        gate = self.signed(tmp_path, self.GATE)
        generation = self.signed(tmp_path, self.GENERATION)
        assert not Gate.trusted_decision(generation, {gate["signature"]["public"]})

    def test_an_unsigned_or_edited_decision_is_not(self, tmp_path: Path) -> None:
        gate = self.signed(tmp_path, self.GATE)
        trusted = {gate["signature"]["public"]}
        assert not Gate.trusted_decision(
            {k: v for k, v in gate.items() if k != "signature"}, trusted
        )
        assert not Gate.trusted_decision({**gate, "outcome": "block"}, trusted)

    def test_a_signature_naming_the_gate_key_but_made_by_another_is_not(
        self, tmp_path: Path
    ) -> None:
        gate = self.signed(tmp_path, self.GATE)
        generation = self.signed(tmp_path, self.GENERATION)
        forged = {
            **generation,
            "signature": {**generation["signature"], "public": gate["signature"]["public"]},
        }
        assert not Gate.trusted_decision(forged, {gate["signature"]["public"]})


class TestTheCountsTheGateReads:
    def test_the_wilson_interval_of_a_known_count(self) -> None:
        low, high = Gate.wilson(19, 20)
        assert round(low, 4) == 0.7639 and round(high, 4) == 0.9911

    def test_the_interval_of_no_units_is_everything_and_of_none_blocked_starts_at_zero(
        self,
    ) -> None:
        assert Gate.wilson(0, 0) == (0.0, 1.0)
        low, high = Gate.wilson(0, 10)
        assert low == pytest.approx(0.0, abs=1e-12) and round(high, 4) == 0.2775

    def test_more_units_narrow_the_interval(self) -> None:
        small = Gate.wilson(5, 50)
        large = Gate.wilson(50, 500)
        assert (large[1] - large[0]) < (small[1] - small[0])

    def test_a_block_is_exit_one_and_nothing_else(self) -> None:
        assert Gate.blocked({"exit": 1}) is True
        assert [Gate.blocked(r) for r in ({"exit": 0}, {"exit": 2}, {"exit": 4}, {}, None)] == [
            False
        ] * 5

    def test_a_scan_is_incomplete_when_it_did_not_exit_clean_or_blocked_or_says_its_content_was_not_read(
        self,
    ) -> None:
        assert Gate.incomplete(None) is False and Gate.incomplete({}) is False
        assert [Gate.incomplete(r) for r in ({"exit": 0}, {"exit": 1})] == [False, False]
        assert [Gate.incomplete(r) for r in ({"exit": 2}, {"exit": 4}, {"exit": "timeout"})] == [
            True,
            True,
            True,
        ]
        assert Gate.incomplete({"exit": 0, "content_complete": False}) is True
        assert Gate.incomplete({"exit": 1, "content_complete": True}) is False

    def test_a_malware_class_block_needs_a_serious_finding_of_a_malware_rule(self) -> None:
        malware = ["MALWARE.NPM.INSTALL.001", "high"]
        assert Gate.malware_class_block({"exit": 1, "findings": [malware]}) is True
        assert (
            Gate.malware_class_block({"exit": 1, "findings": [["MALWARE.NPM.INSTALL.001", "low"]]})
            is False
        )
        assert Gate.malware_class_block({"exit": 0, "findings": [malware]}) is False
        assert Gate.malware_class_block({"exit": 1, "findings": [["x"]]}) is False
        assert Gate.malware_class_block(None) is False

    def test_the_timeouts_are_the_rows_that_ended_by_timing_out(self) -> None:
        rows = {"a": {"exit": "timeout"}, "b": {"exit": 0}, "c": {"exit": "timeout"}}
        assert Gate.timeouts(rows) == {"a", "c"}


class TestTheWilsonBoundsEveryBarRestsOn:
    """Every bar decision rests on `Gate.wilson`. Each case is the closed formula worked out here in 50-digit decimals (so the
    floating-point code is checked against an independent calculation) and, for the bars, against the value in the text."""

    @staticmethod
    def closed(k: int, n: int) -> tuple[float, float]:
        from decimal import Decimal, getcontext

        getcontext().prec = 50
        z, nn, p = Decimal("1.96"), Decimal(n), Decimal(k) / Decimal(n)
        z2 = z * z
        middle = p + z2 / (2 * nn)
        margin = z * (p * (1 - p) / nn + z2 / (4 * nn * nn)).sqrt()
        denominator = 1 + z2 / nn
        return float((middle - margin) / denominator), float((middle + margin) / denominator)

    @pytest.mark.parametrize(
        "k,n",
        [
            (0, 381),
            (0, 765),
            (73, 73),
            (189, 189),
            (50, 100),
            (1, 10),
            (9, 10),
            (5, 5_000),
            (360, 400),
            (0, 1),
            (1, 1),
        ],
    )
    def test_the_bounds_equal_the_closed_formula_to_a_billionth(self, k: int, n: int) -> None:
        low, high = Gate.wilson(k, n)
        want_low, want_high = self.closed(k, n)
        assert low == pytest.approx(want_low, abs=1e-9) and high == pytest.approx(
            want_high, abs=1e-9
        )

    def test_no_blocks_in_381_benign_units_has_an_upper_bound_of_about_one_percent(self) -> None:
        assert (
            round(Gate.wilson(0, 381)[1], 4) == 0.0100 or round(Gate.wilson(0, 381)[1], 4) == 0.0099
        )
        assert 0.0099 < Gate.wilson(0, 381)[1] < 0.0100

    def test_no_blocks_in_765_benign_units_has_an_upper_bound_of_half_a_percent(self) -> None:
        assert 0.00499 < Gate.wilson(0, 765)[1] < 0.00500

    def test_every_malware_unit_caught_in_73_and_in_189_gives_the_lower_bounds_of_the_two_recall_bars(
        self,
    ) -> None:
        assert 0.9500 < Gate.wilson(73, 73)[0] < 0.9501
        assert 0.9800 < Gate.wilson(189, 189)[0] < 0.9801

    def test_fifty_of_a_hundred_is_centred_on_a_half(self) -> None:
        low, high = Gate.wilson(50, 100)
        assert (
            round(low, 4) == 0.4038
            and round(high, 4) == 0.5962
            and (low + high) / 2 == pytest.approx(0.5)
        )

    def test_the_bounds_stay_inside_zero_and_one_and_enclose_the_rate(self) -> None:
        for k, n in [(0, 5), (5, 5), (2, 7), (30, 31)]:
            low, high = Gate.wilson(k, n)
            assert 0.0 <= low <= k / n <= high <= 1.0


class TestTheSlowestScansTheGateReads:
    def test_the_p99_of_a_hundred_scans_is_the_slowest_one(self) -> None:
        rows = {f"u{i}": {"seconds": float(i)} for i in range(1, 101)}
        assert Gate.p99(rows) == 100.0

    def test_the_p99_of_two_hundred_scans_skips_the_slowest_one_and_a_half(self) -> None:
        rows = {f"u{i}": {"seconds": float(i)} for i in range(1, 201)}
        assert Gate.p99(rows) == 199.0

    def test_one_scan_is_its_own_p99_and_none_is_zero(self) -> None:
        assert Gate.p99({"a": {"seconds": 7.5}}) == 7.5
        assert Gate.p99({}) == 0.0

    def test_a_scan_with_no_time_counts_as_no_time(self) -> None:
        assert Gate.p99({"a": {}, "b": {"seconds": None}, "c": {"seconds": 3.0}}) == 3.0
        assert Gate.p99({"a": {}, "b": {"seconds": None}}) == 0.0


class TestDetectorAndFilterAreGatedApart:
    """A model candidate names its mode. A detector may only add blocks; a filter may only hold back a block, and only
    where the gate proves on a work half that no malware unit is lost, whatever the policy's own loss allowance."""

    @staticmethod
    def spec(
        tmp_path: Path, mal_on: dict, ben_on: dict, mode: str, split: str = "work", **extra
    ) -> dict:
        spec = GateKit.spec(tmp_path, mal_on, ben_on, mode=mode, **extra)
        spec["sets"][0]["split"] = split
        return spec

    @staticmethod
    def flagged_benign() -> tuple[dict, dict]:
        """A benign set where the rules blocked one unit before the candidate."""
        off = {f"b{i}": (1 if i == 0 else 0, MAL if i == 0 else [], 1.0) for i in range(5)}
        return off, dict(BEN_CLEAN)

    def test_a_detector_that_only_adds_blocks_passes_its_gate(self, tmp_path: Path) -> None:
        spec = self.spec(
            tmp_path, {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN, "detector"
        )
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "pass"

    def test_a_detector_that_removes_a_block_is_refused_as_a_filter(self, tmp_path: Path) -> None:
        spec = self.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN, "detector")
        off, on = self.flagged_benign()
        spec["sets"][1]["off"] = GateKit.scans(tmp_path / "bo2", off)
        spec["sets"][1]["on"] = GateKit.scans(tmp_path / "bn2", on)
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "fail"
        assert "gate it as a filter" in decision["gates"]["mode"]["reason"]

    def test_a_filter_that_holds_back_a_benign_block_and_loses_nothing_passes(
        self, tmp_path: Path
    ) -> None:
        spec = self.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN, "filter")
        off, on = self.flagged_benign()
        spec["sets"][1]["off"] = GateKit.scans(tmp_path / "bo2", off)
        spec["sets"][1]["on"] = GateKit.scans(tmp_path / "bn2", on)
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "pass", decision["gates"]["mode"]

    def test_a_filter_that_loses_one_malware_unit_is_refused_even_where_the_policy_allows_a_loss(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        lenient = {**DEFAULT_POLICY, "policy_id": "test-allows-one-loss/1", "lose_max": 1}
        monkeypatch.setitem(REGISTERED, lenient["policy_id"], Preregistration.digest(lenient))
        lost_both = {"m1": (0, [], 1.0), "m2": (0, [], 1.0)}
        spec = self.spec(tmp_path, lost_both, BEN_CLEAN, "filter", policy=lenient)
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["lose_zero"]["result"] == "pass"
        assert decision["gates"]["mode"]["result"] == "fail"
        assert "lost 1 malware unit" in decision["gates"]["mode"]["reason"]
        assert decision["outcome"] == "reject"

    def test_a_filter_with_no_work_half_cannot_prove_it_loses_nothing(self, tmp_path: Path) -> None:
        spec = self.spec(
            tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN, "filter", split="sealed"
        )
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "fail"
        assert "work half" in decision["gates"]["mode"]["reason"]

    def test_a_filter_that_adds_a_block_is_refused_as_a_detector(self, tmp_path: Path) -> None:
        spec = self.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN, "filter")
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "fail"
        assert "gate it as a detector" in decision["gates"]["mode"]["reason"]

    def test_a_mode_that_is_neither_is_refused(self, tmp_path: Path) -> None:
        spec = self.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN, "both")
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["mode"]["result"] == "fail"

    def test_a_candidate_that_names_no_mode_gets_no_mode_gate(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(
            GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN)
        )
        assert "mode" not in decision["gates"]


class TestAGapIsABlockOnItsOwnLine:
    """LL-94: a unit the scan did not read to the end is a block by a gap, counted on the UNSCORED line, never a content
    catch or clear, and never taken out of a denominator."""

    @staticmethod
    def lines(tmp_path: Path, mal_on: dict, ben_on: dict) -> dict:
        run, _ = Gate.evaluate(GateKit.spec(tmp_path, mal_on, ben_on))
        return run["metrics"]["sets"]

    def test_malware_content_recall_and_blocked_overall_are_both_over_every_malicious_unit(
        self, tmp_path: Path
    ) -> None:
        # m1 is blocked by content; m2 crashed (exit 2), so it is a block by a gap.
        lines = self.lines(tmp_path, {"m1": (1, MAL, 1.0), "m2": (2, [], 1.0)}, BEN_CLEAN)["mal"][
            "lines"
        ]["on"]
        assert (lines["usable"], lines["UNSCORED"], lines["content_blocks"]) == (1, 1, 1)
        assert lines["content_recall"][:2] == [1, 2]
        assert lines["blocked_overall"][:2] == [2, 2]

    def test_a_block_whose_content_was_not_all_read_is_a_gap_block_not_a_content_catch(
        self, tmp_path: Path
    ) -> None:
        mal_on = {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}
        spec = GateKit.spec(tmp_path, mal_on, BEN_CLEAN)
        rows = [
            json.loads(line)
            for line in Path(spec["sets"][0]["on"]).read_text(encoding="utf-8").splitlines()
        ]
        rows[0]["content_complete"] = False
        Path(spec["sets"][0]["on"]).write_text(
            "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
        )
        run, _ = Gate.evaluate(spec)
        lines = run["metrics"]["sets"]["mal"]["lines"]["on"]
        assert lines["content_recall"][:2] == [0, 2] and lines["UNSCORED"] == 1
        assert lines["blocked_overall"][:2] == [1, 2]

    def test_a_legitimate_gap_block_counts_as_a_block_over_every_legitimate_unit(
        self, tmp_path: Path
    ) -> None:
        ben_on = {**BEN_CLEAN, "b0": (2, [], 1.0), "b1": (1, MAL, 1.0)}
        lines = self.lines(tmp_path, {"m1": (1, MAL, 1.0), "m2": (0, [], 1.0)}, ben_on)["ben"][
            "lines"
        ]["on"]
        assert (lines["usable"], lines["UNSCORED"], lines["content_blocks"]) == (4, 1, 1)
        assert lines["blocked"][:2] == [2, 5]

    def test_lost_is_on_its_own_line(self, tmp_path: Path) -> None:
        lines = self.lines(tmp_path, {"m1": (0, [], 1.0), "m2": (0, [], 1.0)}, BEN_CLEAN)["mal"][
            "lines"
        ]
        assert lines["LOST"] == 1
