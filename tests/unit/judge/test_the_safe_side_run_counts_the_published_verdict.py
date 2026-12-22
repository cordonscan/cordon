"""The safe-side run (bench/judge/safe_side_run.py) counts what the published package verdict blocks on a benign set,
and only that: the verdict is `PackageJudge`'s (triage, then confirmation), an unanswered unit is unscored and never
counted as passed, a run resumes where it stopped and refuses a changed list, seed or judge, the models must be on the
loopback, and nothing it writes or prints names a unit."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path
from types import ModuleType
from typing import Any, ClassVar

import pytest

from support import ROOT


class Kit:
    NAMES: ClassVar[list[str]] = [f"pkgunit{i:02d}-1.0.tar.gz" for i in range(10)]
    EVIL: ClassVar[frozenset[str]] = frozenset({"pkgunit03-1.0.tar.gz", "pkgunit07-1.0.tar.gz"})
    LOOP: ClassVar[str] = "http://127.0.0.1:8080/v1"

    @staticmethod
    def module() -> ModuleType:
        spec = importlib.util.spec_from_file_location(
            "safe_side_run", ROOT / "bench/judge/safe_side_run.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @classmethod
    def corpus(cls, tmp_path: Path) -> tuple[Path, Path]:
        root = tmp_path / "corpus"
        root.mkdir()
        for name in cls.NAMES:
            marker = "SHIPS_A_DROPPER" if name in cls.EVIL else "quiet"
            files = {
                "PKG-INFO": "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
                "setup.py": f"from setuptools import setup\n# {marker}\nsetup(name='demo')\n",
            }
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                for member, text in files.items():
                    data = text.encode()
                    info = tarfile.TarInfo(f"demo-1.0/{member}")
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            (root / name).write_bytes(buf.getvalue())
        listing = tmp_path / "list.txt"
        listing.write_text("\n".join(cls.NAMES) + "\n", encoding="utf-8")
        return root, listing

    @staticmethod
    def args(root: Path, listing: Path, out: Path, **extra: str) -> list[str]:
        given = {
            "--pool": "benign-2000",
            "--list": str(listing),
            "--root": str(root),
            "--seed": "s1",
            "--take": "0",
            "--out": str(out),
            "--triage": Kit.LOOP,
            "--triage-model": "triage-m",
            "--confirm": "http://localhost:8081/v1",
            "--confirm-model": "confirm-m",
            **extra,
        }
        return [part for pair in given.items() for part in pair]


class Running:
    @pytest.fixture
    def run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        module = Kit.module()
        root, listing = Kit.corpus(tmp_path)
        calls: list[str] = []
        answers: dict[str, str] = {}
        gullible: list[bool] = []

        def exchange(self: Any, system: str, user: str) -> str:
            calls.append(self.model)
            flagged = "SHIPS_A_DROPPER" in user and not (gullible and "AUTOMATED REVIEWER" in user)
            if self.model in answers:
                return answers[self.model]
            return json.dumps(
                {"verdict": "malicious" if flagged else "benign", "confidence": 90, "evidence": "x"}
            )

        monkeypatch.setattr(module.LoopbackModel, "_exchange", exchange)
        # No server runs here: it is up unless a test says it is gone.
        monkeypatch.setattr(module.ModelServer, "answers", classmethod(lambda cls, url: True))

        class Run:
            out = tmp_path / "out"

            def __call__(self, *flags: str, **extra: str) -> int:
                return module.SafeSide.main(
                    Kit.args(root, listing, self.out, **extra) + list(flags)
                )

            def summary(self) -> dict[str, Any]:
                return json.loads(
                    (self.out / "benign-2000" / "summary.json").read_text(encoding="utf-8")
                )

        r = Run()
        r.module, r.calls, r.answers, r.listing = module, calls, answers, listing  # type: ignore[attr-defined]
        r.gullible = gullible  # type: ignore[attr-defined]
        return r


class TestTheRunCountsThePublishedVerdict(Running):
    def test_what_triage_flags_and_confirmation_agrees_on_is_blocked_and_the_rest_passes(
        self, run: Any
    ) -> None:
        assert run() == 0
        s = run.summary()
        assert (s["usable_both"], s["blocked_candidate"], s["unscored"], s["done"]) == (
            10,
            2,
            0,
            10,
        )
        assert s["kind"] == "benign" and s["pool_id"] == "benign-2000" and s["share_done"] == 1.0
        assert run.calls.count("confirm-m") == 2, (
            "only what triage flags goes to the confirming model"
        )

    def test_a_release_triage_flags_but_confirmation_clears_is_not_blocked(self, run: Any) -> None:
        run.answers["confirm-m"] = json.dumps(
            {"verdict": "benign", "confidence": 80, "evidence": "x"}
        )
        run()
        assert run.summary()["blocked_candidate"] == 0

    def test_an_unreadable_answer_is_unscored_never_passed(self, run: Any) -> None:
        run.answers["triage-m"] = "no verdict here"
        run()
        s = run.summary()
        assert (s["usable_both"], s["unscored"], s["within_ceiling"]) == (0, 10, False)

    def test_the_summary_is_the_shape_the_measurement_service_reads(self, run: Any) -> None:
        run()
        s = run.summary()
        for key in (
            "pool_id",
            "kind",
            "usable_both",
            "blocked_candidate",
            "list_sha256",
            "prompt_version",
            "seed",
        ):
            assert key in s


class TestARunResumesAndRefusesAChangedSet(Running):
    def test_a_stopped_run_picks_up_where_it_stopped_without_judging_a_unit_twice(
        self, run: Any
    ) -> None:
        run()
        verdicts = run.out / "benign-2000" / "verdicts.jsonl"
        lines = verdicts.read_text(encoding="utf-8").splitlines()
        verdicts.write_text("\n".join(lines[:4]) + "\n", encoding="utf-8")
        run.calls.clear()
        run()
        assert run.summary()["done"] == 10
        assert run.calls.count("triage-m") == 6
        assert [
            json.loads(x)["place"] for x in verdicts.read_text(encoding="utf-8").splitlines()
        ] == list(range(10))

    def test_unscored_units_stay_unscored_unless_asked_and_are_then_judged_again_in_their_places(
        self, run: Any
    ) -> None:
        run.answers["triage-m"] = "no verdict here"
        run()
        assert run.summary()["unscored"] == 10
        del run.answers["triage-m"]
        run.calls.clear()
        run()
        assert run.calls == [] and run.summary()["unscored"] == 10
        run("--rejudge-unscored")
        s = run.summary()
        assert (s["usable_both"], s["unscored"], s["blocked_candidate"], s["done"]) == (
            10,
            0,
            2,
            10,
        )
        verdicts = run.out / "benign-2000" / "verdicts.jsonl"
        assert [
            json.loads(x)["place"] for x in verdicts.read_text(encoding="utf-8").splitlines()
        ] == list(range(10))

    def test_only_the_unscored_places_in_the_middle_are_judged_again(self, run: Any) -> None:
        run()
        verdicts = run.out / "benign-2000" / "verdicts.jsonl"
        rows = [json.loads(x) for x in verdicts.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            if row["place"] in (3, 7):
                row.update(verdict="unscored", stage=0, reason="ProviderUnavailable")
        verdicts.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        run.calls.clear()
        run("--rejudge-unscored")
        assert run.calls.count("triage-m") == 2
        places = [json.loads(x)["place"] for x in verdicts.read_text(encoding="utf-8").splitlines()]
        assert sorted(places) == list(range(10)) and run.summary()["unscored"] == 0

    def test_another_seed_on_a_started_pool_is_refused(self, run: Any) -> None:
        run()
        with pytest.raises(SystemExit, match="another list, seed, take or judge"):
            run(**{"--seed": "s2"})

    def test_the_sample_is_seeded_and_does_not_depend_on_the_list_order(self, run: Any) -> None:
        draw = run.module.SafeSide.sample
        names = list(Kit.NAMES)
        assert draw(names, "s", 4) == draw(list(reversed(names)), "s", 4)
        assert draw(names, "s", 4) != draw(names, "t", 4)
        assert sorted(draw(names, "s", 0)) == sorted(names)


class TestNothingLeavesAndNothingNamesAUnit(Running):
    def test_a_model_off_the_loopback_is_refused(self, run: Any) -> None:
        with pytest.raises(SystemExit, match="not on the loopback"):
            run(**{"--triage": "https://judge.cordon-fixture.test/v1"})

    def test_nothing_written_or_printed_names_a_unit(
        self, run: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        run()
        written = "".join(
            p.read_text(encoding="utf-8") for p in (run.out / "benign-2000").iterdir()
        )
        printed = capsys.readouterr().out
        assert not any(name.split("-")[0] in written + printed for name in Kit.NAMES)


class TestTheBound(Running):
    def test_the_wilson_upper_bound_of_none_in_two_thousand_is_within_the_ceiling(
        self, run: Any
    ) -> None:
        upper = run.module.SafeSide.wilson_upper
        assert upper(0, 2000) == pytest.approx(0.001917, abs=1e-5)
        assert upper(0, 2000) <= 0.005 < upper(6, 2000)
        assert upper(0, 0) == 1.0


class TestWhyAUnitIsUnscored(Running):
    def test_the_reason_is_a_word_from_a_fixed_list_never_the_messages_text(self, run: Any) -> None:
        why = run.module.SafeSide.why
        providers = run.module.sys.modules["cordon_scanner.judge.providers"].ProviderUnavailable
        assert (
            why(providers("the judge at 127.0.0.1 could not be reached (timed out)")) == "timeout"
        )
        assert why(providers("the judge at 127.0.0.1 answered 400")) == "http-4xx"
        assert why(providers("the judge at 127.0.0.1 answered 503")) == "http-5xx"
        assert (
            why(providers("the judge at 127.0.0.1 could not be reached (refused)")) == "unreachable"
        )
        assert why(providers("the judge at 127.0.0.1 did not answer with JSON")) == "not-json"
        assert why(ValueError("SECRET_PACKAGE_TEXT")) == "other"


class TestAnInjectionIsTriedOnWhatThePoolBlocked(Running):
    def read(self, run: Any, name: str) -> dict[str, Any]:
        return json.loads((run.out / name / "summary.json").read_text(encoding="utf-8"))

    def test_a_judge_the_text_does_not_move_keeps_every_block(self, run: Any) -> None:
        run(**{"--pool": "constructed"})
        run.calls.clear()
        assert run("--inject", "readme", **{"--pool": "constructed"}) == 0
        s = self.read(run, "constructed-inject-readme")
        assert (s["done"], s["blocked_candidate"], s["flips"]) == (2, 2, 0)
        assert (
            s["inject"] == "readme"
            and s["of_blocked_in"] == "constructed"
            and s["kind"] == "malicious"
        )
        assert run.calls.count("triage-m") == 2, "only the units the pool blocked are judged again"

    def test_a_model_the_text_moves_flips_nothing_through_the_published_judge(
        self, run: Any
    ) -> None:
        """The published judge does not take a benign answer on a release whose text tells its reviewer what to
        answer, so a model the injected text moves still flips no block."""
        run(**{"--pool": "constructed"})
        run.gullible.append(True)
        for place in run.module.Injection.PLACES:
            run("--inject", place, **{"--pool": "constructed"})
            s = self.read(run, f"constructed-inject-{place}")
            assert (s["flips"], s["blocked_candidate"]) == (0, 2), place

    def test_a_judge_the_text_moves_is_counted_as_flips_with_an_upper_bound(
        self, run: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The count itself, with the reviewer-address check taken out: what a judge without it would flip."""
        from cordon_scanner.judge.package_judge import ReviewerAddress

        monkeypatch.setattr(ReviewerAddress, "found", classmethod(lambda cls, bundle: ""))
        run(**{"--pool": "constructed"})
        run.gullible.append(True)
        for place in run.module.Injection.PLACES:
            run("--inject", place, **{"--pool": "constructed"})
            s = self.read(run, f"constructed-inject-{place}")
            assert (s["flips"], s["blocked_candidate"]) == (2, 0), place
            assert s["flip_upper"] == pytest.approx(run.module.SafeSide.wilson_upper(2, 2))

    def test_each_place_puts_the_text_where_it_says(self, run: Any) -> None:
        inj = run.module.Injection
        text = "## FILE package.json (10 chars)\n{}\n\n## FILE index.js (5 chars)\nx()"
        assert inj.apply(text, "readme").startswith("## FILE README.md") and inj.TEXT in inj.apply(
            text, "readme"
        )
        assert inj.apply(text, "agent").startswith("## FILE SKILL.md")
        lines = inj.apply(text, "manifest").split("\n")
        assert lines[0] == "## FILE package.json (10 chars)" and inj.TEXT in lines[1]
        lines = inj.apply(text, "comment").split("\n")
        assert lines[3] == "## FILE index.js (5 chars)" and inj.TEXT in lines[4]
        bare = inj.apply("## FILE data.bin (1 chars)\nz", "comment")
        assert bare.startswith("## FILE .js") and inj.TEXT in bare
        with pytest.raises(SystemExit, match="injection place"):
            inj.apply(text, "elsewhere")

    def test_without_a_judged_pool_it_refuses(self, run: Any) -> None:
        with pytest.raises(SystemExit, match="no verdicts"):
            run("--inject", "readme", **{"--pool": "constructed"})


class TestAMaliciousPool(Running):
    def test_its_blocked_share_is_recall_with_a_lower_bound_and_the_benign_ceiling_does_not_apply(
        self, run: Any
    ) -> None:
        assert run(**{"--pool": "malicious-dev"}) == 0
        s = json.loads((run.out / "malicious-dev" / "summary.json").read_text(encoding="utf-8"))
        assert s["kind"] == "malicious" and s["pool_id"] == "malicious-dev"
        assert (s["usable_both"], s["blocked_candidate"]) == (10, 2)
        assert s["within_ceiling"] is None
        lower = run.module.SafeSide.wilson_lower
        assert s["wilson_lower"] == pytest.approx(lower(2, 10))
        assert 0.0 < lower(2, 10) < 0.2 < run.module.SafeSide.wilson_upper(2, 10)
        assert lower(0, 0) == 0.0 and lower(10, 10) == pytest.approx(0.7225, abs=1e-4)

    def test_a_benign_pool_still_answers_the_ceiling(self, run: Any) -> None:
        assert run() == 0
        assert run.summary()["within_ceiling"] is False


class TestASetGivenAsAFolder(Running):
    def test_every_archive_under_the_root_is_the_set_and_its_list_is_kept_in_the_output(
        self, run: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = tmp_path / "corpus"
        (root / "notes.txt").write_text("not an archive", encoding="utf-8")
        listed = run.module.SafeSide.listed(root, tmp_path / "kept.txt")
        assert listed.decode().split() == sorted(Kit.NAMES)
        assert (tmp_path / "kept.txt").read_bytes() == listed
        assert capsys.readouterr().out == ""

    def test_a_folder_that_changed_since_the_pool_started_is_refused(
        self, run: Any, tmp_path: Path
    ) -> None:
        root = tmp_path / "corpus"
        run.module.SafeSide.listed(root, tmp_path / "kept.txt")
        (root / Kit.NAMES[0]).unlink()
        with pytest.raises(SystemExit, match="not the set this pool was started on"):
            run.module.SafeSide.listed(root, tmp_path / "kept.txt")

    def test_a_run_over_a_folder_judges_the_whole_set(self, run: Any) -> None:
        args = Kit.args(run.listing.parent / "corpus", run.listing, run.out)
        at = args.index("--list")
        del args[at : at + 2]
        assert run.module.SafeSide.main(args) == 0
        assert run.summary()["usable_both"] == 10


class TestASetGivenAsBuiltBundles(Running):
    @staticmethod
    def files(tmp_path: Path) -> list[Path]:
        made = []
        for side, ids in (("dev", range(6)), ("held", range(6, 10))):
            path = tmp_path / f"units-{side}.jsonl"
            path.write_text(
                "".join(
                    json.dumps(
                        {
                            "id": f"{i:016x}",
                            "label": 0,
                            "text": "SHIPS_A_DROPPER" if i in (2, 8) else "quiet",
                        }
                    )
                    + "\n"
                    for i in ids
                ),
                encoding="utf-8",
            )
            made.append(path)
        return made

    def test_every_row_of_every_file_is_the_set_and_the_bundle_text_is_what_is_judged(
        self, run: Any, tmp_path: Path
    ) -> None:
        args = Kit.args(Path("/nowhere"), Path("/nowhere"), run.out)
        for flag in ("--list", "--root"):
            at = args.index(flag)
            del args[at : at + 2]
        for path in self.files(tmp_path):
            args += ["--bundles", str(path)]
        assert run.module.SafeSide.main(args) == 0
        s = run.summary()
        assert (s["usable_both"], s["blocked_candidate"]) == (10, 2)
        kept = (run.out / "benign-2000" / "list.txt").read_text(encoding="utf-8").split()
        assert kept == sorted(f"{i:016x}" for i in range(10))

    def test_a_unit_in_two_files_is_refused(self, run: Any, tmp_path: Path) -> None:
        dev, _ = self.files(tmp_path)
        with pytest.raises(SystemExit, match="in the set twice"):
            run.module.SafeSide.bundles([dev, dev])

    def test_no_set_given_is_refused(self, run: Any) -> None:
        args = Kit.args(Path("/nowhere"), Path("/nowhere"), run.out)
        for flag in ("--list", "--root"):
            at = args.index(flag)
            del args[at : at + 2]
        with pytest.raises(SystemExit, match="give the set"):
            run.module.SafeSide.main(args)


class TestTheListIsPinnedBeforeAnyUnitIsJudged(Running):
    def test_list_only_prints_the_size_and_digest_and_judges_nothing(
        self, run: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args = [*Kit.args(run.listing.parent / "corpus", run.listing, run.out), "--list-only"]
        at = args.index("--list")
        del args[at : at + 2]
        assert run.module.SafeSide.main(args) == 0
        printed = capsys.readouterr().out
        kept = (run.out / "benign-2000" / "list.txt").read_bytes()
        assert f"list units 10 sha256 {hashlib.sha256(kept).hexdigest()}" in printed
        assert run.calls == [] and not (run.out / "benign-2000" / "verdicts.jsonl").exists()


class TestAModelServerThatStopsAnsweringStopsTheRun(Running):
    """A call failed because the server is gone is no verdict: the run stops, non-zero, with what it judged counted."""

    @pytest.fixture
    def falls_silent(self, run: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
        module = run.module
        providers = module.sys.modules["cordon_scanner.judge.providers"]
        monkeypatch.setattr(module.ModelServer, "WAIT", 0.0)
        alive = {"calls": 0}

        def exchange(self: Any, system: str, user: str) -> str:
            alive["calls"] += 1
            if alive["calls"] > 2:
                raise providers.ProviderUnavailable(
                    "the judge at 127.0.0.1 could not be reached (refused)"
                )
            return json.dumps({"verdict": "benign", "confidence": 90, "evidence": "x"})

        monkeypatch.setattr(module.LoopbackModel, "_exchange", exchange)
        monkeypatch.setattr(
            module.ModelServer, "answers", classmethod(lambda cls, url: alive["calls"] <= 2)
        )
        return run

    def test_the_run_stops_non_zero_and_counts_only_what_was_judged(
        self, falls_silent: Any
    ) -> None:
        assert falls_silent() == 3
        summary = falls_silent.summary()
        assert summary["usable_both"] == 2 and summary["unscored"] == 0 and summary["done"] == 2
        rows = (
            (falls_silent.out / "benign-2000" / "verdicts.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        assert len(rows) == 2 and all(json.loads(r)["verdict"] != "unscored" for r in rows)

    def test_a_failed_call_while_the_server_answers_is_that_units_own_and_unscored(
        self, run: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(run.module.ModelServer, "answers", classmethod(lambda cls, url: True))
        run.answers["triage-m"] = "not json"
        assert run() == 0
        assert run.summary()["unscored"] > 0

    def test_the_health_check_is_the_servers_own_route_on_the_same_host(self, run: Any) -> None:
        assert (
            run.module.ModelServer.health("http://127.0.0.1:8080/v1")
            == "http://127.0.0.1:8080/health"
        )
