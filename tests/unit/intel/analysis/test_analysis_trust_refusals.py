"""Every refusal the verdict checks make that the signer's vectors do not reach: documents that are not canonical, records
cut or altered field by field, certificates and lists of the wrong shape, rollbacks and equivocation, and a delegate that
overreaches.

The vectors carry real signatures, so a document that must be changed to reach a later check would lose its signature. Those
tests replace the signature check by one that always says yes (`SignaturesPass`): what they then show is that the check
after it refuses, which is the line under test. The tests that go through the real check use the vectors untouched or
alter only a signature."""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import Any

import pytest

from cordon_scanner.intel.analysis import trust as trust_module
from cordon_scanner.intel.analysis.trust import (
    ALGORITHM,
    MAX_TIME,
    P256,
    AnalysisRefused,
    AnalysisTrust,
    Canonical,
    DelegateCertificate,
    EpochCertificate,
    RecordFields,
    Revocations,
    RevocationState,
    RootKey,
    Subject,
)
from support import ROOT as REPO

V: dict[str, Any] = json.loads(
    (
        REPO / "tests" / "unit" / "data" / "analysis_verdicts" / "analysis_trust_vectors.json"
    ).read_text("utf-8")
)
NOW: int = V["now"]
ROOT = RootKey(V["root"]["algorithm"], bytes.fromhex(V["root"]["public_key"]))
VERDICT = json.loads(V["verdicts"]["malicious_two_runs"]["document"])
RECORD = bytes.fromhex(VERDICT["record"])
SUBJECT = V["subject"]


class Kit:
    @staticmethod
    def canon(value: dict[str, Any]) -> str:
        return Canonical.dumps(value).decode("ascii")

    @staticmethod
    def changed(document: str, **changes: Any) -> str:
        value = json.loads(document)
        value.update(changes)
        return Kit.canon(value)

    @staticmethod
    def with_bytes(record: bytes, at: int, value: int) -> bytes:
        made = bytearray(record)
        made[at] = value
        return bytes(made)

    @staticmethod
    def believe(trust: AnalysisTrust, document: str, **override: Any):
        subject = {**SUBJECT, **override}
        return trust.believe(
            document,
            ecosystem=subject["ecosystem"],
            name=subject["name"],
            version=subject["version"],
            sample_sha256=subject["sample_sha256"],
            now=NOW,
        )

    @staticmethod
    def trusting(*lists: str, certificate: str | None = None) -> AnalysisTrust:
        held = RevocationState(ROOT)
        for name in lists:
            held.accept_root(V["lists"][name])
        made = AnalysisTrust(ROOT, held, published_at=NOW)
        made.add_certificate(certificate or V["certificates"]["epoch1"])
        return made


class Fixtures:
    @pytest.fixture
    def signatures_pass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            P256, "verify", staticmethod(lambda algorithm, key, message, signature: True)
        )


class TestCanonicalDocuments(Fixtures):
    def test_a_value_nested_deeper_than_sixteen_levels_is_refused(self) -> None:
        value: Any = 1
        for _ in range(Canonical.MAX_DEPTH + 2):
            value = [value]
        with pytest.raises(AnalysisRefused, match="too deep"):
            Canonical.dumps({"a": value})

    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            ({"a": "é"}, "not ascii"),
            ({"é": 1}, "key"),
            ({"a": 1.5}, "type"),
            ({"a": True}, "type"),
            ({"a": None}, "type"),
            ({1: 1}, "key"),
        ],
    )
    def test_a_value_the_canonical_form_does_not_allow_is_refused_by_kind(
        self, value: dict[Any, Any], reason: str
    ) -> None:
        with pytest.raises(AnalysisRefused, match=reason):
            Canonical.dumps(value)

    def test_text_that_is_not_ascii_or_is_too_large_or_is_not_json_or_not_an_object_is_refused(
        self,
    ) -> None:
        with pytest.raises(AnalysisRefused, match="not ascii"):
            Canonical.loads('{"a":"é"}')
        with pytest.raises(AnalysisRefused, match="size"):
            Canonical.loads(b"{" + b" " * Canonical.MAX_BYTES + b"}")
        with pytest.raises(AnalysisRefused, match="size"):
            Canonical.loads(5)
        with pytest.raises(AnalysisRefused, match="syntax"):
            Canonical.loads(b"{not json")
        with pytest.raises(AnalysisRefused, match="syntax"):
            Canonical.loads(b"[" * 100_000)
        with pytest.raises(AnalysisRefused, match="not an object"):
            Canonical.loads(b"[1]")
        with pytest.raises(AnalysisRefused, match="canonical form"):
            Canonical.loads(b'{"b": 1, "a": 2}')

    @pytest.mark.parametrize(
        ("value", "size"),
        [("abc", None), ("zz", None), (5, None), ("AA", None), ("aabb", 3), ("", 1)],
    )
    def test_hex_that_is_odd_upper_case_not_text_or_the_wrong_length_is_refused(
        self, value: Any, size: int | None
    ) -> None:
        with pytest.raises(AnalysisRefused, match="hex"):
            Canonical.hex_bytes(value, size)

    @pytest.mark.parametrize("value", [True, -1, 2**32, "1", 1.0, None])
    def test_a_number_that_is_not_a_whole_time_in_range_is_refused(self, value: Any) -> None:
        with pytest.raises(AnalysisRefused, match="number"):
            Canonical.whole(value, 0)
        assert Canonical.whole(MAX_TIME, 0) == MAX_TIME


class TestTheSignatureCheck(Fixtures):
    def test_another_algorithm_a_malformed_key_and_a_key_of_another_size_are_each_not_verified(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key = ROOT.public_key
        assert P256.verify("rsa", key, b"m", b"s") is False
        assert P256.verify(ALGORITHM, b"not a key", b"m", b"s") is False
        assert P256.verify(ALGORITHM, key, b"m", b"s") is False
        wide = (type("Curve", (), {"size": 48})(), 0, 0)
        monkeypatch.setattr(trust_module.Ecdsa, "public_key", staticmethod(lambda key: wide))
        assert P256.verify(ALGORITHM, key, b"m", b"s") is False


class TestTheRecord(Fixtures):
    @pytest.mark.parametrize(
        ("record", "now", "reason"),
        [
            (RECORD[:-1], NOW, "record length"),
            ("text", NOW, "record length"),
            (b"XXXX" + RECORD[4:], NOW, "record format"),
            (Kit.with_bytes(RECORD, 4, 9), NOW, "record format"),
            (Kit.with_bytes(RECORD, 400, 1), NOW, "record padding"),
            (RECORD[:24] + RECORD[28:32] + RECORD[28:32] + RECORD[32:], NOW, "record window"),
            (RECORD, 2**32 - 1, "expired"),
            (RECORD, int.from_bytes(RECORD[24:28], "big") - 1_000, "issued in the future"),
            (Kit.with_bytes(RECORD, 5, 9), NOW, "verdict code"),
            (Kit.with_bytes(RECORD, 10, 0), NOW, "run count"),
            (Kit.with_bytes(RECORD, 10, 3), NOW, "run count"),
        ],
    )
    def test_a_record_that_is_cut_altered_expired_or_from_the_future_is_refused_by_name(
        self, record: Any, now: int, reason: str
    ) -> None:
        with pytest.raises(AnalysisRefused, match=reason):
            RecordFields.read(record, now)

    def test_the_record_the_signer_made_reads_back_its_fields(self) -> None:
        fields = RecordFields.read(RECORD, NOW)
        assert fields.run_count == 2 and fields.key_epoch == 1 and len(fields.host_ids) == 2

    def test_a_list_that_names_the_records_epoch_revokes_it_by_epoch(self) -> None:
        fields = RecordFields.read(RECORD, NOW)
        listing = Revocations(1, NOW, (fields.key_epoch,), (), (), (), ())
        assert listing.revokes(fields) == "epoch"


class TestSubjects(Fixtures):
    def test_an_ecosystem_the_schema_does_not_name_or_text_that_is_not_ascii_or_too_long_has_no_digest(
        self,
    ) -> None:
        assert Subject.digest("nonesuch", "a", "1") is None
        assert Subject.digest("npm", "é", "1") is None
        assert Subject.digest("npm", "a", "é") is None
        assert Subject.digest("npm", "a" * 0x10000, "1") is None
        assert Subject.digest("npm", "a", "1" * 0x10000) is None
        assert Subject.digest("PyPI", "a", "1") == Subject.digest("pypi", "a", "1")


class TestTheRootKey(Fixtures):
    @pytest.mark.parametrize(
        "root",
        [
            None,
            [],
            {"signed": []},
            {"signed": {}},
            {"signed": {"analysis_root": "x"}},
            {"signed": {"analysis_root": {"algorithm": "rsa", "public_key": "00"}}},
            {"signed": {"analysis_root": {"algorithm": ALGORITHM, "public_key": "zz"}}},
        ],
    )
    def test_a_feed_root_that_names_no_usable_analysis_root_gives_none(self, root: Any) -> None:
        assert RootKey.from_feed_root(root) is None

    def test_a_pinned_analysis_root_is_read(self) -> None:
        root = {"signed": {"analysis_root": dict(V["root"])}}
        assert RootKey.from_feed_root(root) == ROOT


class TestCertificates(Fixtures):
    EPOCH = json.loads(V["certificates"]["epoch1"])

    @pytest.mark.parametrize(
        "change",
        [
            {"type": "other"},
            {"algorithm": 5},
            {"extra": 1},
            {"not_before": 1_801_184_400, "not_after": 1_793_408_400},
        ],
    )
    def test_an_epoch_certificate_of_the_wrong_fields_or_with_an_empty_window_is_refused(
        self, change: dict[str, Any]
    ) -> None:
        with pytest.raises(AnalysisRefused, match=r"certificate (fields|window)"):
            EpochCertificate.from_document(Kit.canon({**self.EPOCH, **change}))

    def test_an_epoch_of_seven_days_is_read_and_one_second_more_is_refused(self) -> None:
        start = self.EPOCH["not_before"]
        week = 7 * 86_400
        assert EpochCertificate.from_document(Kit.canon({**self.EPOCH, "not_after": start + week}))
        with pytest.raises(AnalysisRefused, match="certificate span"):
            EpochCertificate.from_document(Kit.canon({**self.EPOCH, "not_after": start + week + 1}))

    def test_the_vector_epoch_is_inside_the_cap(self) -> None:
        assert self.EPOCH["not_after"] - self.EPOCH["not_before"] <= EpochCertificate.MAX_SPAN

    def test_a_certificate_with_a_missing_field_is_refused(self) -> None:
        value = {k: v for k, v in self.EPOCH.items() if k != "epoch"}
        with pytest.raises(AnalysisRefused, match="certificate fields"):
            EpochCertificate.from_document(Kit.canon(value))

    def test_the_vector_certificate_verifies_against_the_root(self) -> None:
        assert EpochCertificate.from_document(V["certificates"]["epoch1"]).signed_by(ROOT)

    def test_a_certificate_the_root_did_not_sign_is_refused(self) -> None:
        with pytest.raises(AnalysisRefused, match="certificate signature"):
            Kit.trusting().add_certificate(V["certificates"]["by_stranger"])

    def test_an_epoch_that_already_names_another_key_is_refused(
        self, signatures_pass: None
    ) -> None:
        made = Kit.trusting()
        with pytest.raises(AnalysisRefused, match="already names another key"):
            made.add_certificate(
                Kit.canon({**self.EPOCH, "not_after": self.EPOCH["not_after"] + 1})
            )
        made.add_certificate(V["certificates"]["epoch1"])


class TestDelegateCertificates(Fixtures):
    DELEGATE = json.loads(V["lists"]["delegated_serial3"])["certificate"]

    @pytest.mark.parametrize(
        ("change", "reason"),
        [
            ({"type": "other"}, "delegate fields"),
            ({"extra": 1}, "delegate fields"),
            ({"power": "everything"}, "delegate power"),
            ({"algorithm": 5}, "delegate power"),
        ],
    )
    def test_a_delegate_certificate_of_the_wrong_fields_or_power_is_refused(
        self, change: dict[str, Any], reason: str
    ) -> None:
        with pytest.raises(AnalysisRefused, match=reason):
            DelegateCertificate.from_value({**self.DELEGATE, **change})

    @pytest.mark.parametrize("value", [None, [], "text"])
    def test_a_delegate_certificate_that_is_not_an_object_is_refused(self, value: Any) -> None:
        with pytest.raises(AnalysisRefused, match="delegate fields"):
            DelegateCertificate.from_value(value)

    def test_a_delegate_valid_for_more_than_ninety_days_or_for_no_time_is_refused(self) -> None:
        start = self.DELEGATE["not_before"]
        for window in (
            {"not_after": start + DelegateCertificate.MAX_LIFE + 1},
            {"not_after": start},
        ):
            with pytest.raises(AnalysisRefused, match="delegate window"):
                DelegateCertificate.from_value({**self.DELEGATE, **window})


class TestRootLists(Fixtures):
    LIST = json.loads(V["lists"]["serial2"])

    @pytest.mark.parametrize(
        ("change", "reason"),
        [
            ({"extra": 1}, "list fields"),
            ({"type": "other"}, "list fields"),
            ({"epochs": "7"}, "list entries"),
            ({"images": "x"}, "list entries"),
            ({"epochs": [8, 7]}, "one order"),
            ({"epochs": [7, 7]}, "one order"),
            ({"hosts": "x"}, "list entries"),
            ({"hosts": [1]}, "host entry"),
            ({"hosts": [{"from": 1, "host": "07" * 16}]}, "host entry"),
            ({"hosts": [{"from": 9, "host": "07" * 16, "to": 9}]}, "host window"),
            ({"hosts": [{"from": 1, "host": "07" * 15, "to": 9}]}, "hex length"),
            (
                {
                    "hosts": [
                        {"from": 1, "host": "08" * 16, "to": 9},
                        {"from": 1, "host": "07" * 16, "to": 9},
                    ]
                },
                "one order",
            ),
            (
                {
                    "hosts": [{"from": 1, "host": "07" * 16, "to": 9}],
                    "rescinded": [{"from": 1, "host": "07" * 16, "to": 9}],
                },
                "both revoked and rescinded",
            ),
            ({"serial": 0}, "number"),
        ],
    )
    def test_a_root_list_of_the_wrong_shape_is_refused_before_its_signature_is_looked_at(
        self, change: dict[str, Any], reason: str
    ) -> None:
        with pytest.raises(AnalysisRefused, match=reason):
            Revocations.from_root_document(Kit.canon({**self.LIST, **change}), ROOT)

    def test_a_signature_that_is_not_the_roots_is_refused_by_name(self) -> None:
        with pytest.raises(AnalysisRefused, match="list signature"):
            Revocations.from_root_document(Kit.canon({**self.LIST, "signature": "00"}), ROOT)


class TestDelegatedLists(Fixtures):
    LIST = json.loads(V["lists"]["delegated_serial3"])

    @pytest.mark.parametrize("change", [{"extra": 1}, {"type": "other"}])
    def test_a_delegated_list_of_the_wrong_fields_is_refused(self, change: dict[str, Any]) -> None:
        with pytest.raises(AnalysisRefused, match="delegated list fields"):
            Revocations.from_delegated_document(Kit.canon({**self.LIST, **change}), ROOT)

    def test_a_delegate_certificate_the_root_did_not_sign_is_refused(self) -> None:
        certificate = {**self.LIST["certificate"], "signature": "00"}
        with pytest.raises(AnalysisRefused, match="delegate certificate signature"):
            Revocations.from_delegated_document(
                Kit.canon({**self.LIST, "certificate": certificate}), ROOT
            )

    def test_a_list_signature_that_is_not_the_delegates_is_refused(self) -> None:
        with pytest.raises(AnalysisRefused, match="delegated list signature"):
            Revocations.from_delegated_document(Kit.canon({**self.LIST, "signature": "00"}), ROOT)

    def test_a_list_issued_outside_the_delegates_certificate_is_not_in_force(
        self, signatures_pass: None
    ) -> None:
        certificate = self.LIST["certificate"]
        late = {**self.LIST, "issued_at": certificate["not_after"] + 1}
        with pytest.raises(AnalysisRefused, match="not in force"):
            Revocations.from_delegated_document(Kit.canon(late), ROOT)


class TestTheListsASiteHolds(Fixtures):
    @staticmethod
    def state(*lists: str) -> RevocationState:
        held = RevocationState(ROOT)
        for name in lists:
            held.accept_root(V["lists"][name])
        return held

    def test_the_same_serial_with_other_content_is_refused_even_when_the_floor_is_forgotten(
        self, signatures_pass: None
    ) -> None:
        held = self.state("serial2")
        held.floor = (0, "")
        other = {**json.loads(V["lists"]["serial2"]), "images": []}
        with pytest.raises(AnalysisRefused, match="one serial, two contents"):
            held.accept_root(Kit.canon(other))

    def test_an_older_serial_is_a_rollback_even_when_the_floor_is_forgotten(self) -> None:
        held = self.state("serial2")
        held.floor = (0, "")
        with pytest.raises(AnalysisRefused, match="rollback"):
            held.accept_root(V["lists"]["serial1"])

    def test_the_same_list_again_is_accepted_and_changes_nothing(self) -> None:
        held = self.state("serial2")
        held.floor = (0, "")
        held.accept_root(V["lists"]["serial2"])
        assert held.floor[0] == 2

    def test_a_newer_list_may_not_rescind_an_entry_the_root_itself_added(
        self, signatures_pass: None
    ) -> None:
        held = self.state("serial1")
        newer = json.loads(V["lists"]["serial2"])
        newer["serial"] = 5
        newer["rescinded"] = [dict(newer["hosts"][0])]
        newer["hosts"] = []
        with pytest.raises(AnalysisRefused, match="only an entry the delegate alone added"):
            held.accept_root(Kit.canon(newer))

    def test_a_newer_list_that_drops_an_earlier_revocation_is_refused(
        self, signatures_pass: None
    ) -> None:
        held = self.state("serial1")
        newer = json.loads(V["lists"]["serial2"])
        newer["serial"] = 5
        newer["images"] = []
        with pytest.raises(AnalysisRefused, match="an earlier revocation is gone"):
            held.accept_root(Kit.canon(newer))

    def test_a_delegated_list_needs_a_root_list_under_it(self) -> None:
        with pytest.raises(AnalysisRefused, match="needs a root list under it"):
            RevocationState(ROOT).accept_delegated(V["lists"]["delegated_serial3"])

    def test_a_delegate_the_root_list_withdrew_is_refused(self) -> None:
        held = self.state("serial2")
        digest = Revocations.from_delegated_document(V["lists"]["delegated_serial3"], ROOT).delegate
        held.root_list = dataclasses.replace(held.root_list, delegates=(digest,))  # type: ignore[type-var]
        with pytest.raises(AnalysisRefused, match="delegate withdrawn"):
            held.accept_delegated(V["lists"]["delegated_serial3"])

    def test_a_delegated_list_no_newer_than_the_one_under_it_is_a_rollback(
        self, signatures_pass: None
    ) -> None:
        held = self.state("serial2")
        old = {**json.loads(V["lists"]["delegated_serial3"]), "serial": 2}
        with pytest.raises(AnalysisRefused, match="rollback"):
            held.accept_delegated(Kit.canon(old))

    def test_a_delegated_list_that_changes_more_than_host_entries_is_refused(
        self, signatures_pass: None
    ) -> None:
        held = self.state("serial2")
        wider = {**json.loads(V["lists"]["delegated_serial3"]), "images": []}
        with pytest.raises(AnalysisRefused, match="may only add host entries"):
            held.accept_delegated(Kit.canon(wider))

    def test_no_root_list_is_not_fresh_and_an_old_one_is_too_old(self) -> None:
        with pytest.raises(AnalysisRefused, match="no revocation list"):
            RevocationState(ROOT).require_fresh(NOW)
        held = self.state("serial1")
        with pytest.raises(AnalysisRefused, match="too old"):
            held.require_fresh(held.root_list.issued_at + RevocationState.MAX_LIST_AGE + 1)  # type: ignore[union-attr]


class TestTheEnvelope(Fixtures):
    @pytest.mark.parametrize(
        ("document", "reason"),
        [
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], extra=1),
                "envelope fields",
            ),
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], type="other"),
                "envelope fields",
            ),
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], signature=""),
                "signature length",
            ),
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], signature="00" * 513),
                "signature length",
            ),
            (Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], log_index=-1), "number"),
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], epoch=2),
                "different epochs",
            ),
            (
                Kit.changed(V["verdicts"]["malicious_two_runs"]["document"], record="00"),
                "hex length",
            ),
        ],
    )
    def test_an_envelope_that_is_not_the_one_shape_is_refused_by_name(
        self, document: str, reason: str
    ) -> None:
        with pytest.raises(AnalysisRefused, match=reason):
            Kit.believe(Kit.trusting("serial2"), document)

    def test_a_certificate_whose_window_does_not_hold_the_records_issue_time_is_refused(
        self, signatures_pass: None
    ) -> None:
        later = {
            **json.loads(V["certificates"]["epoch1"]),
            "not_before": NOW + 10_000,
            "not_after": NOW + 20_000,
        }
        made = Kit.trusting("serial2", certificate=Kit.canon(later))
        with pytest.raises(AnalysisRefused, match="outside the epoch's window"):
            Kit.believe(made, V["verdicts"]["malicious_two_runs"]["document"])

    def test_a_record_for_another_ecosystem_with_the_right_subject_is_refused(
        self, signatures_pass: None
    ) -> None:
        document = Kit.changed(
            V["verdicts"]["malicious_two_runs"]["document"],
            record=Kit.with_bytes(RECORD, 7, 2).hex(),
        )
        with pytest.raises(AnalysisRefused, match="another ecosystem"):
            Kit.believe(Kit.trusting("serial2"), document)

    @pytest.mark.parametrize("label", ["zz", "not hex", "1"])
    def test_a_sample_label_that_is_not_hex_is_refused_by_name(
        self, label: str, signatures_pass: None
    ) -> None:
        with pytest.raises(AnalysisRefused, match="sample hash label"):
            Kit.believe(
                Kit.trusting("serial2"),
                V["verdicts"]["malicious_two_runs"]["document"],
                sample_sha256=label,
            )

    def test_a_verdict_whose_epoch_is_revoked_by_the_list_is_refused_by_epoch(
        self, signatures_pass: None
    ) -> None:
        held = RevocationState(ROOT)
        held.root_list = held.current = Revocations(1, NOW, (1,), (), (), (), ())
        made = AnalysisTrust(ROOT, held, published_at=NOW)
        made.add_certificate(V["certificates"]["epoch1"])
        with pytest.raises(AnalysisRefused, match="revoked by epoch"):
            Kit.believe(made, V["verdicts"]["malicious_two_runs"]["document"])

    def test_a_good_verdict_is_still_believed_through_the_real_checks(self) -> None:
        believed = Kit.believe(
            Kit.trusting("serial1", "serial2"), V["verdicts"]["malicious_two_runs"]["document"]
        )
        assert (believed.verdict, believed.run_count) == ("malicious", 2)
        assert (
            Canonical.loads(copy.copy(V["verdicts"]["malicious_two_runs"]["document"]))["epoch"]
            == 1
        )
