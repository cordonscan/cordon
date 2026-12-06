"""The scanner believes a sandbox verdict only when every check holds, against vectors the signer's own code made.

Each refusal is its own case: a tampered or foreign signature, an epoch the root never certified, an expired record, a
record about another package, version or artifact, and a record a revocation list (the root's, or the delegate's
additions) retracts by host, image or epoch. Lists never go back, never equivocate, never drop an entry, are never
stale, and a delegate can only add hosts.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.intel.analysis.trust import (
    AnalysisRefused,
    AnalysisTrust,
    Canonical,
    RevocationState,
    RootKey,
    Subject,
)
from support import ROOT as REPO

FILE = REPO / "tests" / "unit" / "data" / "analysis_verdicts" / "analysis_trust_vectors.json"
V: dict[str, Any] = json.loads(FILE.read_text(encoding="utf-8"))
NOW: int = V["now"]
ROOT = RootKey(V["root"]["algorithm"], bytes.fromhex(V["root"]["public_key"]))


class Kit:
    @staticmethod
    def state(*lists: str) -> RevocationState:
        held = RevocationState(ROOT)
        for name in lists:
            document = V["lists"][name]
            if name.startswith("delegated"):
                held.accept_delegated(document)
            else:
                held.accept_root(document)
        return held

    @staticmethod
    def trust(*lists: str, published_at: int = NOW) -> AnalysisTrust:
        made = AnalysisTrust(ROOT, Kit.state(*lists), published_at=published_at)
        made.add_certificate(V["certificates"]["epoch1"])
        return made

    @staticmethod
    def believe(made: AnalysisTrust, case: str, **override: Any):
        subject = {**V["subject"], **override}
        if case == "suspicious_pypi":
            subject = {
                "ecosystem": "pypi",
                "name": "requestz",
                "version": "2.0",
                "sample_sha256": "11" * 32,
            }
        if case == "suspicious_npm":
            subject = {**V["subject"], "name": "odd-thing"}
        return made.believe(
            V["verdicts"][case]["document"],
            ecosystem=subject["ecosystem"],
            name=subject["name"],
            version=subject["version"],
            sample_sha256=subject["sample_sha256"],
            now=NOW,
        )


class TestEveryVector:
    @pytest.mark.parametrize("case", sorted(V["verdicts"]))
    def test_believed_or_refused_as_the_signer_says(self, case: str) -> None:
        expect = V["verdicts"][case]
        made = Kit.trust("serial1", "serial2", "delegated_serial3")
        if expect["believed"]:
            assert Kit.believe(made, case).verdict == expect["expect"]
        else:
            with pytest.raises(AnalysisRefused, match=expect["expect"]):
                Kit.believe(made, case)


class TestBinding:
    def test_another_version_is_refused(self) -> None:
        with pytest.raises(AnalysisRefused, match="another package or version"):
            Kit.believe(Kit.trust("serial1"), "malicious_two_runs", version="1.0.1")

    def test_another_name_or_ecosystem_is_refused(self) -> None:
        with pytest.raises(AnalysisRefused):
            Kit.believe(Kit.trust("serial1"), "malicious_two_runs", name="Evil-Thing")
        with pytest.raises(AnalysisRefused):
            Kit.believe(Kit.trust("serial1"), "malicious_two_runs", ecosystem="pypi")

    def test_another_artifact_is_refused_and_an_unknown_hash_binds_by_subject(self) -> None:
        with pytest.raises(AnalysisRefused, match="another artifact"):
            Kit.believe(Kit.trust("serial1"), "malicious_two_runs", sample_sha256="22" * 32)
        assert (
            Kit.believe(Kit.trust("serial1"), "malicious_two_runs", sample_sha256=None).verdict
            == "malicious"
        )

    def test_the_subject_digest_is_the_schemas(self) -> None:
        body = (
            bytes([1]) + (10).to_bytes(2, "big") + b"evil-thing" + (5).to_bytes(2, "big") + b"1.0.0"
        )
        assert (
            Subject.digest("npm", "evil-thing", "1.0.0")
            == hashlib.sha256(b"cordon-verdict/subject/v1\x00" + body).digest()
        )
        assert Subject.digest("PyPI", "x", "1") == Subject.digest("pypi", "x", "1")
        assert Subject.digest("npm", "naïve", "1") is None


class TestCertificatesAndRoot:
    def test_a_certificate_the_root_did_not_sign_is_refused(self) -> None:
        made = Kit.trust("serial1")
        with pytest.raises(AnalysisRefused, match="certificate signature"):
            made.add_certificate(V["certificates"]["by_stranger"])

    def test_no_analysis_root_in_the_feed_root_believes_nothing(self) -> None:
        assert RootKey.from_feed_root({"signed": {}}) is None
        assert (
            RootKey.from_feed_root(
                {"signed": {"analysis_root": {"algorithm": "ed25519", "public_key": "00"}}}
            )
            is None
        )
        pinned = {"signed": {"analysis_root": dict(V["root"])}}
        assert RootKey.from_feed_root(pinned) == ROOT


class TestRevocationLists:
    def test_without_a_list_nothing_is_believed(self) -> None:
        made = AnalysisTrust(ROOT, RevocationState(ROOT), published_at=NOW)
        made.add_certificate(V["certificates"]["epoch1"])
        with pytest.raises(AnalysisRefused, match="no revocation list"):
            Kit.believe(made, "malicious_two_runs")

    def test_a_stale_root_list_believes_nothing(self) -> None:
        with pytest.raises(AnalysisRefused, match="too old"):
            Kit.believe(Kit.trust("serial2_seven_hours_old"), "malicious_two_runs")

    def test_rollback_equivocation_and_a_dropped_entry_are_refused(self) -> None:
        held = Kit.state("serial1", "serial2")
        with pytest.raises(AnalysisRefused, match="rollback"):
            held.accept_root(V["lists"]["serial1"])
        with pytest.raises(AnalysisRefused, match="two contents"):
            Kit.state("serial1").accept_root(V["lists"]["serial1_other_content"])
        with pytest.raises(AnalysisRefused, match="gone"):
            held.accept_root(V["lists"]["serial3_drops_a_host"])

    def test_a_floor_survives_a_restart(self) -> None:
        held = Kit.state("serial1", "serial2")
        restarted = RevocationState(ROOT, floor=held.floor)
        with pytest.raises(AnalysisRefused, match="rollback"):
            restarted.accept_root(V["lists"]["serial1"])

    def test_a_delegate_may_only_add_hosts_and_needs_a_root_list(self) -> None:
        with pytest.raises(AnalysisRefused, match="root list under it"):
            Kit.state().accept_delegated(V["lists"]["delegated_serial3"])
        with pytest.raises(AnalysisRefused, match="only add host"):
            Kit.state("serial1", "serial2").accept_delegated(V["lists"]["delegated_overreach"])

    def test_a_tampered_list_is_refused(self) -> None:
        value = Canonical.loads(V["lists"]["serial1"])
        value["epochs"] = []
        with pytest.raises(AnalysisRefused, match="list signature"):
            Kit.state().accept_root(Canonical.dumps(value))


class TestCanonical:
    @pytest.mark.parametrize(
        "raw",
        [
            b'{"a":1,"a":2}',
            b'{"a": 1}',
            b'{"a":1.0}',
            b'{"a":true}',
            b'{"a":null}',
            b"[1]",
            b'{"a":01}',
        ],
    )
    def test_anything_but_the_one_form_is_refused(self, raw: bytes) -> None:
        with pytest.raises(AnalysisRefused):
            Canonical.loads(raw)
