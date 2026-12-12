"""Whether a sandbox verdict from the feed may be believed: the checks a scanner makes before any of it is used.

The isolated analysis service signs each verdict as a fixed 512-byte record with a key epoch that an offline root
certified. The feed carries the signed verdict beside labels (ecosystem, name, version, sample sha256) the backend wrote
from its job ledger; the labels are not trusted. A verdict is used only when every one of these holds:

* the analysis root is pinned in the feed's own root (`signed.analysis_root`), so it rotates with the root;
* the epoch certificate is signed by that root, and the record was issued inside the epoch's window;
* the record's signature verifies under the epoch's key, over the purpose-prefixed digest of the record;
* the record's outline holds (length, magic, version, zero padding, a window of at most 90 days) and it has not expired;
* the subject digest the scanner computes from the dependency's ecosystem, canonical name and version equals the
  record's, and the sample sha256 equals the record's where the scan knows the artifact's hash;
* no revocation list the scanner holds names the record's epoch, image, or a host it ran on in a window covering its
  issue time; the newest root list is no older than `MAX_LIST_AGE` when the feed was published; a list never goes
  back (lower serial), never equivocates (one serial, two contents) and never drops what an earlier list revoked.

Lists come from the root or from the one online delegate the root certified, whose only power is adding host entries.
Everything here is standard library and pure: it reads bytes and returns answers; storage is `FeedStore`'s.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from cordon_scanner.foundation.signatures.ecdsa import Ecdsa

HOUR: Final = 3_600
MAX_TIME: Final = 2**32 - 1
ALGORITHM: Final = "ecdsa_p256_sha256"
_HEX: Final = re.compile(r"[0-9a-f]*")


class AnalysisRefused(ValueError):
    """A verdict, certificate or list that is not believed. The message is a short reason, never the input."""


class Canonical:
    """The one canonical JSON the signed documents use: sorted keys, no spaces, ASCII, integers/strings/lists/objects
    only. A document is accepted only if re-encoding what was parsed gives back the same bytes."""

    MAX_BYTES: ClassVar[int] = 1 << 20
    MAX_DEPTH: ClassVar[int] = 16

    @classmethod
    def dumps(cls, value: object) -> bytes:
        cls._need(value, 0)
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")

    @classmethod
    def _need(cls, value: object, depth: int) -> None:
        if depth > cls.MAX_DEPTH:
            raise AnalysisRefused("not canonical: too deep")
        if isinstance(value, bool) or not isinstance(value, (dict, list, int, str)):
            raise AnalysisRefused("not canonical: type")
        if isinstance(value, str) and not value.isascii():
            raise AnalysisRefused("not canonical: not ascii")
        if isinstance(value, list):
            for item in value:
                cls._need(item, depth + 1)
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str) or not key.isascii():
                    raise AnalysisRefused("not canonical: key")
                cls._need(item, depth + 1)

    @classmethod
    def loads(cls, data: object) -> dict[str, Any]:
        if isinstance(data, str):
            if not data.isascii():
                raise AnalysisRefused("not canonical: not ascii")
            data = data.encode("ascii")
        if not isinstance(data, bytes) or len(data) > cls.MAX_BYTES:
            raise AnalysisRefused("not canonical: size")
        try:
            value = json.loads(data.decode("ascii"))
        except (ValueError, RecursionError):
            raise AnalysisRefused("not canonical: syntax") from None
        if not isinstance(value, dict):
            raise AnalysisRefused("not canonical: not an object")
        if cls.dumps(value) != data:
            raise AnalysisRefused("not canonical: not the canonical form")
        return value

    @staticmethod
    def hex_bytes(value: object, size: int | None = None) -> bytes:
        if not isinstance(value, str) or not _HEX.fullmatch(value) or len(value) % 2:
            raise AnalysisRefused("hex")
        raw = bytes.fromhex(value)
        if size is not None and len(raw) != size:
            raise AnalysisRefused("hex length")
        return raw

    @staticmethod
    def whole(value: object, low: int) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= MAX_TIME:
            raise AnalysisRefused("number")
        return value


class P256:
    """`ecdsa_p256_sha256`: a P-256 key (DER SubjectPublicKeyInfo) signing SHA-256 of a purpose prefix and a body."""

    @staticmethod
    def verify(algorithm: object, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if algorithm != ALGORITHM:
            return False
        try:
            key = Ecdsa.public_key(public_key)
        except Exception:  # noqa: BLE001 - any malformed key is one answer: not verified
            return False
        if key[0].size != 32:
            return False
        return Ecdsa.verify(key, message, signature, "sha256")


# -- the record ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordFields:
    verdict: int
    run_count: int
    ecosystem: int
    key_epoch: int
    issued_at: int
    expires_at: int
    sample_sha256: bytes
    subject_digest: bytes
    host_ids: tuple[bytes, ...]
    image_digests: tuple[bytes, ...]
    evidence: int

    SIZE: ClassVar[int] = 512
    MAGIC: ClassVar[bytes] = b"CVR3"
    VERSION: ClassVar[int] = 3
    PADDING_FROM: ClassVar[int] = 288
    MAX_WINDOW: ClassVar[int] = 90 * 86_400
    MAX_FUTURE_SKEW: ClassVar[int] = 300
    RUN_AT: ClassVar[tuple[int, int]] = (96, 160)

    @staticmethod
    def number(record: bytes, at: int) -> int:
        return int.from_bytes(record[at : at + 4], "big")

    @classmethod
    def read(cls, record: bytes, now: int) -> RecordFields:
        """The outline and time first (the signer's structural check), then the fields a scanner binds to."""
        if not isinstance(record, bytes) or len(record) != cls.SIZE:
            raise AnalysisRefused("record length")
        if record[:4] != cls.MAGIC or record[4] != cls.VERSION:
            raise AnalysisRefused("record format")
        if any(record[cls.PADDING_FROM :]):
            raise AnalysisRefused("record padding")
        issued, expires = cls.number(record, 24), cls.number(record, 28)
        if not issued < expires <= issued + cls.MAX_WINDOW:
            raise AnalysisRefused("record window")
        if now >= expires:
            raise AnalysisRefused("expired")
        if issued > now + cls.MAX_FUTURE_SKEW:
            raise AnalysisRefused("issued in the future")
        if record[5] not in (1, 2, 3):
            raise AnalysisRefused("verdict code")
        count = record[10]
        if count not in (1, 2):
            raise AnalysisRefused("run count")
        runs = [record[start : start + 64] for start in cls.RUN_AT[:count]]
        return cls(
            verdict=record[5],
            run_count=count,
            ecosystem=record[7],
            key_epoch=cls.number(record, 20),
            issued_at=issued,
            expires_at=expires,
            sample_sha256=record[32:64],
            subject_digest=record[64:96],
            host_ids=tuple(run[16:32] for run in runs),
            image_digests=tuple(run[32:64] for run in runs),
            evidence=cls.number(record, 224),
        )


class Subject:
    """The subject digest: SHA-256 over a purpose prefix, the ecosystem code and the length-prefixed name and version.
    The codes are the verdict schema's and only ever appended to."""

    PREFIX: ClassVar[bytes] = b"cordon-verdict/subject/v1\x00"
    ECOSYSTEM: ClassVar[dict[str, int]] = {
        "npm": 1, "pypi": 2, "mcp": 3, "skill": 4, "github_actions": 5, "vscode": 6, "rubygems": 7, "nuget": 8,
        "cargo": 9, "go": 10, "maven": 11, "composer": 12, "gradle": 13, "pub": 14, "hex": 15, "cocoapods": 16,
        "conda": 17, "cran": 18, "hackage": 19, "julia": 20, "opam": 21, "conan": 22, "vcpkg": 23, "ansible": 24,
        "terraform": 25, "helm": 26, "bazel": 27, "homebrew": 28, "image": 29,
    }  # fmt: skip
    #: The scanner's ecosystem names that the schema spells differently.
    ALIASES: ClassVar[dict[str, str]] = {
        "PyPI": "pypi", "crates.io": "cargo", "Go": "go", "Maven": "maven", "Packagist": "composer",
        "RubyGems": "rubygems", "NuGet": "nuget", "Pub": "pub", "Hex": "hex", "CRAN": "cran", "gomod": "go",
        "actions": "github_actions",
    }  # fmt: skip

    @classmethod
    def code(cls, ecosystem: str) -> int | None:
        return cls.ECOSYSTEM.get(cls.ALIASES.get(ecosystem, ecosystem.lower()))

    @classmethod
    def digest(cls, ecosystem: str, name: str, version: str) -> bytes | None:
        code = cls.code(ecosystem)
        if code is None or not name.isascii() or not version.isascii():
            return None
        raw_name, raw_version = name.encode("ascii"), version.encode("ascii")
        if len(raw_name) > 0xFFFF or len(raw_version) > 0xFFFF:
            return None
        body = bytes([code]) + len(raw_name).to_bytes(2, "big") + raw_name
        body += len(raw_version).to_bytes(2, "big") + raw_version
        return hashlib.sha256(cls.PREFIX + body).digest()


# -- certificates -----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class EpochCertificate:
    key_epoch: int
    algorithm: str
    public_key: bytes
    not_before: int
    not_after: int
    signature: bytes

    DOMAIN: ClassVar[bytes] = b"cordon-analysis/epoch/v1\x00"
    TYPE: ClassVar[str] = "cordon-analysis/epoch/v1"
    #: The longest an epoch key may live: seven days. A certificate with a longer window is refused when it is read.
    MAX_SPAN: ClassVar[int] = 7 * 86_400
    KEYS: ClassVar[frozenset[str]] = frozenset(
        {"algorithm", "epoch", "not_after", "not_before", "public_key", "signature", "type"}
    )

    def canonical(self) -> bytes:
        return Canonical.dumps(
            {
                "algorithm": self.algorithm,
                "epoch": self.key_epoch,
                "not_after": self.not_after,
                "not_before": self.not_before,
                "public_key": self.public_key.hex(),
                "type": self.TYPE,
            }
        )

    @classmethod
    def from_document(cls, data: object) -> EpochCertificate:
        value = Canonical.loads(data)
        if (
            set(value) != cls.KEYS
            or value["type"] != cls.TYPE
            or not isinstance(value["algorithm"], str)
        ):
            raise AnalysisRefused("certificate fields")
        made = cls(
            Canonical.whole(value["epoch"], 1),
            value["algorithm"],
            Canonical.hex_bytes(value["public_key"]),
            Canonical.whole(value["not_before"], 0),
            Canonical.whole(value["not_after"], 0),
            Canonical.hex_bytes(value["signature"]),
        )
        if made.not_before >= made.not_after:
            raise AnalysisRefused("certificate window")
        if made.not_after - made.not_before > cls.MAX_SPAN:
            raise AnalysisRefused("certificate span")
        return made

    def signed_by(self, root: RootKey) -> bool:
        return P256.verify(
            root.algorithm, root.public_key, self.DOMAIN + self.canonical(), self.signature
        )


@dataclass(frozen=True)
class DelegateCertificate:
    algorithm: str
    public_key: bytes
    not_before: int
    not_after: int
    signature: bytes

    DOMAIN: ClassVar[bytes] = b"cordon-analysis/delegate/v1\x00"
    TYPE: ClassVar[str] = "cordon-analysis/delegate/v1"
    POWER: ClassVar[str] = "add-host-entries"
    MAX_LIFE: ClassVar[int] = 90 * 86_400
    KEYS: ClassVar[frozenset[str]] = frozenset(
        {"algorithm", "not_after", "not_before", "power", "public_key", "signature", "type"}
    )

    def canonical(self) -> bytes:
        return Canonical.dumps(
            {
                "algorithm": self.algorithm,
                "not_after": self.not_after,
                "not_before": self.not_before,
                "power": self.POWER,
                "public_key": self.public_key.hex(),
                "type": self.TYPE,
            }
        )

    def digest(self) -> bytes:
        return hashlib.sha256(self.DOMAIN + self.canonical()).digest()

    @classmethod
    def from_value(cls, value: object) -> DelegateCertificate:
        if not isinstance(value, dict) or set(value) != cls.KEYS or value["type"] != cls.TYPE:
            raise AnalysisRefused("delegate fields")
        if value["power"] != cls.POWER or not isinstance(value["algorithm"], str):
            raise AnalysisRefused("delegate power")
        made = cls(
            value["algorithm"],
            Canonical.hex_bytes(value["public_key"]),
            Canonical.whole(value["not_before"], 0),
            Canonical.whole(value["not_after"], 0),
            Canonical.hex_bytes(value["signature"]),
        )
        if (
            not 0 <= made.not_before < made.not_after
            or made.not_after - made.not_before > cls.MAX_LIFE
        ):
            raise AnalysisRefused("delegate window")
        return made

    def signed_by(self, root: RootKey) -> bool:
        return P256.verify(
            root.algorithm, root.public_key, self.DOMAIN + self.canonical(), self.signature
        )


@dataclass(frozen=True)
class RootKey:
    algorithm: str
    public_key: bytes

    @classmethod
    def from_feed_root(cls, root: object) -> RootKey | None:
        """The analysis root pinned in the feed's root (`signed.analysis_root`); None when the root names none, and then
        no sandbox verdict is believed."""
        signed = root.get("signed") if isinstance(root, dict) else None
        entry = signed.get("analysis_root") if isinstance(signed, dict) else None
        if not isinstance(entry, dict) or entry.get("algorithm") != ALGORITHM:
            return None
        try:
            return cls(ALGORITHM, Canonical.hex_bytes(entry.get("public_key")))
        except AnalysisRefused:
            return None


# -- revocation lists -------------------------------------------------------------------------------------------


Host = tuple[bytes, int, int]


@dataclass(frozen=True)
class Revocations:
    serial: int
    issued_at: int
    epochs: tuple[int, ...]
    hosts: tuple[Host, ...]
    images: tuple[bytes, ...]
    delegates: tuple[bytes, ...]
    rescinded: tuple[Host, ...]
    #: The certificate digest of the delegate that signed it; empty for a root list.
    delegate: bytes = b""

    ROOT_DOMAIN: ClassVar[bytes] = b"cordon-analysis/revocations/v2\x00"
    ROOT_TYPE: ClassVar[str] = "cordon-analysis/revocations/v2"
    DELEGATED_DOMAIN: ClassVar[bytes] = b"cordon-analysis/revocations-delegated/v1\x00"
    DELEGATED_TYPE: ClassVar[str] = "cordon-analysis/revocations-delegated/v1"
    BODY: ClassVar[frozenset[str]] = frozenset(
        {"delegates", "epochs", "hosts", "images", "issued_at", "rescinded", "serial", "type"}
    )

    def body(self) -> dict[str, Any]:
        def hosts(items: tuple[Host, ...]) -> list[dict[str, Any]]:
            return [{"from": s, "host": h.hex(), "to": e} for h, s, e in items]

        return {
            "delegates": [d.hex() for d in self.delegates],
            "epochs": list(self.epochs),
            "hosts": hosts(self.hosts),
            "images": [i.hex() for i in self.images],
            "issued_at": self.issued_at,
            "rescinded": hosts(self.rescinded),
            "serial": self.serial,
            "type": self.ROOT_TYPE,
        }

    def content(self) -> bytes:
        return Canonical.dumps(self.body())

    @staticmethod
    def _hosts(value: object) -> tuple[Host, ...]:
        if not isinstance(value, list):
            raise AnalysisRefused("list entries")
        out = []
        for item in value:
            if not isinstance(item, dict) or set(item) != {"from", "host", "to"}:
                raise AnalysisRefused("host entry")
            start, end = Canonical.whole(item["from"], 0), Canonical.whole(item["to"], 0)
            if start >= end:
                raise AnalysisRefused("host window")
            out.append((Canonical.hex_bytes(item["host"], 16), start, end))
        if out != sorted(set(out)):
            raise AnalysisRefused("list not in its one order")
        return tuple(out)

    @classmethod
    def _parts(cls, value: dict[str, Any]) -> dict[str, Any]:
        for name in ("epochs", "images", "delegates"):
            if not isinstance(value[name], list):
                raise AnalysisRefused("list entries")
        epochs = tuple(Canonical.whole(e, 1) for e in value["epochs"])
        images = tuple(Canonical.hex_bytes(i, 32) for i in value["images"])
        delegates = tuple(Canonical.hex_bytes(d, 32) for d in value["delegates"])
        ordered: tuple[tuple[Any, ...], ...] = (epochs, images, delegates)
        for items in ordered:
            if list(items) != sorted(set(items)):
                raise AnalysisRefused("list not in its one order")
        hosts, rescinded = cls._hosts(value["hosts"]), cls._hosts(value["rescinded"])
        if set(hosts) & set(rescinded):
            raise AnalysisRefused("an entry both revoked and rescinded")
        return {
            "serial": Canonical.whole(value["serial"], 1),
            "issued_at": Canonical.whole(value["issued_at"], 0),
            "epochs": epochs,
            "hosts": hosts,
            "images": images,
            "delegates": delegates,
            "rescinded": rescinded,
        }

    @classmethod
    def from_root_document(cls, data: object, root: RootKey) -> Revocations:
        value = Canonical.loads(data)
        if set(value) != cls.BODY | {"signature"} or value["type"] != cls.ROOT_TYPE:
            raise AnalysisRefused("list fields")
        listing = cls(**cls._parts(value))
        signature = Canonical.hex_bytes(value["signature"])
        if not P256.verify(
            root.algorithm, root.public_key, cls.ROOT_DOMAIN + listing.content(), signature
        ):
            raise AnalysisRefused("list signature")
        return listing

    @classmethod
    def from_delegated_document(cls, data: object, root: RootKey) -> Revocations:
        value = Canonical.loads(data)
        if (
            set(value) != cls.BODY | {"certificate", "signature"}
            or value["type"] != cls.DELEGATED_TYPE
        ):
            raise AnalysisRefused("delegated list fields")
        certificate = DelegateCertificate.from_value(value["certificate"])
        if not certificate.signed_by(root):
            raise AnalysisRefused("delegate certificate signature")
        listing = cls(**cls._parts(value), delegate=certificate.digest())
        signed = Canonical.dumps(
            {
                **listing.body(),
                "certificate": certificate.digest().hex(),
                "type": cls.DELEGATED_TYPE,
            }
        )
        signature = Canonical.hex_bytes(value["signature"])
        if not P256.verify(
            certificate.algorithm, certificate.public_key, cls.DELEGATED_DOMAIN + signed, signature
        ):
            raise AnalysisRefused("delegated list signature")
        if not certificate.not_before <= listing.issued_at < certificate.not_after:
            raise AnalysisRefused("delegate certificate not in force")
        return listing

    def covers(self, earlier: Revocations) -> bool:
        """This list still revokes everything an earlier one did (a longer host window is an addition); only an entry
        this list names as rescinded may be missing."""
        return (
            set(earlier.epochs) <= set(self.epochs)
            and set(earlier.images) <= set(self.images)
            and set(earlier.delegates) <= set(self.delegates)
            and set(earlier.rescinded) <= set(self.rescinded)
            and all(
                any(h == oh and s <= os and e >= oe for h, s, e in self.hosts)
                for oh, os, oe in earlier.hosts
                if (oh, os, oe) not in self.rescinded
            )
        )

    def revokes(self, fields: RecordFields) -> str | None:
        if fields.key_epoch in self.epochs:
            return "epoch"
        if any(h in fields.host_ids and s <= fields.issued_at < e for h, s, e in self.hosts):
            return "host"
        if set(self.images) & set(fields.image_digests):
            return "image"
        return None


class RevocationState:
    """The root list a scanner holds and, on top of it, the newest list the delegate added hosts to."""

    MAX_LIST_AGE: ClassVar[int] = 6 * HOUR

    def __init__(self, root: RootKey, floor: tuple[int, str] = (0, "")) -> None:
        self.root = root
        self.current: Revocations | None = None
        self.root_list: Revocations | None = None
        #: The serial and content digest of the newest list ever accepted on this machine (survives restarts).
        self.floor = floor

    def accept_root(self, document: object) -> None:
        listing = Revocations.from_root_document(document, self.root)
        self._admit(listing)
        held = self.current
        if held is not None:
            if listing.serial == held.serial:
                if listing.content() != held.content():
                    raise AnalysisRefused("one serial, two contents")
            elif listing.serial < held.serial:
                raise AnalysisRefused("rollback")
            else:
                own = set(self.root_list.hosts) if self.root_list else set()
                newly = set(listing.rescinded) - set(held.rescinded)
                if newly - (set(held.hosts) - own):
                    raise AnalysisRefused("only an entry the delegate alone added can be rescinded")
                if not listing.covers(held):
                    raise AnalysisRefused("an earlier revocation is gone")
        self.current = self.root_list = listing

    def accept_delegated(self, document: object) -> None:
        listing = Revocations.from_delegated_document(document, self.root)
        base = self.current
        if base is None or self.root_list is None:
            raise AnalysisRefused("a delegated list needs a root list under it")
        if listing.delegate in self.root_list.delegates:
            raise AnalysisRefused("delegate withdrawn")
        if listing.serial <= base.serial:
            raise AnalysisRefused("rollback")
        same = (
            listing.epochs == base.epochs
            and listing.images == base.images
            and listing.delegates == base.delegates
            and listing.rescinded == base.rescinded
            and set(base.hosts) < set(listing.hosts)
        )
        if not same:
            raise AnalysisRefused("a delegate may only add host entries")
        self._admit(listing)
        self.current = listing

    def _admit(self, listing: Revocations) -> None:
        digest = hashlib.sha256(listing.content()).hexdigest()
        serial, seen = self.floor
        if listing.serial < serial:
            raise AnalysisRefused("rollback")
        if listing.serial == serial and seen and digest != seen:
            raise AnalysisRefused("one serial, two contents")
        self.floor = (listing.serial, digest)

    def require_fresh(self, published_at: int) -> None:
        """The ROOT must have spoken recently when the feed was published (a delegate never makes it fresh)."""
        if self.root_list is None:
            raise AnalysisRefused("no revocation list")
        if published_at - self.root_list.issued_at > self.MAX_LIST_AGE:
            raise AnalysisRefused("revocation list too old")


# -- the verdict ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Believed:
    """What a scanner may act on once a verdict passed every check."""

    verdict: str  # malicious | suspicious | incomplete
    run_count: int
    key_epoch: int
    issued_at: int
    expires_at: int
    evidence: int
    record_sha256: str


class AnalysisTrust:
    """Verifies the signed verdicts of one feed state."""

    #: Verdict codes 1, 2 and 3, in order.
    VERDICTS: ClassVar[tuple[str, ...]] = ("malicious", "suspicious", "incomplete")
    ENVELOPE: ClassVar[frozenset[str]] = frozenset(
        {"algorithm", "epoch", "log_index", "record", "signature", "type"}
    )
    ENVELOPE_TYPE: ClassVar[str] = "cordon-analysis/signed-verdict/v1"
    VERDICT_DOMAIN: ClassVar[bytes] = b"cordon-analysis/verdict/v1\x00"

    def __init__(self, root: RootKey, revocations: RevocationState, *, published_at: int) -> None:
        self.root = root
        self.revocations = revocations
        self.published_at = published_at
        self.epochs: dict[int, EpochCertificate] = {}

    def add_certificate(self, document: object) -> None:
        certificate = EpochCertificate.from_document(document)
        if not certificate.signed_by(self.root):
            raise AnalysisRefused("certificate signature")
        known = self.epochs.get(certificate.key_epoch)
        if known is not None and known.canonical() != certificate.canonical():
            raise AnalysisRefused("an epoch already names another key")
        self.epochs[certificate.key_epoch] = certificate

    def believe(
        self,
        signed_verdict: object,
        *,
        ecosystem: str,
        name: str,
        version: str,
        sample_sha256: str | None,
        now: int,
    ) -> Believed:
        """The verdict, or `AnalysisRefused` naming why it is not believed."""
        value = Canonical.loads(signed_verdict)
        if set(value) != self.ENVELOPE or value["type"] != self.ENVELOPE_TYPE:
            raise AnalysisRefused("envelope fields")
        record = Canonical.hex_bytes(value["record"], RecordFields.SIZE)
        signature = Canonical.hex_bytes(value["signature"])
        if not 0 < len(signature) <= 512:
            raise AnalysisRefused("signature length")
        Canonical.whole(value["log_index"], 0)
        fields = RecordFields.read(record, now)
        if Canonical.whole(value["epoch"], 1) != fields.key_epoch:
            raise AnalysisRefused("the envelope and the record name different epochs")
        certificate = self.epochs.get(fields.key_epoch)
        if certificate is None:
            raise AnalysisRefused("unknown epoch")
        if not certificate.not_before - HOUR <= fields.issued_at < certificate.not_after:
            raise AnalysisRefused("issued outside the epoch's window")
        if value["algorithm"] != certificate.algorithm or not P256.verify(
            certificate.algorithm, certificate.public_key, self.VERDICT_DOMAIN + record, signature
        ):
            raise AnalysisRefused("verdict signature")
        subject = Subject.digest(ecosystem, name, version)
        if subject is None or subject != fields.subject_digest:
            raise AnalysisRefused("about another package or version")
        if Subject.code(ecosystem) != fields.ecosystem:
            raise AnalysisRefused("about another ecosystem")
        if sample_sha256 is not None:
            try:
                expected = bytes.fromhex(sample_sha256)
            except ValueError:
                raise AnalysisRefused("sample hash label") from None
            if expected != fields.sample_sha256:
                raise AnalysisRefused("about another artifact")
        self.revocations.require_fresh(self.published_at)
        why = self.revocations.current.revokes(fields) if self.revocations.current else None
        if why is not None:
            raise AnalysisRefused(f"revoked by {why}")
        return Believed(
            verdict=self.VERDICTS[fields.verdict - 1],
            run_count=fields.run_count,
            key_epoch=fields.key_epoch,
            issued_at=fields.issued_at,
            expires_at=fields.expires_at,
            evidence=fields.evidence,
            record_sha256=hashlib.sha256(record).hexdigest(),
        )
