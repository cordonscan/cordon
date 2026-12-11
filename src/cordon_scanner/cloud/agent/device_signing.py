"""The key a device signs its own decisions with, and the delegation that lets a verifier trust it (BP-5-11).

At `policy pull` the device makes an Ed25519 key pair. The private half never leaves the device: it is kept in the device store's folder
in a file only the user can read (mode 0600, the rule the device token follows). The pull sends the public half (`decider_key`, base64
of the raw 32 bytes). The platform answers with a delegation signed by the tenant's root (`decider_delegation`): a DSSE envelope of type
`application/vnd.cordon.device-decider+json`, schema `cordon.device-decider/v1`, naming that public key for the role `decision.device`,
scoped to the one device and to decision statements only, with a window. It is renewed at each pull that carries one, and the platform
stops renewing it when the device is revoked.

What is refused, each as a `BundleError`: a delegation not signed by the pinned root; not for this tenant; not naming this device's own
key (a delegation made for another device); a role other than `decision.device`, or a scope other than `decision`; a key whose id is not
the sha256 of its public key; a window that cannot be read, that ends before it starts, or that has ended (an expired delegation signs
nothing a verifier accepts). The key is only ever used for a decision statement: `DecisionEnvelope.verify` reads a decision statement, and
a policy bundle takes its keys from the policy roles of the root's delegation, which never include this role.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.cloud.bundle_chain import BundleChain, BundleError, Dsse
from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

if TYPE_CHECKING:
    from cordon_scanner.cloud.local_store import LocalStore

DEVICE_SIGNING_TYPE: Final = "application/vnd.cordon.device-decider+json"
DEVICE_SIGNING_SCHEMA: Final = "cordon.device-decider/v1"
DEVICE_ROLE: Final = "decision.device"
DEVICE_SCOPE: Final = "decision"


class DeviceSigning:
    PUBLIC: ClassVar[re.Pattern[str]] = re.compile(r"[0-9a-f]{64}")
    #: Where the private key is kept, in the device store's folder, and the blob the accepted delegation is kept under.
    KEY_FILE: ClassVar[str] = "device-decider.key"
    BLOB: ClassVar[str] = "device-decider"

    @classmethod
    def signer(cls, directory: Path) -> Ed25519Signer | None:
        """The device's key, or None when none was made or the file is not a 32-byte seed."""
        try:
            seed = bytes.fromhex((directory / cls.KEY_FILE).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return None
        return Ed25519Signer(seed) if len(seed) == 32 else None

    @classmethod
    def ensure(cls, directory: Path) -> Ed25519Signer:
        """The device's key, made and kept (mode 0600) the first time."""
        found = cls.signer(directory)
        if found is not None:
            return found
        made = Ed25519Signer.generate()
        directory.mkdir(parents=True, exist_ok=True)
        AtomicFile.write(directory / cls.KEY_FILE, made.seed.hex() + "\n")
        return made

    @staticmethod
    def request_field(signer: Ed25519Signer) -> str:
        """`decider_key`: the public key, base64 of the raw 32 bytes (standard alphabet, URL-quoted by the caller)."""
        return base64.b64encode(signer.public).decode("ascii")

    @classmethod
    def accept(
        cls,
        root_public: bytes,
        envelope: object,
        *,
        tenant: str,
        device_public: bytes,
        now: datetime,
    ) -> dict[str, Any]:
        """The delegation document, if the root signed it and every rule above holds; otherwise `BundleError`."""
        body = Dsse.verify(
            envelope, {Dsse.keyid(root_public): root_public}, payload_type=DEVICE_SIGNING_TYPE
        )
        document = BundleChain._json(body, "the device decider delegation")
        if document.get("_type") != DEVICE_SIGNING_SCHEMA or document.get("tenant") != tenant:
            raise BundleError("this device decider delegation is not for this tenant")
        key = document.get("key")
        if not isinstance(key, dict):
            raise BundleError("the device decider delegation names no key")
        public = key.get("public")
        if not isinstance(public, str) or not cls.PUBLIC.fullmatch(public):
            raise BundleError("the device decider delegation holds a key that cannot be read")
        if key.get("keyid") != Dsse.keyid(bytes.fromhex(public)):
            raise BundleError("the device decider delegation holds a key whose id is not its key's")
        if bytes.fromhex(public) != device_public:
            raise BundleError("this device decider delegation is for another device's key")
        if key.get("role") != DEVICE_ROLE or document.get("scope") != DEVICE_SCOPE:
            raise BundleError("the device decider delegation is not for deciding only")
        start = cls._time(key.get("not_before"), "its start")
        end = cls._time(key.get("valid_until"), "its end")
        if end <= start:
            raise BundleError("the device decider delegation ends before it starts")
        if not start <= now < end:
            raise BundleError("the device decider delegation is not valid now")
        return document

    @classmethod
    def take(
        cls,
        store: LocalStore,
        root_public: bytes,
        envelope: object,
        *,
        tenant: str,
        device_public: bytes,
        now: datetime,
    ) -> str | None:
        """Verify an offered delegation and keep it; the reason it was refused, or None when it was kept. One refused leaves the one
        held as it was."""
        if envelope is None:
            return None
        try:
            cls.accept(root_public, envelope, tenant=tenant, device_public=device_public, now=now)
        except BundleError as problem:
            return str(problem)[:300]
        store.put_blob(
            cls.BLOB,
            cls.BLOB,
            json.dumps(envelope, sort_keys=True).encode("utf-8"),
            now.isoformat(),
        )
        return None

    @classmethod
    def stored(cls, store: LocalStore) -> object:
        """The delegation last kept, or None: verified again whenever it is used."""
        kept = store.blob(cls.BLOB, cls.BLOB)
        if kept is None:
            return None
        try:
            return json.loads(kept.data)
        except ValueError:
            return None

    @classmethod
    def usable(
        cls, store: LocalStore, directory: Path, root_public: bytes, tenant: str, now: datetime
    ) -> Ed25519Signer | None:
        """The device's key when the delegation held verifies now, else None: a device with no valid delegation signs nothing."""
        signer, held = cls.signer(directory), cls.stored(store)
        if signer is None or held is None:
            return None
        try:
            cls.accept(root_public, held, tenant=tenant, device_public=signer.public, now=now)
        except BundleError:
            return None
        return signer

    @classmethod
    def keys(
        cls, root_public: bytes, envelope: object, *, tenant: str, now: datetime
    ) -> dict[str, bytes]:
        """The key the delegation names, by key id, for a verifier of decisions: empty when it does not verify at `now`. The key is
        read from the document the root signed, so a verifier needs no knowledge of which device it is."""
        try:
            body = Dsse.verify(
                envelope, {Dsse.keyid(root_public): root_public}, payload_type=DEVICE_SIGNING_TYPE
            )
            document = BundleChain._json(body, "the device decider delegation")
            public = bytes.fromhex(str(document["key"]["public"]))
            cls.accept(root_public, envelope, tenant=tenant, device_public=public, now=now)
        except (BundleError, KeyError, ValueError, TypeError):
            return {}
        return {Dsse.keyid(public): public}

    @staticmethod
    def _time(value: object, what: str) -> datetime:
        try:
            moment = datetime.fromisoformat(str(value))
        except ValueError as problem:
            raise BundleError(
                f"the device decider delegation's time {what} cannot be read"
            ) from problem
        if value is None or moment.tzinfo is None:
            raise BundleError(f"the device decider delegation's time {what} has no zone")
        return moment


__all__ = [
    "DEVICE_ROLE",
    "DEVICE_SCOPE",
    "DEVICE_SIGNING_SCHEMA",
    "DEVICE_SIGNING_TYPE",
    "DeviceSigning",
]
