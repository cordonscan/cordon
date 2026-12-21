"""K3: the organisation's policy bundle, fetched, verified and cached.

A bundle carries the organisation policy (the same YAML `--policy` reads: the ceiling a repository
cannot relax) and the suppressions the organisation approved centrally. It is signed with the
organisation's Ed25519 policy key and verified against the key pinned at sign-in, with the
verify-only implementation the intel feed already vendors -- so a compromised network path, a
compromised CDN, or a cloud API serving another tenant's bundle cannot change what a scan enforces.

Rules the client applies before a bundle takes effect:

* the signature verifies under a pinned key, and the bundle names this organisation;
* it has not expired, and it is not older than the cached one (no rollback to a weaker policy);
* offline, or when the cloud is unreachable, the cached bundle is used until it expires, and past
  that the scan is told the policy could not be applied rather than silently running without it.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud.transport import CloudTransport, Transport
from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.foundation.models import Category, Confidence, Finding, Severity, Suppression
from cordon_scanner.intel.provenance import _ed25519

if TYPE_CHECKING:
    from cordon_scanner.cloud.auth import Credentials

BUNDLE_TYPE: Final = "cordon.policy-bundle/v1"
#: The modes a repository's gate can be in. Anything else in a bundle is ignored, which leaves
#: that repository at `block`: an unknown mode never weakens the gate.
GATE_MODES: Final = frozenset({"observe", "warn", "block"})


class PolicyRejected(CloudError):
    """The cloud served a bundle that must not be applied: unsigned by a pinned key, for another
    organisation, or older than the one already held. Never falls back to the cache silently --
    something between this machine and the organisation's policy is wrong."""


@dataclass(frozen=True)
class PolicyBundle:
    org: str
    version: int
    issued_at: float
    expires_at: float
    policy_yaml: str
    suppressions: tuple[Suppression, ...]
    key_id: str
    source: str
    """`fetched` or `cached`."""
    gates: tuple[tuple[str, str], ...] = ()
    """Each repository's gate mode, `(key, mode)`: `observe` or `warn` record a failing verdict
    without failing the build; `block`, or a repository not listed, fails it as the policy says."""
    facts_epoch: int = 0
    """The epoch the host key below belongs to (YYYYMM), or 0 when the bundle gives no key."""
    facts_host_key: str = ""
    """The key to hash the hosts of a scan with this epoch, 64 lower-case hex characters, or empty. It comes only to an
    organisation that agreed to share hosts (`facts_silver`); a bundle that gives a key to one that did not has it ignored."""
    facts_silver: bool = False
    """Whether the organisation agreed its scanners may name the hosts of a public-origin scan (`facts.silver`): only a
    bundle that says `true` does. A bundle without the section, or with anything else in it, is a refusal to share."""
    learned: dict[str, Any] | None = None
    """The `learned` section as signed: how learned detectors start and the holds on them, which the scanner checks itself
    (`LearnedHolds`) before it lowers anything."""

    def gate_mode(self, key: str) -> str:
        """The gate mode for a repository key (`github.com/owner/repo`); `block` when not listed."""
        wanted = key.lower()
        return next((mode for name, mode in self.gates if name.lower() == wanted), "block")


class CloudPolicy:
    """The organisation's signed policy bundle: fetched, verified, cached and applied."""

    @staticmethod
    def cache_dir() -> Path:
        explicit = os.environ.get("CORDON_CACHE_DIR")
        root = (
            Path(explicit)
            if explicit
            else Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "cordon"
        )
        return root / "policy"

    @staticmethod
    def _verify(document: dict[str, Any], credentials: Credentials) -> dict[str, Any]:
        if not credentials.keys_from_customer:
            raise PolicyRejected(
                "the policy keys arrived with this CI token, so a bundle checked against them proves "
                "nothing; set CORDON_POLICY_KEYS (keyid:hex) in the CI configuration"
            )
        payload_b64 = document.get("payload")
        signatures = document.get("signatures")
        if not isinstance(payload_b64, str) or not isinstance(signatures, list):
            raise CloudError("the policy bundle is malformed")
        payload = base64.b64decode(payload_b64, validate=True)
        verified_by = ""
        for entry in signatures:
            if not isinstance(entry, dict):
                continue
            key_id, signature = str(entry.get("keyid", "")), str(entry.get("sig", ""))
            key_hex = credentials.policy_keys.get(key_id)
            if not key_hex:
                continue
            with contextlib.suppress(ValueError):
                if _ed25519.Ed25519.verify(
                    bytes.fromhex(key_hex), payload, bytes.fromhex(signature)
                ):
                    verified_by = key_id
                    break
        if not verified_by:
            raise PolicyRejected(
                "the policy bundle is not signed by a key pinned for this organisation; it was not applied"
            )
        body = json.loads(payload)
        if not isinstance(body, dict) or body.get("type") != BUNDLE_TYPE:
            raise CloudError("the policy bundle is not a cordon.policy-bundle/v1 document")
        if str(body.get("org", "")) != credentials.org:
            raise PolicyRejected(
                "the policy bundle names a different organisation; it was not applied"
            )
        body["_key_id"] = verified_by
        return body

    @staticmethod
    def _parse(body: dict[str, Any], source: str) -> PolicyBundle:
        suppressions: list[Suppression] = []
        for raw in body.get("suppressions") or ():
            if not isinstance(raw, dict):
                continue
            try:
                suppressions.append(
                    Suppression(
                        rule=str(raw["rule"]),
                        path=str(raw["path"]),
                        justification=str(raw["justification"]),
                        expires=str(raw["expires"]),
                        approved_by=str(raw["approved_by"]),
                    )
                )
            except KeyError as exc:
                raise CloudError(f"a suppression in the policy bundle is missing {exc}") from exc
        return PolicyBundle(
            org=str(body["org"]),
            version=int(body["version"]),
            issued_at=float(body["issued_at"]),
            expires_at=float(body["expires_at"]),
            policy_yaml=str(body.get("policy", "")),
            suppressions=tuple(suppressions),
            key_id=str(body.get("_key_id", "")),
            source=source,
            gates=tuple(
                (str(name), str(mode))
                for name, mode in sorted((body.get("gates") or {}).items())
                if str(mode) in GATE_MODES
            ),
            facts_silver=CloudPolicy._silver_consent(body.get("facts")),
            learned=body["learned"] if isinstance(body.get("learned"), dict) else None,
            **CloudPolicy._host_key(body.get("facts")),
        )

    @staticmethod
    def _host_key(section: object) -> dict[str, Any]:
        """The epoch and key of a `facts` section that consents, each only if it is of its shape: a month as YYYYMM and 32 bytes
        of hex. A malformed pair, or one in a section that does not consent, is no key."""
        if not CloudPolicy._silver_consent(section):
            return {}
        assert isinstance(section, dict)  # noqa: S101 - established by _silver_consent
        epoch, key = section.get("epoch"), section.get("host_key")
        valid = (
            isinstance(epoch, int)
            and not isinstance(epoch, bool)
            and 200001 <= epoch <= 299912
            and 1 <= epoch % 100 <= 12
            and isinstance(key, str)
            and len(key) == 64
            and all(c in "0123456789abcdef" for c in key)
        )
        return {"facts_epoch": epoch, "facts_host_key": key} if valid else {}

    @staticmethod
    def _silver_consent(section: object) -> bool:
        """True only for `{"silver": true}`: a missing, mistyped or unknown-valued section is no consent."""
        return isinstance(section, dict) and section.get("silver") is True

    @staticmethod
    def _cached(credentials: Credentials) -> tuple[dict[str, Any], PolicyBundle] | None:
        path = CloudPolicy.cache_dir() / f"{credentials.org}.json"
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            return document, CloudPolicy._parse(
                CloudPolicy._verify(document, credentials), "cached"
            )
        except (OSError, ValueError, CloudError, KeyError, TypeError):
            return None

    @staticmethod
    def _store(credentials: Credentials, document: dict[str, Any]) -> None:
        directory = CloudPolicy.cache_dir()
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{credentials.org}.json"
        AtomicFile.write(target, json.dumps(document, sort_keys=True))

    @staticmethod
    def fetch(
        credentials: Credentials,
        *,
        offline: bool = False,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> PolicyBundle:
        """The organisation's current policy bundle, verified. Raises when none can be applied."""
        now = clock()
        cached = CloudPolicy._cached(credentials)
        fetched: PolicyBundle | None = None
        problem = ""
        if not offline:
            try:
                response = CloudTransport.request(
                    "GET",
                    f"{credentials.url}/v1/policy/bundle",
                    token=credentials.access_token,
                    transport=transport,
                )
                if response.status == 200:
                    fetched = CloudPolicy._parse(
                        CloudPolicy._verify(response.body, credentials), "fetched"
                    )
                    if cached is not None and fetched.version < cached[1].version:
                        raise PolicyRejected(
                            f"the cloud served policy version {fetched.version}, older than the cached "
                            f"{cached[1].version}; the older bundle was refused"
                        )
                    if fetched.expires_at > now:
                        CloudPolicy._store(credentials, response.body)
                        return fetched
                    problem = "the cloud served an expired policy bundle"
                else:
                    problem = f"the cloud did not serve a policy bundle ({CloudTransport.error_text(response)})"
            except PolicyRejected:
                raise
            except CloudError as exc:
                problem = str(exc)
        if cached is not None and cached[1].expires_at > now:
            return cached[1]
        raise CloudError(problem or "no current policy bundle is cached; connect once to fetch it")

    @staticmethod
    def materialise(bundle: PolicyBundle) -> Path | None:
        """Write the bundle's policy YAML where `--policy` can read it; None when it carries none."""
        if not bundle.policy_yaml.strip():
            return None
        directory = CloudPolicy.cache_dir()
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{bundle.org}.policy.yaml"
        target.write_text(bundle.policy_yaml, encoding="utf-8")
        return target


@dataclass(frozen=True, slots=True)
class LearnedHold:
    rule: str
    mode: str
    until: datetime
    reason: str
    role: str

    def sentence(self) -> str:
        return f"held at {self.mode} by {self.role} until {self.until:%Y-%m-%d}: {self.reason}"


class LearnedHolds:
    """The organisation's holds on learned detectors, from the `learned` section of its verified bundle.

    A hold lowers one learned rule's findings (`LEARNED.<area>.<n>`), or every learned rule's (`LEARNED.*`, the master
    switch), from blocking to `warn` or `observe` until a stated time. The platform checks a hold before it signs the
    bundle; the scanner checks it again against its own clock, so a bundle cached past a hold's end, or one carrying a
    hold longer than allowed, lowers nothing: `until` after now and at most 90 days ahead (72 hours for the master
    switch), mode warn or observe, rule a learned id or `LEARNED.*`. A refused hold is named and its rule keeps blocking;
    a rule that is not learned is never lowered. A lowered finding's message starts with
    `[held at <mode> by <role> until <YYYY-MM-DD>: <reason>]`, so every output format shows it."""

    MASTER: ClassVar[str] = "LEARNED.*"
    RULE: ClassVar[re.Pattern[str]] = re.compile(r"^LEARNED\.[A-Za-z0-9_-]+\.[0-9]+$")
    MODES: ClassVar[tuple[str, ...]] = ("warn", "observe")
    LONGEST: ClassVar[timedelta] = timedelta(days=90)
    LONGEST_MASTER: ClassVar[timedelta] = timedelta(hours=72)
    MAX_TEXT: ClassVar[int] = 300

    @classmethod
    def parse(cls, section: object, now: datetime) -> tuple[list[LearnedHold], list[str]]:
        """The holds of a bundle's `learned` section that stand at `now`, and why each other one was refused."""
        holds: list[LearnedHold] = []
        refused: list[str] = []
        raw = section.get("holds") if isinstance(section, dict) else None
        for item in raw if isinstance(raw, list) else ():
            hold, why = cls._one(item, now)
            if hold is not None:
                holds.append(hold)
            else:
                refused.append(why)
        return holds, refused

    @classmethod
    def _one(cls, item: object, now: datetime) -> tuple[LearnedHold | None, str]:
        if not isinstance(item, dict):
            return None, "a hold that is not a record"
        rule = str(item.get("rule", ""))
        if rule != cls.MASTER and not cls.RULE.match(rule):
            return None, f"a hold on {rule[:80]!r}, which is not a learned rule"
        mode = item.get("mode")
        if mode not in cls.MODES:
            return None, f"the hold on {rule}: its mode is neither warn nor observe"
        try:
            until = datetime.fromisoformat(str(item.get("until", "")).replace("Z", "+00:00"))
        except ValueError:
            return None, f"the hold on {rule}: its end is not a time"
        if until.tzinfo is None:
            return None, f"the hold on {rule}: its end names no time zone"
        if until <= now:
            return None, f"the hold on {rule} ended {until:%Y-%m-%d}"
        longest = cls.LONGEST_MASTER if rule == cls.MASTER else cls.LONGEST
        if until - now > longest:
            return (
                None,
                f"the hold on {rule} runs past the longest a hold may ({longest.days} days)",
            )
        role = " ".join(str(item.get("approved_by") or "approver").split())[:80]
        reason = cls._reason(str(item.get("reason") or ""), role, until)
        return LearnedHold(rule, str(mode), until.astimezone(UTC), reason, role), ""

    @classmethod
    def _reason(cls, text: str, role: str, until: datetime) -> str:
        """The reason in one line; the platform's own `held by <role> until <date>: ` lead is not said twice."""
        line = " ".join(text.split())
        lead = f"held by {role} until {until.astimezone(UTC):%Y-%m-%d}: "
        return (line[len(lead) :] if line.startswith(lead) else line)[: cls.MAX_TEXT]

    @classmethod
    def applied(
        cls, findings: Iterable[Finding], holds: Sequence[LearnedHold]
    ) -> tuple[Finding, ...]:
        """The findings with each learned rule's lowered to its hold's mode (its own hold, else the master switch's)."""
        own = {h.rule: h for h in holds if h.rule != cls.MASTER}
        master = next((h for h in holds if h.rule == cls.MASTER), None)
        out = []
        for finding in findings:
            hold = own.get(finding.rule_id, master) if cls.RULE.match(finding.rule_id) else None
            out.append(finding if hold is None else cls._lowered(finding, hold))
        return tuple(out)

    @staticmethod
    def _lowered(finding: Finding, hold: LearnedHold) -> Finding:
        return replace(
            finding,
            severity=Severity.LOW if hold.mode == "warn" else Severity.INFO,
            confidence=Confidence.LOW,
            category=Category.POLICY,
            message=f"[{hold.sentence()}] {finding.message}",
        )

    @staticmethod
    def said(finding: Finding) -> str:
        """The hold sentence a lowered finding carries, or empty for one no hold lowered."""
        message = finding.message
        if not message.startswith("[held at "):
            return ""
        return message[1 : message.find("] ")] if "] " in message else ""

    @classmethod
    def of_bundle(
        cls, bundle: Any, now: datetime | None = None
    ) -> tuple[list[LearnedHold], list[str]]:
        return cls.parse(getattr(bundle, "learned", None), now or datetime.now(UTC))


__all__ = [
    "BUNDLE_TYPE",
    "CloudPolicy",
    "LearnedHold",
    "LearnedHolds",
    "PolicyBundle",
    "PolicyRejected",
]
