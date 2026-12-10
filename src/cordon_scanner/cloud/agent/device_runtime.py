"""The device's decision runtime, assembled from the device store: what an agent hook asks.

`policy pull` keeps in the store the tenant's pinned root key, the delegation the root signed, the tenant and the verified policy
bundle. This opens them: a `LocalRuntime` that decides from the held bundle (checked against the pinned root again), under a
`CordonRuntime` whose resolvers say what an offline device can say of a name. A name is not looked up in a registry here, so a
package, an MCP server or a skill is an unresolved subject (its stand-in is the hash of what was written) and the policy's own
level for incomplete evidence decides it; a local command is the agent's own action. A store with no pinned root has no runtime
and the caller says so.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from cordon_scanner.cloud.agent.canary_settings import CanarySettings
from cordon_scanner.cloud.agent.cloud_decisions import CloudAsk, CloudDecisions
from cordon_scanner.cloud.agent.decision_delegation import DecisionDelegation
from cordon_scanner.cloud.agent.device_intel import DeviceIntel
from cordon_scanner.cloud.agent.device_scan import DeviceScan, HeldArchives
from cordon_scanner.cloud.agent.device_signing import DeviceSigning
from cordon_scanner.cloud.agent.rug_pull import RugPull
from cordon_scanner.cloud.local_runtime import LocalRuntime
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.cloud.runtime import CordonRuntime, ScanEvidence, Sources
from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.pipeline import Completeness
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.resolve.resolution import Resolution

if TYPE_CHECKING:
    from collections.abc import Callable

    from cordon_scanner.decide.decision.evidence import ArtifactRef, Provenance

PINS: Final = "pin"
RULES_VERSION: Final = "device-offline-1"


class DeviceRuntime:
    """Opens the runtime a store was pulled for."""

    @staticmethod
    def baseline(tenant: str) -> Any:
        """What is asked before any bundle is held: block everything, naming the bundle as the missing evidence."""
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "cordon/strict-baseline",
                    "version": 1,
                    "scope": [tenant],
                    "rules": [],
                    "defaults": {"default": "block", "on_incomplete": {"*": "block"}},
                }
            )
        )

    @classmethod
    def pins(cls, store: LocalStore) -> tuple[bytes, Any, str] | None:
        """The pinned root, the delegation and the tenant, or None when the store was never pulled for."""
        root, delegation, tenant = (
            store.blob(PINS, name) for name in ("root", "delegation", "tenant")
        )
        if root is None or delegation is None or tenant is None:
            return None
        try:
            return root.data, json.loads(delegation.data), tenant.data.decode("utf-8")
        except ValueError:
            return None  # S2: a delegation that is not JSON leaves the device with no runtime, which denies

    @classmethod
    def open(
        cls,
        directory: Path,
        now: datetime,
        archive: Callable[[str, str, str | None], Any] | None = None,
        cloud: CloudAsk | None = None,
    ) -> tuple[CordonRuntime, LocalStore] | None:
        store = LocalStore(directory)
        CanarySettings.announce(store)
        pinned = cls.pins(store)
        if pinned is None:
            return None
        root, delegation, tenant = pinned
        local = LocalRuntime(
            root_public=root,
            delegation=delegation,
            tenant=tenant,
            baseline=cls.baseline(tenant),
            store=store,
            signer=DeviceSigning.usable(store, directory, root, tenant, now),
        )
        local.resume(now)
        explained: dict[str, Any] = {}
        asked = (
            CloudDecisions.source(pinned, now, cloud, DecisionDelegation.stored(store), explained)
            if cloud is not None
            else None
        )
        held = HeldArchives()
        released = None
        if Completeness.reads_release_time(local.policy):
            # the registry's publish time costs a document, so it is asked only when a rule reads the age of a version
            from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch

            released = ArchiveFetch.released
        return CordonRuntime(
            local,
            resolvers={
                **cls.resolvers(archive, held, released),
                "mcp_tool": RugPull.resolver(store),
            },
            sources=Sources(
                intel=DeviceIntel.intel_source(),
                revoked=DeviceIntel.revoked_source(),
                scan=cls.scan(store, held),
                provenance=cls.provenance(held),
                cloud=asked,
                explain=lambda artifact: explained.get(str(artifact.digest)),
                rules_version=RULES_VERSION,
            ),
        ), store

    @staticmethod
    def provenance(held: HeldArchives) -> Callable[[ArtifactRef], Provenance | None]:
        """The registry's attestation for a package the resolver downloaded, verified offline. Nothing is imported or fetched until a
        policy that reads provenance asks (the decision gathers it only then)."""

        def verified(artifact: ArtifactRef) -> Provenance | None:
            from cordon_scanner.cloud.agent.device_provenance import DeviceProvenance

            return DeviceProvenance.registry_source(held)(artifact)

        return verified

    @staticmethod
    def scan(store: LocalStore, held: HeldArchives) -> Callable[[ArtifactRef], ScanEvidence | None]:
        """A server the sweep found changed is scanned by its record; a package whose archive the resolver downloaded, by its bytes."""
        record, bytes_read = RugPull.scan(store), DeviceScan.source(held)

        def scanned(artifact: ArtifactRef) -> ScanEvidence | None:
            return record(artifact) or bytes_read(artifact)

        return scanned

    @staticmethod
    def unresolved(kind: str, prefix: str, reason: str) -> Callable[[str], Resolution]:
        def resolve(reference: str) -> Resolution:
            return Resolution.failed(kind, Resolution.stand_in(prefix, reference), reason)

        return resolve

    @classmethod
    def package(
        cls,
        archive: Callable[[str, str, str | None], Any],
        held: HeldArchives | None = None,
        released: Callable[[str, str, str], str] | None = None,
    ) -> Callable[[str], Resolution]:
        """A package resolver that asks the registry the package manager uses: the archive is downloaded (never run), checked
        against the registry's own digest, and its sha256 is the subject's digest. Any failure leaves the name unresolved."""

        def resolve(reference: str) -> Resolution:
            ecosystem, _, spec = reference.partition(":")
            from cordon_scanner.ecosystems.specs.install_specs import InstallSpec

            name, version = InstallSpec.split(ecosystem, spec)
            from cordon_scanner.intel.registries.archive_sources.base import ArchiveMismatch

            try:
                found = archive(ecosystem, name, version)
            except ArchiveMismatch as mismatch:
                # the registry published one digest and served other bytes: the subject is what was received, and it is not what
                # was published (not "unresolved": the name resolved, the archive is wrong)
                return Resolution(
                    kind="package",
                    subject_id=f"pkg:{ecosystem}/{name}",
                    status="resolved",
                    version=version,
                    digest=mismatch.digest,
                    ecosystem=ecosystem,
                    registry=mismatch.host or None,
                    integrity_ok=False,
                )
            except Exception:  # noqa: BLE001 -- offline, refused, unknown or oversized all mean: not resolved
                return Resolution.failed(
                    "package", Resolution.stand_in("package", reference), "source_unreachable"
                )
            digest = ArtifactDigests.of_bytes(found.data)
            if held is not None:
                held.keep(digest, found.filename, found.data)
            return Resolution(
                kind="package",
                subject_id=f"pkg:{ecosystem}/{found.name}",
                status="resolved",
                version=found.version,
                digest=digest,
                ecosystem=ecosystem,
                registry=getattr(found, "host", "") or None,
                integrity_ok=True,
                released_at=(released(ecosystem, found.name, found.version) if released else "")
                or None,
            )

        return resolve

    @classmethod
    def resolvers(
        cls,
        archive: Callable[[str, str, str | None], Any] | None = None,
        held: HeldArchives | None = None,
        released: Callable[[str, str, str], str] | None = None,
    ) -> dict[str, Callable[[str], Resolution]]:
        if archive is None:
            from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

            archive = ArchiveSources.package_archive
        return {
            "package": cls.package(archive, held, released),
            "mcp_server": cls.unresolved("mcp_server", "mcp", "source_unreachable"),
            "skill": cls.unresolved("agent_skill", "skill", "source_unreachable"),
            "command": cls.unresolved("agent", "agent", "local_command"),
        }
