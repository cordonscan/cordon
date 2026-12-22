"""The install check of an editor extension: a `decide` question that names the folder the extension was unpacked in.

`decide` is asked with the compiled policy, the artifact, its evidence, the time and the context. An extension just installed has
none of that but its folder and its name, so its question carries `folder`, `extension` (`publisher.name`) and optionally
`marketplace` (vscode, openvsx or jetbrains; vscode by default), and this fills in what the caller did not give:

* the evidence: the scanner reads the folder offline and the findings become the evidence the way the command line's gate makes
  them (`LegacyBridge.evidence`); a question that already carries evidence keeps it, which is how the 1,000-case matrix goes
  through the same path;
* the artifact: the extension by its canonical subject id (a question that carries its own artifact keeps it);
* the policy: the caller's, else the bundle this machine holds from `policy pull` (checked against the pinned root again, as the
  agent hook does), else the policy the command line's gate reads from the configuration, compiled the same way. The policy
  also says what the IDE point does when no decision can be had (`defaults.degrade.ide_fail`, closed when not stated); a
  caller whose check could not run asks for it with `{"fail_mode": true}`;
* the time: now.

What comes back is the decision of `PointRuntime.ask`, the entry every point uses, with the policy it used named in
`policy_source` (`question`, `bundle` or `config`). Nothing here compares a severity or keeps a list of its own.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.foundation.errors import ConfigError

if TYPE_CHECKING:
    from cordon_scanner.decide.decision.table import CompiledPolicy


class FolderQuestion:
    #: The marketplaces a subject name may be under (`contracts.subjects`); a name from none of them is refused.
    MARKETPLACES: ClassVar[tuple[str, ...]] = ("vscode", "openvsx", "jetbrains")
    #: What an editor's context is when the caller does not say: a developer's machine.
    ENVIRONMENT: ClassVar[str] = "developer"
    ID: ClassVar[re.Pattern[str]] = re.compile(
        r"^[A-Za-z0-9][A-Za-z0-9_-]*\.[A-Za-z0-9][A-Za-z0-9._-]*$"
    )

    @classmethod
    def artifact(cls, extension: object, marketplace: object) -> Any:
        """The subject of an extension named `publisher.name`, by its canonical id."""
        from cordon_scanner.contracts.subjects import CanonicalIds, SubjectKind
        from cordon_scanner.decide.decision.evidence import ArtifactRef

        if (
            marketplace not in cls.MARKETPLACES
            or not isinstance(extension, str)
            or cls.ID.match(extension) is None
        ):
            raise ConfigError(
                f"'{extension}' on '{marketplace}' is not a name an extension has: publisher.name"
            )
        publisher, _, name = extension.partition(".")
        subject = CanonicalIds.canonical_id(
            SubjectKind.IDE_EXTENSION,
            {"marketplace": str(marketplace), "publisher": publisher, "name": name},
        )
        return ArtifactRef(kind="ide_extension", subject_id=subject)

    @staticmethod
    def held_policy(now: datetime) -> CompiledPolicy | None:
        """The policy of the bundle this machine holds, or None when it was never pulled for."""
        from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
        from cordon_scanner.cloud.agent.device_runtime import DeviceRuntime
        from cordon_scanner.cloud.auth import CloudAuth
        from cordon_scanner.cloud.local_runtime import LocalRuntime
        from cordon_scanner.cloud.local_store import LocalStore

        directory = CloudAuth.config_dir() / STORE_FOLDER
        if not directory.is_dir():
            return None
        store = LocalStore(directory)
        pinned = DeviceRuntime.pins(store)
        if pinned is None:
            return None
        root, delegation, tenant = pinned
        local = LocalRuntime(
            root_public=root,
            delegation=delegation,
            tenant=tenant,
            baseline=DeviceRuntime.baseline(tenant),
            store=store,
        )
        local.resume(now)
        return local.policy

    @classmethod
    def policy_for(cls, question: dict[str, Any], now: datetime) -> tuple[CompiledPolicy, str]:
        """The policy that decides this question and where it came from: `question`, `bundle` or `config`."""
        from cordon_scanner.decide.decision.legacy import LegacyBridge
        from cordon_scanner.decide.decision.table import CompiledPolicy
        from cordon_scanner.foundation.config.settings import Config

        if "policy" in question:
            return CompiledPolicy.from_json(question["policy"]), "question"
        held = cls.held_policy(now)
        if held is not None:
            return held, "bundle"
        config = Config.default().with_overrides(use_cache=False, offline=True, intel_feed=False)
        return LegacyBridge.compiled(config.policy), "config"

    @classmethod
    def fail_mode(cls) -> dict[str, str]:
        """What the IDE point does when a decision cannot be had, from the held bundle's policy (closed when none is held, and for
        the configuration's policy, which states none). A caller asks it when its own check could not run."""
        policy, source = cls.policy_for({}, datetime.now(UTC))
        return {"ide_fail_mode": policy.defaults.ide_fail_mode(), "policy_source": source}

    _scanner: ClassVar[Any] = None

    @classmethod
    def scanner(cls, config: Any) -> Any:
        """The scanner of this process, built once: the next folder a long-lived `decide --serve` is asked about reuses it."""
        if cls._scanner is None:
            from cordon_scanner import Scanner

            cls._scanner = Scanner(config)
        return cls._scanner

    @classmethod
    def complete(cls, question: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """`(the question with everything a decision needs, where its policy came from)`."""
        from cordon_scanner.decide.decision.legacy import LegacyBridge
        from cordon_scanner.foundation.config.settings import Config

        folder = Path(str(question["folder"]))
        if not folder.is_dir():
            raise ConfigError(f"the folder to check does not exist: {folder}")
        now = datetime.now(UTC)
        # What `scan --offline` sets: no network at all, so the intel feed is not refreshed either.
        config = Config.default().with_overrides(use_cache=False, offline=True, intel_feed=False)
        completed = dict(question)
        if "artifact" not in question:
            completed["artifact"] = cls.artifact(
                question.get("extension"), question.get("marketplace", "vscode")
            ).to_json()
        completed["context"] = {"environment": cls.ENVIRONMENT, **question.get("context", {})}
        completed["clock"] = question.get("clock", now.strftime("%Y-%m-%dT%H:%M:%SZ"))
        if "evidence" not in question:
            completed["evidence"] = LegacyBridge.evidence(
                cls.scanner(config).scan(folder), config.policy, now.date()
            ).to_json()
        policy, source = cls.policy_for(question, now)
        policy.verify()
        completed["policy"] = policy.to_json()
        return completed, source
