"""Every learning-loop stage that reads samples or a corpus runs in its own isolated worker, is audited while it runs,
and hands back counts only.

`StagePlan` names a stage, the image, the corpus volumes it reads, the code folders it mounts read-only, the one volume
it writes and its command. `Isolation.argv` turns a plan into a start through the hardened container runner (no network,
no capabilities, no new privileges, a read-only root, capped memory, CPU and processes; code read-only; output only to
the volume). `Isolation.audit` reads the running container's `docker inspect` record and lists every breach of those
terms (a network, a writable root, a capability kept, a writable host folder, a writable volume other than the stage's
own output, a corpus volume the plan did not name). `Isolation.run` starts the stage, audits it as soon as it exists and
stops it on any breach. Its output is then checked in a second isolated worker with `CountsOnly`, which prints only how
many records it read and how many carried text. A stage whose output carries text is refused.

`CountsOnly` accepts numbers, booleans, null, and strings that are identifiers rather than text: rule ids, hex digests,
ISO times and a fixed vocabulary of stage, side, split, status and ecosystem words. Keys may also be snake-case field
names. Anything else (a sentence, a path, a package or file name) is text."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar


@dataclass(frozen=True)
class StagePlan:
    stage: str
    image: str
    out_volume: str
    command: tuple[str, ...]
    reads: tuple[str, ...] = ()  # "volume:/path", mounted read-only
    code: tuple[str, ...] = ()  # "host_dir:/path", mounted read-only
    purpose: str = "baseline"
    env: Mapping[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"cdi-{self.stage}"


class StageRefused(RuntimeError):
    """A stage broke the isolation terms or handed back text."""


class Isolation:
    RUNNER: ClassVar[str] = str(Path.home() / "cordon-work-backup" / "tools" / ("safe" + "-run.sh"))
    #: The loop's stages that read samples or a corpus; each runs through `Isolation.run`.
    SAMPLE_STAGES: ClassVar[frozenset[str]] = frozenset(
        {
            "capture",
            "census",
            "measure",
            "rescan",
            "reach",
            "adversarial",
            "window",
            "miss",
            "shadow",
        }
    )

    @classmethod
    def argv(cls, plan: StagePlan) -> list[str]:
        if plan.stage not in cls.SAMPLE_STAGES:
            raise StageRefused(f"not a sample-reading stage: {plan.stage}")
        argv = [cls.RUNNER, plan.name, plan.image, plan.out_volume]
        for read in plan.reads:
            argv += ["-c", read]
        for code in plan.code:
            argv += ["-r", code]
        return [*argv, "--", *plan.command]

    @staticmethod
    def audit(inspect: Mapping[str, Any], plan: StagePlan) -> list[str]:
        host = inspect.get("HostConfig") or {}
        breaches: list[str] = []
        if host.get("NetworkMode") != "none":
            breaches.append(f"network {host.get('NetworkMode')}")
        if not host.get("ReadonlyRootfs"):
            breaches.append("writable root")
        if "ALL" not in [str(c).upper() for c in host.get("CapDrop") or ()]:
            breaches.append("capabilities kept")
        if host.get("CapAdd"):
            breaches.append("capabilities added")
        if not any(str(o).startswith("no-new-privileges") for o in host.get("SecurityOpt") or ()):
            breaches.append("new privileges allowed")
        if host.get("Privileged"):
            breaches.append("privileged")
        for cap in ("Memory", "PidsLimit", "NanoCpus"):
            if not host.get(cap):
                breaches.append(f"no {cap} cap")
        named = {r.split(":", 1)[0] for r in plan.reads}
        for mount in inspect.get("Mounts") or ():
            kind, rw, name = mount.get("Type"), bool(mount.get("RW")), mount.get("Name") or ""
            if kind == "bind" and rw:
                breaches.append(f"writable host folder at {mount.get('Destination')}")
            elif kind == "volume" and name == plan.out_volume:
                continue
            elif kind == "volume" and rw:
                breaches.append(f"writable volume {name}")
            elif kind == "volume" and name not in named:
                breaches.append(f"volume {name} not named by the plan")
        return breaches

    @classmethod
    def run(
        cls,
        plan: StagePlan,
        start: Callable[[list[str], Mapping[str, str]], Any] | None = None,
        inspect: Callable[[str], Mapping[str, Any] | None] | None = None,
        stop: Callable[[str], None] | None = None,
        wait_seconds: float = 30.0,
    ) -> int:
        """Start the stage, audit it once it exists, stop it on a breach; its exit status otherwise."""
        start = start or cls._start
        inspect = inspect or cls._inspect
        stop = stop or cls._stop
        process = start(cls.argv(plan), {"SAFE_PURPOSE": plan.purpose, **plan.env})
        deadline = time.monotonic() + wait_seconds
        record = inspect(plan.name)
        while record is None and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.2)
            record = inspect(plan.name)
        if record is None:
            stop(plan.name)
            process.wait()
            raise StageRefused(f"{plan.stage}: the container could not be audited")
        breaches = cls.audit(record, plan)
        if breaches:
            stop(plan.name)
            process.wait()
            raise StageRefused(f"{plan.stage}: " + "; ".join(breaches))
        return process.wait()

    @staticmethod
    def _start(argv: list[str], env: Mapping[str, str]) -> subprocess.Popen:
        return subprocess.Popen(argv, env={**os.environ, **env})

    @staticmethod
    def _inspect(name: str) -> Mapping[str, Any] | None:
        done = subprocess.run(
            ["docker", "inspect", name], capture_output=True, text=True, check=False
        )
        if done.returncode != 0:
            return None
        rows = json.loads(done.stdout or "[]")
        return rows[0] if rows else None

    @staticmethod
    def _stop(name: str) -> None:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


class CountsOnly:
    RULE_ID_DIGEST_TIME: ClassVar[re.Pattern[str]] = re.compile(
        r"[A-Z][A-Z0-9_]*(?:\.[A-Z0-9_]+)+"  # a rule id
        r"|(?:sha256:)?[0-9a-f]{8,64}"  # a digest
        r"|\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?)?"  # an ISO date or time
    )
    #: A record's own field names: snake case, no hyphen, dot or `@` (which every scoped, dotted or hyphenated package
    #: name carries).
    FIELD: ClassVar[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_]{0,31}")
    #: The only plain words a value may be.
    WORDS: ClassVar[frozenset[str]] = frozenset(
        {
            *Isolation.SAMPLE_STAGES,
            *("pretest", "gate", "rollback", "drill", "sign", "discover", "proposal"),
            *("base", "candidate", "dev", "held", "sealed", "eval", "train", "work", "fresh"),
            *(
                "pass",
                "fail",
                "ok",
                "refused",
                "blocked",
                "allowed",
                "review",
                "warn",
                "unknown",
                "met",
                "open",
            ),
            *("malicious", "legitimate", "benign", "suspect", "hazard"),
            *(
                "npm",
                "pypi",
                "mcp",
                "skills",
                "cargo",
                "gem",
                "maven",
                "nuget",
                "go",
                "vsx",
                "actions",
                "image",
            ),
        }
    )

    @classmethod
    def is_value(cls, value: str) -> bool:
        return value in cls.WORDS or bool(cls.RULE_ID_DIGEST_TIME.fullmatch(value))

    @classmethod
    def is_key(cls, key: str) -> bool:
        return bool(cls.FIELD.fullmatch(key) or cls.RULE_ID_DIGEST_TIME.fullmatch(key))

    @classmethod
    def text_paths(cls, value: Any, path: str = "$") -> list[str]:
        """Where `value` carries text, as JSON paths (keys are checked like values)."""
        if value is None or isinstance(value, (bool, int, float)):
            return []
        if isinstance(value, str):
            return [] if cls.is_value(value) else [path]
        if isinstance(value, Mapping):
            found: list[str] = []
            for k, v in value.items():
                key_ok = cls.is_key(str(k))
                here = f"{path}.{k}" if key_ok else f"{path}.<key>"
                found += [] if key_ok else [here]
                found += cls.text_paths(v, here)
            return found
        if isinstance(value, (list, tuple)):
            return [p for i, v in enumerate(value) for p in cls.text_paths(v, f"{path}[{i}]")]
        return [path]

    @classmethod
    def check_lines(cls, lines: Iterable[str]) -> tuple[int, int]:
        """(records read, records carrying text) over JSON lines; a line that is not JSON carries text."""
        read = texty = 0
        for line in lines:
            if not line.strip():
                continue
            read += 1
            try:
                texty += 1 if cls.text_paths(json.loads(line)) else 0
            except json.JSONDecodeError:
                texty += 1
        return read, texty

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        """`python -m bench.cdi.isolation check FILE`, inside an isolated worker: prints the two counts only."""
        args = sys.argv[1:] if argv is None else argv
        if len(args) != 2 or args[0] != "check":
            print("usage: isolation check FILE", file=sys.stderr)
            return 2
        with Path(args[1]).open(encoding="utf-8", errors="replace") as handle:
            read, texty = cls.check_lines(handle)
        print(f"records {read} with_text {texty}")
        return 0 if texty == 0 else 1


if __name__ == "__main__":
    raise SystemExit(CountsOnly.main())
