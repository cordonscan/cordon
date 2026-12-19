"""BP-12-13: the p95 of 1,000 whole `cordon-scanner agent hook` calls, each its own process, is under 300 ms, with a platform running.

Each call is a new interpreter started the way an agent starts its hook: the call on standard input, the answer on standard output. The
device store was pulled from a signed policy bundle; the call is an MCP add the policy sends to review, which the hook decides locally
and answers with a denial and an approval request. A platform runs on a loopback port with the device token set, but the hook reaches
it only for an artifact with a digest, and a device cannot resolve an MCP server's digest (and a package's needs the registry, which
a test has none of), so the platform's round trip is not inside these thousand processes. It is measured beside them: 1,000 real
`POST /v1/decide` round trips from this device's transport to the same server. The test asserts the p95 of the processes plus the p95
of the round trip is under the budget, which is above the p95 of a call that makes both. The platform's own work is the backend's
(about 4 ms p95 for `decide`); the server here only answers."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
from kits.bundle_kit import Kit, Platform
from unit.cli.command_table.test_fast_start import Fresh
from unit.cli.test_policy_pull import Pull, Site

CALLS = int(os.environ.get("CORDON_HOOK_CALLS", "1000"))
BUDGET_S = 0.300
ADD = "claude mcp add files -- npx -y @acme/files"
REVIEW = [
    {
        "id": "review",
        "tier": "require",
        "then": "review",
        "reason": "R700",
        "when": {"subject.kind": "mcp_server"},
    }
]


class FakePlatform:
    """A platform on a loopback port: it answers `/v1/decide` with no signed answer, and counts what it was asked."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(size)
                outer.asked.append(self.path)
                body = json.dumps({"answers": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> FakePlatform:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


class Installed:
    """The scanner as an installed one is: its files on a local disk, not on the test run's bind mount, where every import's file lookups
    cost many times what they do for a user. Copied once, into the system's temporary folder."""

    @staticmethod
    def path() -> Path:
        import cordon_scanner

        target = Path(tempfile.gettempdir()) / f"cordon-installed-{os.getpid()}"
        if not target.exists():
            source = Path(cordon_scanner.__file__).parent
            shutil.copytree(
                source, target / "cordon_scanner", ignore=shutil.ignore_patterns("__pycache__")
            )
        return target


class Device:
    @staticmethod
    def pulled(config: Path) -> None:
        """The device store, pulled from a signed bundle that is valid now and sends an MCP add to review."""
        platform = Platform()
        issued = datetime.now(UTC) - timedelta(hours=1)
        expires = issued + timedelta(days=30)
        bundle = platform.publish(
            Kit.compiled(1, expires, on_incomplete={"*": "block"}, rules=REVIEW),
            issued=issued,
            expires=expires,
        )
        store = config / STORE_FOLDER
        store.parent.mkdir(parents=True, exist_ok=True)
        assert (
            Pull.run(
                config, platform, Site([bundle]), minutes=0, now=datetime.now(UTC), store=store
            )
            == 0
        )

    @staticmethod
    def call(
        config: Path, url: str, bytecode: bool = True, agent: str = "claude-code"
    ) -> tuple[float, int, str]:
        environment = Fresh.keyed(
            config,
            {
                **Fresh.clean_environment(),
                "CORDON_CONFIG_DIR": str(config),
                "CORDON_CLOUD_URL": url,
                "CORDON_DEVICE_TOKEN": "device-token",
                "CORDON_CACHE_DIR": str(config / "cache"),
                "PYTHONPYCACHEPREFIX": str(config / "pyc"),
                "PYTHONPATH": str(Installed.path()),
            },
        )
        environment.pop(
            "PYTHONDONTWRITEBYTECODE", None
        )  # the test run sets it; an installed scanner has its bytecode
        if not bytecode:
            environment.pop("PYTHONPYCACHEPREFIX")
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
        hook_input = json.dumps(Device.hook_input(agent))
        started = time.perf_counter()
        done = subprocess.run(
            [sys.executable, "-m", "cordon_scanner", "agent", "hook", "--format", agent],
            input=hook_input,
            capture_output=True,
            text=True,
            env=environment,
            check=False,
            timeout=30,
        )
        return time.perf_counter() - started, done.returncode, done.stdout

    @staticmethod
    def hook_input(agent: str) -> dict[str, Any]:
        """The same MCP add, in the form each agent's hook sends it (Codex's and Claude Code's are one shape)."""
        if agent == "cursor":
            return {"command": ADD, "cwd": "/work", "hook_event_name": "beforeShellExecution"}
        if agent == "gemini-cli":
            return {"tool_name": "run_shell_command", "tool_input": {"command": ADD}}
        return {
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": ADD},
        }

    @staticmethod
    def denied(agent: str, out: str) -> bool:
        """Whether the answer is the agent's own deny."""
        answer = json.loads(out)
        if agent == "cursor":
            return bool(answer["permission"] == "deny")
        if agent == "gemini-cli":
            return bool(answer["decision"] == "deny")
        return bool(answer["hookSpecificOutput"]["permissionDecision"] == "deny")

    @staticmethod
    def p95(values: list[float]) -> float:
        return sorted(values)[int(0.95 * len(values)) - 1]

    @staticmethod
    def round_trip(url: str) -> float:
        from cordon_scanner.cloud.transport import CloudTransport

        started = time.perf_counter()
        response = CloudTransport.request(
            "POST", f"{url}/v1/decide", json_body={"artifacts": []}, token="device-token"
        )
        assert response.status == 200
        return time.perf_counter() - started


class TestTheWholeHookCall:
    def test_one_call_is_decided_by_the_device_and_denied_with_an_approval_request(
        self, tmp_path: Path
    ) -> None:
        Device.pulled(tmp_path)
        with FakePlatform() as platform:
            _, code, out = Device.call(tmp_path, platform.url)
        assert code == 0, out
        answer = json.loads(out)["hookSpecificOutput"]
        assert (
            answer["permissionDecision"] == "deny" and "R700" in answer["permissionDecisionReason"]
        )
        assert "approval request was created" in answer["permissionDecisionReason"]

    @pytest.mark.slow
    @pytest.mark.perf
    @pytest.mark.parametrize("bytecode", [True, False], ids=["as_installed", "no_bytecode"])
    def test_p95_over_a_thousand_whole_calls_is_under_the_budget(
        self, tmp_path: Path, bytecode: bool, record_property: Any
    ) -> None:
        """As installed (bytecode compiled, the way pip installs it) the budget holds over 1,000 calls. With no bytecode (a read-only
        install that cannot cache it, 50 calls) the p95 is only reported: it is the cost of compiling the modules on every start."""
        Device.pulled(tmp_path)
        Fresh.deliver_packs(tmp_path)  # a device in use holds a delivered rule-pack set
        calls = CALLS if bytecode else min(CALLS, 50)
        took: list[float] = []
        with FakePlatform() as platform:
            Device.call(
                tmp_path, platform.url, bytecode
            )  # the first start fills the bytecode cache; it is not one of the calls
            for _ in range(calls):
                seconds, code, _ = Device.call(tmp_path, platform.url, bytecode)
                assert code == 0
                took.append(seconds)
            trips = [Device.round_trip(platform.url) for _ in range(calls)]
        assert len(platform.asked) == calls
        p95 = Device.p95(took) + Device.p95(trips)
        record_property("p95_ms", round(p95 * 1000))
        print(
            f"p95 {p95 * 1000:.0f} ms over {calls} calls ({'as installed' if bytecode else 'no bytecode'})"
        )
        if bytecode:
            assert p95 < BUDGET_S, (
                f"p95 {p95 * 1000:.0f} ms (processes plus the platform round trip)"
            )

    @pytest.mark.slow
    @pytest.mark.perf
    @pytest.mark.parametrize("agent", ["cursor", "gemini-cli", "codex"])
    def test_p95_over_a_thousand_whole_calls_of_each_other_agent_is_under_the_budget(
        self, tmp_path: Path, agent: str, record_property: Any
    ) -> None:
        """BP-2-3: the same measurement for each agent's own hook format (Claude Code's is the test above): 1,000 whole calls as installed
        with a delivered rule-pack set, each answered with that agent's deny, plus the platform round trip."""
        Device.pulled(tmp_path)
        Fresh.deliver_packs(tmp_path)
        took: list[float] = []
        with FakePlatform() as platform:
            Device.call(tmp_path, platform.url, True, agent)
            for _ in range(CALLS):
                seconds, code, out = Device.call(tmp_path, platform.url, True, agent)
                assert code == 0
                assert Device.denied(agent, out), out
                took.append(seconds)
            trips = [Device.round_trip(platform.url) for _ in range(CALLS)]
        p95 = Device.p95(took) + Device.p95(trips)
        record_property("p95_ms", round(p95 * 1000))
        print(f"BP-2-3 {agent}: p95 {p95 * 1000:.0f} ms over {CALLS} calls (as installed)")
        assert p95 < BUDGET_S, (
            f"{agent}: p95 {p95 * 1000:.0f} ms (processes plus the platform round trip)"
        )
