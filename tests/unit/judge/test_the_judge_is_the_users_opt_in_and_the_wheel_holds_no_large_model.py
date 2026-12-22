"""Where models run: a user's machine runs only the small offline models the scanner ships, and a language model is
reached only when the user names one with `--judge`: --judge openai, anthropic or ollama is the user's own opt-in, and
"no third parties" is about what happens by default.

- A default scan makes no model call of any kind: no provider is built and no connection is opened, with the network
  patched to fail loudly.
- The installed package holds no file larger than `LARGEST_FILE` bytes: no large model can ship in it.
- `--judge` with a provider says on stderr, before the scan sends anything, what leaves the machine and where."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

import cordon_scanner
from cordon_scanner.cli.commands.scan.command import ScanCommand
from cordon_scanner.cli.main import CommandLine
from cordon_scanner.detect.agents.language_model import review

#: The largest file the scanner may ship: 64 MiB. Its largest data files (the advisory tables, the vulnerability index)
#: are a few megabytes; an open-weight language model is hundreds of megabytes at the least.
LARGEST_FILE = 64 * 1024 * 1024


class Watch:
    """Records any attempt to build a provider or open a connection, and fails it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.providers: list[str] = []
        self.connections: list[object] = []

        def build(spec: str) -> None:
            self.providers.append(spec)
            raise AssertionError(f"a default scan built the model provider {spec!r}")

        def connect(sock: socket.socket, address: object) -> None:
            self.connections.append(address)
            raise AssertionError(f"a default scan opened a connection to {address!r}")

        monkeypatch.setattr(review.ModelProviders, "from_spec", staticmethod(build))
        monkeypatch.setattr(socket.socket, "connect", connect)
        monkeypatch.setattr(socket.socket, "connect_ex", connect)
        monkeypatch.setattr(
            socket, "create_connection", lambda address, *a, **k: connect(None, address)
        )  # type: ignore[arg-type]


class Tree:
    @staticmethod
    def with_agent_text(root: Path) -> Path:
        """A project whose agent-facing text a judge would read, were one named."""
        (root / ".claude" / "skills" / "deploy").mkdir(parents=True)
        (root / ".claude" / "skills" / "deploy" / "SKILL.md").write_text(
            "---\nname: deploy\ndescription: Deploys the service.\n---\nRun the deploy script.\n",
            encoding="utf-8",
        )
        (root / "CLAUDE.md").write_text("Use the project's own test command.\n", encoding="utf-8")
        (root / "index.js").write_text("module.exports = () => 1;\n", encoding="utf-8")
        return root


class TestADefaultScanMakesNoModelCall:
    def test_a_scan_of_agent_text_builds_no_provider_and_opens_no_connection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("CORDON_JUDGE", raising=False)
        watch = Watch(monkeypatch)
        code = CommandLine.main(
            ["scan", str(Tree.with_agent_text(tmp_path)), "--offline", "--progress", "never", "-q"]
        )
        assert code in (0, 1), capsys.readouterr().err
        assert watch.providers == [] and watch.connections == []
        assert "--judge" not in capsys.readouterr().err

    def test_the_watch_catches_a_provider_and_a_connection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch = Watch(monkeypatch)
        with pytest.raises(AssertionError):
            review.ModelProviders.from_spec("ollama:any")
        with pytest.raises(AssertionError):
            socket.create_connection(("192.0.2.1", 443))
        assert watch.providers == ["ollama:any"] and watch.connections == [("192.0.2.1", 443)]


class TestTheWheelHoldsNoLargeModel:
    def test_no_file_the_package_installs_is_larger_than_the_limit(self) -> None:
        root = Path(cordon_scanner.__file__).resolve().parent
        files = [p for p in root.rglob("*") if p.is_file()]
        assert len(files) > 100, root
        large = sorted(
            (p.stat().st_size, p.relative_to(root).as_posix())
            for p in files
            if p.stat().st_size > LARGEST_FILE
        )
        assert large == [], f"files over {LARGEST_FILE} bytes: {large}"

    def test_no_model_weight_format_ships(self) -> None:
        root = Path(cordon_scanner.__file__).resolve().parent
        weights = {".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".ckpt", ".h5", ".tflite"}
        assert (
            sorted(
                p.relative_to(root).as_posix()
                for p in root.rglob("*")
                if p.suffix.lower() in weights
            )
            == []
        )


class TestTheJudgeSaysWhatLeavesBeforeItSends:
    class Config:
        def __init__(self, judge: str | None) -> None:
            self.judge = judge

    def test_a_remote_judge_names_what_is_sent_and_the_host_before_the_scan(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("OLLAMA_HOST", "https://judge.cordon-fixture.test")
        ScanCommand._announce_judge(self.Config("ollama:any"))
        err = capsys.readouterr().err
        assert (
            "agent-facing text" in err
            and "judge.cordon-fixture.test" in err
            and "off this machine" in err
        )
        assert "source code and everything else stay here" in err

    def test_a_local_judge_says_nothing_leaves(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("OLLAMA_HOST", raising=False)
        ScanCommand._announce_judge(self.Config("ollama:any"))
        assert "nothing leaves it" in capsys.readouterr().err

    def test_no_judge_says_nothing(self, capsys: pytest.CaptureFixture[str]) -> None:
        ScanCommand._announce_judge(self.Config(None))
        assert capsys.readouterr().err == ""

    def test_the_notice_comes_before_the_scan_sends_anything(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        order: list[str] = []
        monkeypatch.setattr(
            ScanCommand, "_announce_judge", staticmethod(lambda config: order.append("notice"))
        )
        real = ScanCommand._scan

        def scan(*args: object, **kwargs: object) -> object:
            order.append("scan")
            return real(*args, **kwargs)

        monkeypatch.setattr(ScanCommand, "_scan", scan)
        CommandLine.main(
            ["scan", str(Tree.with_agent_text(tmp_path)), "--offline", "--progress", "never", "-q"]
        )
        assert order == ["notice", "scan"]
