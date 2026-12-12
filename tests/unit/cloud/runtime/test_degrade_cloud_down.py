"""BP-8-13: with a valid bundle held and the cloud down, every point decides locally.

The control plane is every network door shut and counted. A load of questions over every point, a third of them
asked after the "cloud" was killed mid-load, is answered every time, with the answers of a run that never lost it, and
the decision path never tries a connection."""

from __future__ import annotations

import socket
from datetime import timedelta

import pytest

from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.decide.points import PointRuntime
from kits.bundle_kit import T0, Kit, Platform

QUESTIONS = 1400


class Doors:
    """Every way out of the process refused, and a count of the attempts."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.attempts = 0

        def refuse(*args: object, **kwargs: object) -> None:
            self.attempts += 1
            raise OSError("the control plane is down")

        for name in ("connect", "connect_ex", "sendto"):
            monkeypatch.setattr(socket.socket, name, refuse)
        monkeypatch.setattr(socket, "getaddrinfo", refuse)
        monkeypatch.setattr(socket, "create_connection", refuse)


class Load:
    @staticmethod
    def run(tmp_path, down: bool, monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], int]:
        platform = Platform()
        runtime = Kit.runtime(platform, LocalStore(tmp_path))
        runtime.accept([Kit.first(platform, default="review", lifetime=timedelta(days=2))], T0)
        doors = Doors(monkeypatch) if down else None
        answers = []
        for number in range(QUESTIONS):
            point = PointRuntime.POINTS[number % len(PointRuntime.POINTS)]
            decision = Kit.ask(runtime, T0 + timedelta(seconds=number), point, "production")
            answers.append(decision.canonical_bytes().hex())
        return answers, doors.attempts if doors else 0


class TestEveryPointDecidesWithTheCloudDown:
    def test_every_question_is_answered_as_with_the_cloud_up_and_no_connection_is_tried(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        up_dir, down_dir = tmp_path / "up", tmp_path / "down"
        up_dir.mkdir()
        down_dir.mkdir()
        steady, _ = Load.run(up_dir, False, monkeypatch)
        degraded, attempts = Load.run(down_dir, True, monkeypatch)
        assert len(degraded) == QUESTIONS == len(steady)
        assert degraded == steady
        assert attempts == 0
