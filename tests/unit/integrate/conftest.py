"""A scanner release new enough for every generated capability, for the tests that exercise them."""

from __future__ import annotations

import pytest

import cordon_scanner.version
from cordon_scanner.integrate.pin import ScannerPin

RELEASE = "0.8.0"
PIN = ScannerPin(RELEASE, ("a" * 64, "b" * 64))


@pytest.fixture
def current_release(monkeypatch: pytest.MonkeyPatch) -> ScannerPin:
    """This scanner is 0.8.0 and carries its own pin."""
    monkeypatch.setattr(cordon_scanner.version, "__version__", RELEASE)
    monkeypatch.setattr(ScannerPin, "packaged", classmethod(lambda cls: PIN))
    return PIN
