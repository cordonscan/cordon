"""The registry tests raise `HTTPError`s built over an in-memory body and drop them. Each holds a temporary-file closer
that warns when it is cleaned up unclosed, and under `filterwarnings = error` that warning surfaces as an unraisable
error in whichever test the collector happens to run next on the worker (seen on Windows: an unrelated test failing with
`HTTPError 502: 'status'`). The error is collected here, at the end of the test that made it, with that one warning
ignored, so a later test is never the one blamed."""

from __future__ import annotations

import gc
import warnings
from collections.abc import Iterator

import pytest


class Unclosed:
    @staticmethod
    def collected() -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            gc.collect()


@pytest.fixture(autouse=True)
def _the_errors_a_test_dropped_are_collected_in_that_test(
    request: pytest.FixtureRequest,
) -> Iterator[None]:
    yield
    if "registries" in request.node.path.parts:
        Unclosed.collected()
