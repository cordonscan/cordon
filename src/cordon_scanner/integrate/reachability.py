"""Whether an address answers: one HTTPS request to its root, nothing sent but the request itself.

Kept apart from everything that reads settings or credentials, so the only thing that reaches the
network is an address the caller already chose.
"""

from __future__ import annotations

import urllib.error
import urllib.request


class Reachability:
    TIMEOUT = 10.0

    @classmethod
    def status(cls, host: str) -> tuple[bool, str]:
        """(answered, what happened) for `https://<host>/`."""
        try:
            with urllib.request.urlopen(f"https://{host}/", timeout=cls.TIMEOUT) as response:
                return True, f"answering (HTTP {response.status})"
        except urllib.error.HTTPError as exc:
            exc.close()
            return True, f"answering (HTTP {exc.code})"
        except (urllib.error.URLError, OSError) as exc:
            return False, f"not reachable: {exc}"


__all__ = ["Reachability"]
