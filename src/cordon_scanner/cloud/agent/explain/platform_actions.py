"""What a person can do about a block, as the platform says it: each action's label and its console link, or why it is not available.

The platform's explanation of a blocked decision carries `actions`: an exception, a false-positive report and an allowed version, each
`{available: true, label, console_url}` (an absolute link on the tenant's console) or `{available: false, label, why}`. The scanner
prints exactly that. It never makes a console address of its own, from the platform's API base or from anything else: a link it
was not given is a link that may not exist. A link that is not https, or holds a character that could break out of a line, is not
printed."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, ClassVar, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Mapping


class Action(NamedTuple):
    label: str
    link: str | None
    why: str | None


class PlatformActions:
    ORDER: ClassVar[tuple[str, ...]] = ("exception", "false_positive_report", "allowed_version")
    URL: ClassVar[re.Pattern[str]] = re.compile(
        r"https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%:@!$&'*+,;=?#-]*)?"
    )
    CONTROL: ClassVar[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
    MAX_TEXT: ClassVar[int] = 300

    @classmethod
    def of(cls, explanation: object) -> list[Action]:
        """The actions the explanation gives, in the order a person reads them; none for anything that is not an explanation of a block."""
        actions = explanation.get("actions") if isinstance(explanation, dict) else None
        if not isinstance(actions, dict):
            return []
        found: list[Action] = []
        for name in cls.ORDER:
            action = actions.get(name)
            made = cls._one(action) if isinstance(action, dict) else None
            if made is not None:
                found.append(made)
        return found

    @classmethod
    def lines(cls, explanation: object) -> list[str]:
        """`  <label>: <console link>` or `  <label>: <why>` for each action."""
        return [f"  {a.label}: {a.link or a.why}" for a in cls.of(explanation)]

    @classmethod
    def _one(cls, action: Mapping[str, Any]) -> Action | None:
        label = cls._text(action.get("label"))
        if label is None:
            return None
        if action.get("available") is True:
            link = action.get("console_url")
            if isinstance(link, str) and cls.URL.fullmatch(link):
                return Action(label, link, None)
            return None
        why = cls._text(action.get("why"))
        return Action(label, None, why) if action.get("available") is False and why else None

    @classmethod
    def _text(cls, value: object) -> str | None:
        if not isinstance(value, str):
            return None
        flat = " ".join(cls.CONTROL.sub(" ", value).split())[: cls.MAX_TEXT]
        return flat or None


__all__ = ["Action", "PlatformActions"]
