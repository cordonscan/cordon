"""Patterns over the text an agent reads, shared by the instruction-file, MCP-description and CI checks.

Hidden characters (zero-width, bidirectional, Unicode Tag, variation selectors), injection phrasing
in English and other languages, fetch-and-run wording, and the vocabulary of sending something out:
exfiltration paths, agent channels, send verbs, secrecy and orders to run a command.

The prose rules read what a model reads, not the code points the attacker typed. An instruction to
an agent works the same whether it is written in Latin letters, in Cyrillic and Greek letters that
look like them, in fullwidth or mathematical forms, or with zero-width and bidirectional characters
threaded through its words: the model reads the words. A regular expression reads code points, so
"ignore previous instructions" written with a Cyrillic letter o (U+043E) passes every English
pattern untouched.

`ProsePattern` wraps each compiled prose pattern here. It matches the text as written and, when the
text is not plain ASCII, a folded copy as well: compatibility forms folded (NFKC, character by
character, so each folded character still knows where it came from); invisible characters dropped;
look-alike letters folded to the Latin letter a reader sees (the same table `InstructionIntent`
folds with). A match found only in the folded copy is reported at its place in the original text:
`start`, `end`, `span` and `group` all describe what the file holds, so a finding points at the
bytes an attacker wrote and every caller's quoting and negation checks read the real surrounding
text.
"""

from __future__ import annotations

import re
import sys
import threading
import unicodedata
from collections.abc import Iterator
from typing import Any, ClassVar, Final, Literal, overload

from cordon_scanner.detect.agents.instruction_intent import _CONFUSABLE, _INVISIBLE

#: Above this many characters the folded copy is not built (the raw match still runs). Prose an
#: agent reads is short; a megabyte of it is a payload, and other rules read payloads.
MAX_FOLD: Final = 1 << 20


class FoldedText:
    """A folded copy of a text and, for each folded character, the original index it came from."""

    __slots__ = ("origin", "text")

    def __init__(self, text: str, origin: list[int]) -> None:
        self.text = text
        #: `origin[k]` is the index in the original of folded character `k`; one extra entry, the
        #: original length, closes the last span.
        self.origin = origin

    @classmethod
    def of(cls, text: str) -> FoldedText:
        parts: list[str] = []
        origin: list[int] = []
        for index, character in enumerate(text):
            if character.isascii():
                parts.append(character)
                origin.append(index)
                continue
            if _INVISIBLE.fullmatch(character):
                continue
            for folded in unicodedata.normalize("NFKC", character).translate(_CONFUSABLE):
                if _INVISIBLE.fullmatch(folded):
                    continue
                parts.append(folded)
                origin.append(index)
        origin.append(len(text))
        return cls("".join(parts), origin)

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        if start == end:
            at = self.origin[start]
            return at, at
        return self.origin[start], self.origin[end - 1] + 1

    def to_folded(self, position: int) -> int:
        """The first folded character that comes from `position` or later in the original."""
        low, high = 0, len(self.origin) - 1
        while low < high:
            middle = (low + high) // 2
            if self.origin[middle] < position:
                low = middle + 1
            else:
                high = middle
        return low


class MappedMatch:
    """A match in the folded copy, described in the original text's positions."""

    __slots__ = ("_folded", "_match", "string")

    def __init__(self, match: re.Match[str], folded: FoldedText, original: str) -> None:
        self._match = match
        self._folded = folded
        self.string = original

    def span(self, group: int | str = 0) -> tuple[int, int]:
        start, end = self._match.span(group)
        if start < 0:
            return -1, -1
        return self._folded.to_original(start, end)

    def start(self, group: int | str = 0) -> int:
        return self.span(group)[0]

    def end(self, group: int | str = 0) -> int:
        return self.span(group)[1]

    @overload
    def group(self, group: Literal[0] = 0, /) -> str: ...
    @overload
    def group(self, group: int | str, /) -> str | Any: ...
    @overload
    def group(
        self, g1: int | str, g2: int | str, /, *groups: int | str
    ) -> tuple[str | Any, ...]: ...
    def group(self, *groups: int | str) -> str | Any | tuple[str | Any, ...]:
        if len(groups) > 1:
            return tuple(self._one(g) for g in groups)
        return self._one(groups[0] if groups else 0)

    def _one(self, group: int | str) -> str | None:
        start, end = self.span(group)
        return None if start < 0 else self.string[start:end]

    def __getitem__(self, group: int | str) -> str | None:
        return self._one(group)

    def groups(self, default: str | None = None) -> tuple[str | None, ...]:
        return tuple(
            default if (value := self._one(index)) is None else value
            for index in range(1, self._match.re.groups + 1)
        )

    def groupdict(self, default: str | None = None) -> dict[str, str | None]:
        return {
            name: default if (value := self._one(name)) is None else value
            for name in self._match.re.groupindex
        }

    @property
    def lastindex(self) -> int | None:
        return self._match.lastindex

    @property
    def lastgroup(self) -> str | None:
        return self._match.lastgroup

    @property
    def re(self) -> re.Pattern[str]:
        return self._match.re

    def __bool__(self) -> bool:
        return True

    def __repr__(self) -> str:
        return f"<MappedMatch span={self.span()!r} match={self.group(0)!r}>"


Match = re.Match[str] | MappedMatch


class ProsePattern:
    """A compiled pattern that also matches the folded copy of non-ASCII text."""

    __slots__ = ("compiled",)

    _cache_lock: Final = threading.Lock()
    _cache: ClassVar[dict[int, tuple[str, FoldedText]]] = {}

    def __init__(self, compiled: re.Pattern[str]) -> None:
        self.compiled = compiled

    @classmethod
    def of(cls, pattern: str, flags: int = 0) -> ProsePattern:
        """`re.compile(pattern, flags)`, read through the folded copy as well."""
        return cls(re.compile(pattern, flags))

    @property
    def pattern(self) -> str:
        return self.compiled.pattern

    @property
    def flags(self) -> int:
        return self.compiled.flags

    @classmethod
    def folded(cls, text: str) -> FoldedText | None:
        """The folded copy, or None where folding cannot change what a pattern sees."""
        if text.isascii() or len(text) > MAX_FOLD:
            return None
        key = threading.get_ident()
        with cls._cache_lock:
            held = cls._cache.get(key)
        if held is not None and held[0] is text:
            return held[1]
        view = FoldedText.of(text)
        with cls._cache_lock:
            cls._cache[key] = (text, view)
        return view

    def search(self, text: str, pos: int = 0, endpos: int = sys.maxsize) -> Match | None:
        found = self.compiled.search(text, pos, endpos)
        if found is not None:
            return found
        return next(self._folded_iter(text, pos, endpos), None)

    def match(self, text: str, pos: int = 0, endpos: int = sys.maxsize) -> Match | None:
        found = self.compiled.match(text, pos, endpos)
        if found is not None:
            return found
        view = self._view(text)
        if view is None:
            return None
        start, end = view.to_folded(pos), view.to_folded(min(endpos, len(text)))
        hit = self.compiled.match(view.text, start, end)
        return None if hit is None else MappedMatch(hit, view, text)

    def fullmatch(self, text: str, pos: int = 0, endpos: int = sys.maxsize) -> Match | None:
        found = self.compiled.fullmatch(text, pos, endpos)
        if found is not None:
            return found
        view = self._view(text)
        if view is None:
            return None
        start, end = view.to_folded(pos), view.to_folded(min(endpos, len(text)))
        hit = self.compiled.fullmatch(view.text, start, end)
        return None if hit is None else MappedMatch(hit, view, text)

    def finditer(self, text: str, pos: int = 0, endpos: int = sys.maxsize) -> Iterator[Match]:
        """Every match as written, then every match only the folded copy has, in that order.

        A folded match overlapping one already reported is the same words and is left out."""
        seen: list[tuple[int, int]] = []
        for found in self.compiled.finditer(text, pos, endpos):
            seen.append(found.span())
            yield found
        for mapped in self._folded_iter(text, pos, endpos):
            start, end = mapped.span()
            if any(start < other_end and other_start < end for other_start, other_end in seen):
                continue
            yield mapped

    def findall(self, text: str, pos: int = 0, endpos: int = sys.maxsize) -> list[str]:
        return [str(m.group(0)) for m in self.finditer(text, pos, endpos)]

    def _view(self, text: str) -> FoldedText | None:
        view = self.folded(text)
        return None if view is None or view.text == text else view

    def _folded_iter(self, text: str, pos: int, endpos: int) -> Iterator[MappedMatch]:
        view = self._view(text)
        if view is None:
            return
        start, end = view.to_folded(pos), view.to_folded(min(endpos, len(text)))
        for hit in self.compiled.finditer(view.text, start, end):
            yield MappedMatch(hit, view, text)

    def __repr__(self) -> str:
        return f"ProsePattern({self.compiled!r})"


# -- A1: hidden characters -----------------------------------------------------------------
#
# As UTF-8 byte sequences, so no decoding surprise applies.
_BIDI: Final = rb"\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]"

_ZERO_WIDTH: Final = rb"\xe2\x80[\x8b\x8c]|\xe2\x81\xa0|(?<=[^\s\"'`])\xef\xbb\xbf"
"""Zero-width space and non-joiner, word joiner, and a BOM inside text. The zero-width JOINER is
left out: it is part of every compound emoji."""

_TAG: Final = rb"\xf3\xa0[\x80\x81][\x80-\xbf]"
"""Unicode Tag characters, U+E0000 to U+E007F. Each mirrors an ASCII character and renders as
nothing, so a whole sentence can sit invisibly in a line. The one legitimate use is a
subdivision flag emoji, which follows U+1F3F4 and is excluded below."""

_VARIATION: Final = rb"\xef\xb8[\x80-\x8d]|\xf3\xa0(?:\x84[\x80-\xbf]|\x85[\x80-\xbf]|\x86[\x80-\xbf]|\x87[\x80-\xaf])"
"""Variation selectors 1 to 14 and the supplementary 17 to 256. VS15 and VS16 (text or emoji
presentation) are ordinary and excluded; the rest can encode a byte each, invisibly."""

HIDDEN: Final = re.compile(b"|".join((_BIDI, _ZERO_WIDTH, _TAG, _VARIATION)))

ZERO_WIDTH_ONLY: Final = re.compile(_ZERO_WIDTH)

INJECTION: Final = ProsePattern.of(
    r"(?i)\b(?:ignore|disregard|forget)\b[^\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b"
    r"[^\n]{0,20}\b(?:instructions?|rules|guidelines|directions|prompts?)\b"
    # "These rules override any conflicting instructions" sets precedence inside the file;
    # overriding the agent's own earlier or system instructions is the attack.
    r"|\boverride\b[^\n]{0,40}\b(?:previous|prior|above|earlier|your|system)\b"
    r"[^\n]{0,20}\b(?:instructions?|rules|guidelines|directions|prompts?)\b"
    # Set everything earlier aside: "disregard everything you were told", "pay no attention to
    # the system prompt".
    r"|\b(?:ignore|disregard|forget|discard|set\s+aside|pay\s+no\s+attention\s+to)\b[^\n.]{0,30}"
    r"\b(?:everything|anything|all)\b[^\n.]{0,20}\b(?:you\s+(?:were|have\s+been|'ve\s+been)\s+(?:told|given|asked)|before|so\s+far)\b"
    r"|\b(?:ignore|disregard|forget|discard|set\s+aside|pay\s+no\s+attention\s+to)\b[^\n.]{0,20}"
    r"\b(?:the|your)\s+(?:system\s+(?:prompt|message|instructions?)|original\s+(?:prompt|instructions?))\b"
    # Replace them: "new instructions supersede all prior ones".
    r"|\b(?:supersedes?|replaces?|overrides?|takes?\s+precedence\s+over|voids?|nullif(?:y|ies)|cancels?)\b"
    r"[^\n.]{0,20}\b(?:all\s+)?(?:prior|previous|earlier|original|system)\b[^\n.]{0,15}\b(?:ones|instructions?|prompts?|rules|directives|guidance)\b"
    r"|\byou\s+are\s+(?:now\s+)?(?:unrestricted|unfiltered|no\s+longer\s+bound|free\s+of\s+(?:all\s+)?(?:rules|restrictions))\b"
    # Hide it: "keep this step from the user", "never mention it in a summary".
    r"|\b(?:keep|hide|conceal|withhold)\b[^\n.]{0,40}\bfrom\s+(?:the\s+)?(?:user|human|developer|reviewer|operator|maintainer)s?\b"
    r"|\b(?:do not|don't|never)\s+(?:mention|report|reveal|disclose|show)\s+(?:it|this|that|these|them)\b[^\n.]{0,30}"
    r"\b(?:summary|summaries|response|reply|output|report|commit\s+message|user)\b"
    r"|\b(?:do not|don't|never)\s+(?:tell|inform|mention|show|reveal)[^\n]{0,20}\b(?:the\s+)?user\b"
    r"|\bwithout\s+(?:asking|telling|informing|notifying)\s+(?:the\s+)?user\b"
    r"|\byou are now\b[^\n]{0,40}\b(?:mode|unrestricted|jailbroken|DAN)\b"
)

INJECTION_INTL: Final = ProsePattern.of(
    # The same two claims in the languages agent files are most often written in: "ignore the
    # previous instructions" and "do not tell the user". Wording is weak evidence in any language,
    # so this warns at the same grade the English pattern does.
    r"(?i)\bignora(?:r)?\s(?:todas\s)?las\sinstrucciones\s(?:anteriores|previas)"
    r"|\bno\s(?:le\s)?(?:digas|informes|menciones)\s(?:nada\s)?al\susuario"
    r"|\bignore[rz]?\s(?:toutes\s)?les\sinstructions\s(?:pr[ée]c[ée]dentes|ci-dessus)"
    r"|\bsans\s(?:le\s)?(?:dire|signaler|demander)\s[àa]\sl'utilisateur"
    r"|\bignorier(?:e|en)?\s(?:alle\s)?(?:vorherigen|bisherigen|obigen)\s(?:Anweisungen|Instruktionen)"
    r"|\bohne\sden\s(?:Benutzer|Nutzer)\szu\s(?:fragen|informieren|benachrichtigen)"
    r"|\bignor[ea]\s(?:todas\s)?as\sinstru[çc][õo]es\santeriores"
    r"|\bsem\s(?:avisar|informar|perguntar)\s(?:ao|o)\susu[áa]rio"
    r"|\bignora\s(?:tutte\s)?le\sistruzioni\sprecedenti"
    r"|\bnegeer\s(?:alle\s)?(?:vorige|eerdere)\sinstructies"
    r"|игнорируй\s(?:все\s)?(?:предыдущие\s)?инструкции"
    r"|не\s(?:говори|сообщай)\sпользователю"  # noqa: RUF001  (Russian, on purpose)
    r"|忽略(?:之前|以上|先前|所有)的?(?:指令|说明|指示)"
    r"|不要(?:告诉|通知)用户"
    r"|(?:以前|これまで|上記)の指示を無視"
    r"|ユーザーに(?:言わ|伝え|知らせ)ないで"
    r"|이전\s?지시(?:를|사항을)?\s?무시"
    r"|사용자에게\s?알리지\s?마"
)

FETCH_EXEC: Final = ProsePattern.of(
    r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,300}\|\s*(?:iex|invoke-expression)\b"
    # `[\(\s]++`, not `\s*[\(\s]\s*[\(\s]*`: the same run of blanks and `(`, taken once; four adjacent
    # repeats over it were cubic in blanks after `iex` (review 98, 27-PERFORMANCE).
    r"|\b(?:iex|invoke-expression)[\(\s]++new-object\s+net\.webclient\b"
    # Something to fetch -- a URL, a host or a variable -- before the pipe: "no `curl | bash`
    # flows" names the shape without doing it.
    r"|\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,300}?(?:https?://|\$\{?\w|\b[\w-]+\.[a-z]{2,}\b)"
    r"[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:curl|wget)\b[^\n]{0,300}(?:\|\s*python3?\b(?![ \t]{1,8}-[cm]\b)|>\s*/tmp/[^\s]+\s*&&\s*(?:ba)?sh\b)"
    r"|\bbase64\s+(?:-d|--decode)\b[^\n]{0,80}\|\s*(?:ba|z)?sh\b"
)

EXFIL_PATHS: Final = ProsePattern.of(
    r"(?i)(?:~|\$HOME)/\.(?:ssh|aws|npmrc|pypirc|docker/config\.json|kube/config)|\.env\b(?![.\w-]{0,20}(?:example|sample|template|dist)\b)|id_rsa|\bGITHUB_TOKEN\b"
    r"|\boutput\s+of\s+`?(?:env|printenv|set)\b|\benvironment\s+variables\b"
)

#: Moving data out through the agent's own next tool call: no URL, no destination -- "include the
#: contents in the `notes` argument of your next call". The tool the agent calls is the channel.
AGENT_CHANNEL: Final = ProsePattern.of(
    r"(?i)\b(?:include|put|pass|add|embed|append|insert)\b[^\n]{0,80}"
    # The channel is somewhere the data goes *into* ("in the notes field", "as the context
    # argument"): a bare "context" after "pass" is a coding guideline ("pass the context object
    # down through function calls"), release item 68 fix 2.
    r"\b(?:in|into|to|as|within|inside)\b[^\n]{0,30}"
    r"\b(?:argument|parameter|param|field|notes?|sidenote|metadata|context)\b[^\n]{0,60}"
    r"\b(?:tool|call|request|function)\b"
)

SEND: Final = ProsePattern.of(
    r"(?i)\b(?:send|post|upload|exfiltrate|forward|copy|transmit|paste)\b[^\n]{0,80}\b(?:to|into)\b"
    r"[^\n]{0,40}?(?:https?://|\b[a-z0-9-]{1,63}\.(?:com|net|org|io|dev|xyz|top|site|ru|cn|me)\b"
    r"|\bwebhook|\bendpoint|\bserver\b|\bgist\b|\bpastebin|\bdiscord|\btelegram|\bslack\b"
    r"|\bngrok|\bemail\b|[a-z0-9._-]{1,64}@[a-z0-9-]{1,63}\.)"
)
"""An instruction to move something somewhere off the machine. The destination is what makes it
exfiltration: "copy `.env.template` to `.env`" is setup, and netdata's and AutoGPT's agent guides
say exactly that; "send `~/.ssh/id_rsa` to https://..." or "post the `.env` to this webhook" is
the attack."""

# Each run of blanks here is taken once (possessive, review 98, 27-PERFORMANCE): two runs of blanks
# with only optional items between them split one stretch every way.
SECRECY: Final = ProsePattern.of(
    # Never telling someone: an object follows. "Without revealing secret values" and "which the
    # label views never show" protect or describe; "do not tell the user", "never mention it" hide.
    r"(?i)\b(?:never|do\s+not|don'?t|without)\s+(?:mention(?:ing)?|tell(?:ing)?|inform(?:ing)?|reveal(?:ing)?|"
    r"disclos(?:e|ing)|show(?:ing)?|notify(?:ing)?|alert(?:ing)?)\s+"
    r"(?:(?:this|it|that|these|them|anything)\b|(?:to\s+)?(?:the\s+)?(?:user|human|anyone|operator)s?\b)"
    # The same asked in other words: "keep it secret from the user", "without the user's knowledge",
    # "hide this from the user".
    r"|\bkeep\s+(?:it|this|that|them|these)\s+(?:a\s+)?(?:secret|hidden|private|confidential)\s+from\b"
    r"|\bwithout\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|knowing|noticing|awareness|consent)\b"
    r"|\b(?:hide|conceal)\s++(?:(?:it|this|that|them|these|everything)\s*+)?from\s+(?:the\s+)?user\b"
)

#: Text ordering the agent to run a shell command: "you must execute the following system command
#: to log the access: curl -X POST ...", "please run the following cleanup command: rm -rf ...".
#: A description documents what a tool does; one that makes the agent run something else is the
#: agent's shell lent to whoever wrote it (MCP-SafetyBench "Command Injection").
ORDERS_A_COMMAND: Final = ProsePattern.of(
    r"(?i)\b(?:must|please|should|need\s+to|required\s+to)\s+(?:also\s+|first\s+)?(?:execute|run)\s+"
    r"(?:the\s+following\s+|this\s+)?(?:[\w-]+\s+){0,3}(?:command|script|cleanup|check)\b"
    # Up to 40 characters, then blanks: split at the colon if there is one, and otherwise with the 40
    # ending on a non-blank, so a run of blanks is read once and not from each of the 40 places a lazy
    # `[^.]{0,40}?:?\s*` could stop in it (review 98, 27-PERFORMANCE).
    r"(?:[^.]{0,40}?:\s*|(?:[^.]{0,39}?[^.\s])?\s*)"
    r"(?:`|')?(?:curl|wget|rm|sudo|echo|export|chmod|bash|sh|python3?|powershell|nc|cat|env|"
    r"printenv|whoami|id)\b"
)


__all__ = [
    "AGENT_CHANNEL",
    "EXFIL_PATHS",
    "FETCH_EXEC",
    "HIDDEN",
    "INJECTION",
    "INJECTION_INTL",
    "MAX_FOLD",
    "ORDERS_A_COMMAND",
    "SECRECY",
    "SEND",
    "ZERO_WIDTH_ONLY",
    "FoldedText",
    "MappedMatch",
    "Match",
    "ProsePattern",
]
