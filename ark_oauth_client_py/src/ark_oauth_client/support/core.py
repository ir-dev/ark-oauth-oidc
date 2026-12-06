"""
The lexicon of known issues and the matcher over it.

The rules are in ``agents/agent-002-support/MATCHING.md`` of the repository, and every client
library and the identity server follow them exactly, so the same text gets the same answer in every
language. That is why there is no regular expression here and no model: substring tests and integer
arithmetic behave the same everywhere.

Nothing in this module reads configuration, the network or the clock. The lexicon is the file
``lexicon.json`` beside it, generated from the repository's one source by ``scripts/support.sh``.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

__all__ = ["diagnose", "skills", "skill", "format_report", "lexicon_version", "haystack"]

_HEX = "0123456789abcdefABCDEF"

_lexicon: Optional[Dict[str, Any]] = None


def _load() -> Dict[str, Any]:
    """The lexicon, read once. Through importlib so that it is found inside a zipped package too."""
    global _lexicon
    if _lexicon is None:
        from importlib import resources

        text = resources.files(__package__).joinpath("lexicon.json").read_text(encoding="utf-8")
        _lexicon = json.loads(text)
    return _lexicon


def lexicon_version() -> Dict[str, Any]:
    """
    ``{"version": …, "updated": …}``: the shape version of the lexicon, and the day it was last
    added to. ``version`` is raised when the shape of the file changes, not when a skill is added.
    """
    lexicon = _load()
    return {"version": lexicon.get("version"), "updated": lexicon.get("updated")}


def skills() -> List[Dict[str, Any]]:
    """Every skill, as in the lexicon."""
    return list(_load().get("skills") or [])


def skill(id: str) -> Optional[Dict[str, Any]]:  # noqa: A002 - the lexicon's own name for it
    """One skill by its id, or ``None``."""
    for candidate in _load().get("skills") or []:
        if candidate.get("id") == id:
            return candidate
    return None


def diagnose(
    text: Optional[str],
    status: Optional[int] = None,
    library: Optional[str] = None,
    max: int = 5,  # noqa: A002 - the argument's name in every language
) -> Dict[str, Any]:
    """
    Matches what was observed against the lexicon.

    ``text`` is whatever was seen: an error message, a URL from the address bar, a log line, a
    response body, or several pasted together. ``status`` is the HTTP status when known.
    ``library`` is where it was seen (``server``, ``dotnet``, ``python``, ``node``, ``browser`` or
    ``rust``) and hides the skills that cannot apply there; it is not defaulted, so that a paste
    from somebody else's application is not read as this one's.

    Returns the report of MATCHING.md: ``{"lexicon_version": …, "matches": […]}``. ``matches`` is
    empty when nothing matched; nothing is ever guessed.
    """
    lexicon = _load()
    return _diagnose(lexicon.get("skills") or [], lexicon.get("version"), text, status, library, max)


def _diagnose(
    all_skills: Sequence[Dict[str, Any]],
    version: Any,
    text: Optional[str],
    status: Optional[int],
    library: Optional[str],
    limit: int,
) -> Dict[str, Any]:
    """The matcher over any list of skills, so that the rules can be tested on a small one."""
    hay = haystack(text or "")
    wanted_library = library.strip().lower() if library and library.strip() else None
    wanted_status = int(status) if status is not None else None

    found = []
    for candidate in all_skills:
        libraries = candidate.get("libraries") or []
        if wanted_library is not None and "*" not in libraries and wanted_library not in libraries:
            continue

        best, count = 0, 0
        for signal in candidate.get("signals") or []:
            if not _matches(signal, hay, wanted_status):
                continue
            count += 1
            weight = signal.get("weight")
            best = _larger(best, 5 if weight is None else int(weight))
        if count:
            found.append((best + _smaller(3, count - 1), candidate))

    # Higher score first, then the id in ordinal order: Python compares strings by code point.
    found.sort(key=lambda entry: (-entry[0], entry[1].get("id") or ""))

    return {
        "lexicon_version": version,
        "matches": [
            {
                "id": found_skill.get("id"),
                "title": found_skill.get("title"),
                "confidence": "high" if score >= 8 else "medium" if score >= 5 else "low",
                "score": score,
                "area": found_skill.get("area"),
                "side": found_skill.get("side"),
                "severity": found_skill.get("severity"),
                "looks_like": found_skill.get("looks_like"),
                "cause": found_skill.get("cause"),
                "confirm": list(found_skill.get("confirm") or []),
                "probe": found_skill.get("probe"),
                "fix": list(found_skill.get("fix") or []),
                "avoid": list(found_skill.get("avoid") or []),
                "standards": list(found_skill.get("standards") or []),
                "docs": list(found_skill.get("docs") or []),
            }
            for score, found_skill in found[: _larger(0, int(limit))]
        ],
    }


# `max` is an argument's name above, so the two comparisons the matcher needs are spelled out.
def _larger(a: int, b: int) -> int:
    return a if a >= b else b


def _smaller(a: int, b: int) -> int:
    return a if a <= b else b


def _matches(signal: Dict[str, Any], hay: str, status: Optional[int]) -> bool:
    every = signal.get("all") or []
    some = signal.get("any") or []
    wanted = signal.get("status")
    if not every and not some and wanted is None:
        return False

    if every and not all(_occurs(hay, term) for term in every):
        return False
    if some and not any(_occurs(hay, term) for term in some):
        return False
    if any(_occurs(hay, term) for term in signal.get("none") or []):
        return False
    if wanted is not None:
        if status is not None:
            if status != int(wanted):
                return False
        elif not _standalone_number(hay, str(int(wanted))):
            return False
    return True


def _occurs(hay: str, term: str) -> bool:
    return str(term).lower() in hay


def _standalone_number(hay: str, digits: str) -> bool:
    """Whether the digits appear with no digit directly before or after them: 403, not 14031."""
    at = hay.find(digits)
    while at >= 0:
        end = at + len(digits)
        before = at > 0 and "0" <= hay[at - 1] <= "9"
        after = end < len(hay) and "0" <= hay[end] <= "9"
        if not before and not after:
            return True
        at = hay.find(digits, at + 1)
    return False


def haystack(text: str) -> str:
    """
    What the terms are looked for in: the text, a newline, and the text again with its ASCII
    percent-escapes decoded; lower-cased.

    Both forms, because an address copied from the address bar says ``iss=https%3A%2F%2F…`` and the
    same address in a log says ``iss=https://…``. Only ``%XX`` below 0x80 is decoded: anything else
    is part of a multi-byte character, and a malformed escape is left as it was typed. ``+`` stays
    ``+``.
    """
    decoded: List[str] = []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if (
            char == "%"
            and index + 2 < length
            and text[index + 1] in _HEX
            and text[index + 2] in _HEX
        ):
            value = int(text[index + 1 : index + 3], 16)
            if value < 0x80:
                decoded.append(chr(value))
                index += 3
                continue
        decoded.append(char)
        index += 1
    return (text + "\n" + "".join(decoded)).lower()


def format_report(report: Dict[str, Any], library: Optional[str] = None) -> str:
    """
    A report as text for a person. With a library named, each fix shows that library's setting
    (and the server's, which is the operator's half of the same fix); otherwise every library's.
    """
    matches = (report or {}).get("matches") or []
    if not matches:
        return (
            "No known issue matched. Add what the page or the log said word for word, the address "
            "in the address bar and the HTTP status; `ark-doctor --list` lists everything that is "
            "known."
        )

    wanted = library.strip().lower() if library and library.strip() else None
    lines: List[str] = []
    for number, match in enumerate(matches, start=1):
        if number > 1:
            lines.append("")
        lines.append(f"{number}. {match.get('title')} [{match.get('confidence')}] ({match.get('id')})")
        lines.append(f"   Looks like: {match.get('looks_like')}")
        lines.append(f"   Cause: {match.get('cause')}")
        for step in match.get("confirm") or []:
            line = f"   Confirm: {step.get('do')}"
            if step.get("run"):
                line += f" Run: {step['run']}"
            if step.get("expect"):
                line += f" Expect: {step['expect']}"
            lines.append(line)
        for fix in match.get("fix") or []:
            lines.append(f"   Fix ({fix.get('who')}): {fix.get('do')}")
            settings = fix.get("settings") or {}
            for name in sorted(settings):
                if wanted is None or name == wanted or name == "server":
                    lines.append(f"      {name}: {settings[name]}")
        for avoid in match.get("avoid") or []:
            lines.append(f"   Avoid: {avoid}")
        if match.get("docs"):
            lines.append(f"   Docs: {', '.join(match['docs'])}")
    return "\n".join(lines).rstrip()
