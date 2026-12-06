"""
``ark-doctor``: paste what you saw, get the cause and the fix.

::

    ark-doctor "<what you saw>" [--status N] [--library L] [--json]     text may also come from stdin
    ark-doctor --list [--json]                                         every skill: id and title
    ark-doctor --skill <id> [--json]                                   one skill in full
    ark-doctor probe-callback <redirect_uri> <issuer> [--json]

Also ``python -m ark_oauth_client.support``, for a host where the scripts directory is not on the
path. The exit code is 0 when something was found (a match, the list, the skill, a probe that got
both its answers), 1 when nothing matched or the skill is unknown, and 2 for a usage error.

``--json`` prints the report, the skill or the probe result, and nothing else, so the output can be
handed to another tool or to an agent as it is.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional, Sequence, TextIO

from .callback_probe import probe_callback
from .core import diagnose, format_report, skill, skills
from .hints import LIBRARY

__all__ = ["main"]

_LIBRARIES = ("server", "dotnet", "python", "node", "browser", "rust")

_USAGE = """\
ark-doctor "<what you saw>" [--status N] [--library L] [--json]
       ark-doctor --list [--json]
       ark-doctor --skill <id> [--json]
       ark-doctor probe-callback <redirect_uri> <issuer> [--json]"""


class _Usage(Exception):
    """A command line that cannot be acted on. Exit code 2."""


class _Parser(argparse.ArgumentParser):
    """argparse, but a mistake is raised to main() instead of ending the process from in here."""

    def error(self, message: str) -> Any:  # type: ignore[override]
        raise _Usage(message)


def _version() -> str:
    from .. import __version__

    return __version__


def _parser() -> _Parser:
    parser = _Parser(
        prog="ark-doctor",
        usage=_USAGE,
        description=(
            "Looks an error message, a URL or a log line up in the Ark Support lexicon of known "
            "issues, and prints the cause and the fix. Nothing is sent anywhere."
        ),
    )
    parser.add_argument("text", nargs="*", help="what you saw; read from stdin when left out")
    parser.add_argument("--status", type=int, metavar="N", help="the HTTP status, when known")
    parser.add_argument(
        "--library",
        metavar="L",
        default=LIBRARY,
        help=f"where it was seen: {', '.join(_LIBRARIES)}, or 'any' (default: {LIBRARY})",
    )
    parser.add_argument("--list", action="store_true", help="every skill: id and title")
    parser.add_argument("--skill", metavar="ID", help="one skill in full")
    parser.add_argument("--json", action="store_true", help="print JSON and nothing else")
    parser.add_argument("--version", action="version", version=f"ark-doctor {_version()}")
    return parser


def _probe_parser() -> _Parser:
    parser = _Parser(
        prog="ark-doctor probe-callback",
        description=(
            "Asks the callback address twice, with iss as a link and without, to tell whether a "
            "firewall in front of the application refuses the sign-in callback. Two GET requests; "
            "nothing is signed in or changed."
        ),
    )
    parser.add_argument("redirect_uri", help="the callback address, e.g. https://app.example.com/signin-oidc")
    parser.add_argument("issuer", help="the identity server's issuer, e.g. https://idp.example.com/my_idp")
    parser.add_argument("--json", action="store_true", help="print JSON and nothing else")
    return parser


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def _describe(found: Dict[str, Any]) -> str:
    """One skill in full, for a person."""
    lines: List[str] = [
        f"{found.get('title')} ({found.get('id')})",
        f"   Area: {found.get('area')}. Fixed on: {found.get('side')}. Severity: {found.get('severity')}.",
        f"   Applies to: {', '.join(found.get('libraries') or [])}",
    ]
    if found.get("since"):
        lines.append(f"   Since: {found['since']}")
    if found.get("fixed_in"):
        lines.append(f"   Fixed in: {found['fixed_in']}")
    lines.append(f"   Looks like: {found.get('looks_like')}")
    for symptom in found.get("symptoms") or []:
        lines.append(f"   Symptom: {symptom}")
    lines.append(f"   Cause: {found.get('cause')}")
    for step in found.get("confirm") or []:
        line = f"   Confirm: {step.get('do')}"
        if step.get("run"):
            line += f" Run: {step['run']}"
        if step.get("expect"):
            line += f" Expect: {step['expect']}"
        lines.append(line)
    if found.get("probe") == "callback-query-url":
        lines.append("   Probe: ark-doctor probe-callback <redirect_uri> <issuer>")
    elif found.get("probe"):
        lines.append(f"   Probe: {found['probe']}")
    for fix in found.get("fix") or []:
        lines.append(f"   Fix ({fix.get('who')}): {fix.get('do')}")
        settings = fix.get("settings") or {}
        for name in sorted(settings):
            lines.append(f"      {name}: {settings[name]}")
    for avoid in found.get("avoid") or []:
        lines.append(f"   Avoid: {avoid}")
    if found.get("standards"):
        lines.append(f"   Standards: {', '.join(found['standards'])}")
    if found.get("docs"):
        lines.append(f"   Docs: {', '.join(found['docs'])}")
    return "\n".join(lines)


def _library(value: Optional[str]) -> Optional[str]:
    """The library to look under. ``any`` (or nothing) is every one of them."""
    name = (value or "").strip().lower()
    if name in ("", "any", "all", "*"):
        return None
    if name not in _LIBRARIES:
        raise _Usage(f"--library is '{value}'; use one of {', '.join(_LIBRARIES)}, or any.")
    return name


def _probe(arguments: Sequence[str], out: TextIO) -> int:
    options = _probe_parser().parse_args(list(arguments))
    try:
        result = probe_callback(options.redirect_uri, options.issuer)
    except ValueError as error:
        raise _Usage(str(error)) from error

    if options.json:
        print(_json(result), file=out)
    else:
        verdict = {True: "blocked", False: "not blocked", None: "inconclusive"}[result["blocked"]]
        print(f"{result['probe']}: {verdict}", file=out)
        print(f"   With the link: {_shown(result['with_link'])}", file=out)
        print(f"   Without the link: {_shown(result['without_link'])}", file=out)
        print(f"   {result['note']}", file=out)
    # Completed means both questions were answered, whatever the answers say.
    return 0 if result["with_link"] is not None and result["without_link"] is not None else 1


def _shown(status: Optional[int]) -> str:
    return "no answer" if status is None else str(status)


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Runs the command and returns its exit code. The streams are arguments so it can be tested."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    source = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    try:
        if arguments and arguments[0] == "probe-callback":
            return _probe(arguments[1:], out)
        return _run(_parser().parse_args(arguments), source, out, err)
    except _Usage as problem:
        print(f"ark-doctor: {problem}", file=err)
        print(f"usage: {_USAGE}", file=err)
        return 2
    except SystemExit as stop:  # --help and --version print and stop, with 0
        return stop.code if isinstance(stop.code, int) else 0


def _run(options: argparse.Namespace, source: TextIO, out: TextIO, err: TextIO) -> int:
    typed = " ".join(options.text).strip()
    if sum([bool(options.list), bool(options.skill), bool(typed)]) > 1:
        raise _Usage("give one of: something you saw, --list, or --skill <id>.")

    if options.list:
        every = [{"id": entry.get("id"), "title": entry.get("title")} for entry in skills()]
        if options.json:
            print(_json(every), file=out)
        else:
            width = len(max((entry["id"] for entry in every), key=len, default=""))
            for entry in every:
                print(f"{entry['id']:<{width}}  {entry['title']}", file=out)
        return 0

    if options.skill:
        found = skill(options.skill.strip())
        if found is None:
            if options.json:
                print("null", file=out)
            print(
                f"ark-doctor: no skill is called '{options.skill}'. `ark-doctor --list` shows every id.",
                file=err,
            )
            return 1
        print(_json(found) if options.json else _describe(found), file=out)
        return 0

    library = _library(options.library)
    text = typed
    if not text or text == "-":
        # A terminal with nothing typed is somebody who has not been told what to do yet; waiting
        # on it would look like a hang.
        if text != "-" and source.isatty():
            raise _Usage("say what you saw, in quotes, or pipe it in.")
        text = source.read()
    if not text.strip():
        raise _Usage("there was nothing to look up.")

    report = diagnose(text, status=options.status, library=library)
    if options.json:
        print(_json(report), file=out)
    else:
        print(format_report(report, library), file=out)
        if not report["matches"] and library is not None:
            print(
                f"Only what can show in {library} was looked at; add --library any to look at "
                "everything.",
                file=out,
            )
    return 0 if report["matches"] else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
