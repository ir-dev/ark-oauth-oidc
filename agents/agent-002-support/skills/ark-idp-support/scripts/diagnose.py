#!/usr/bin/env python3
"""
Ark Support for a coding agent that has no Ark package at hand: the matcher of MATCHING.md over the
lexicon beside this skill. Standard library only; no network, no clock, no regular expression.

    diagnose.py "<what was seen>" [--status N] [--library L] [--json]     text may also come from stdin
    diagnose.py --list [--area A] [--json]                                every skill: id, area, title
    diagnose.py --skill <id> [--json]                                     one skill in full
    diagnose.py --cases <cases.json>                                      run the shared cases (a self-test)

Exit code 0 when something was found, 1 when nothing matched or the skill is unknown, 2 for a
usage error. The answers are the ones `ark-doctor` (Python and Node clients), `ArkSupport.Diagnose`
(.NET), the server's `support_diagnose` MCP tool and the console's Support page give.
"""

import argparse
import json
import os
import sys

HEX = "0123456789abcdefABCDEF"
MATCH_FIELDS = ("area", "side", "severity", "looks_like", "cause", "confirm", "probe", "fix", "avoid", "standards", "docs")


def load(path=None):
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lexicon.json")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def haystack(text):
    """The text, a newline, the text with ASCII percent-escapes decoded; lower-cased."""
    out, i = [], 0
    while i < len(text):
        if text[i] == "%" and i + 2 < len(text) and text[i + 1] in HEX and text[i + 2] in HEX:
            value = int(text[i + 1:i + 3], 16)
            if value < 0x80:
                out.append(chr(value))
                i += 3
                continue
        out.append(text[i])
        i += 1
    return (text + "\n" + "".join(out)).lower()


def standalone(hay, digits):
    at = hay.find(digits)
    while at >= 0:
        before = at > 0 and hay[at - 1] in "0123456789"
        end = at + len(digits)
        after = end < len(hay) and hay[end] in "0123456789"
        if not before and not after:
            return True
        at = hay.find(digits, at + 1)
    return False


def signal_matches(signal, hay, status):
    every, some, none, wanted = signal.get("all") or [], signal.get("any") or [], signal.get("none") or [], signal.get("status")
    if not every and not some and wanted is None:
        return False
    if any(term.lower() not in hay for term in every):
        return False
    if some and not any(term.lower() in hay for term in some):
        return False
    if any(term.lower() in hay for term in none):
        return False
    if wanted is not None:
        if status is not None:
            if status != wanted:
                return False
        elif not standalone(hay, str(wanted)):
            return False
    return True


def diagnose(lexicon, text, status=None, library=None, limit=5):
    hay = haystack(text or "")
    library = (library or "").strip().lower() or None
    found = []
    for skill in lexicon["skills"]:
        libraries = skill.get("libraries") or []
        if library and "*" not in libraries and library not in libraries:
            continue
        weights = [s.get("weight") or 5 for s in skill.get("signals") or [] if signal_matches(s, hay, status)]
        if weights:
            found.append((max(weights) + min(3, len(weights) - 1), skill))
    found.sort(key=lambda pair: (-pair[0], pair[1]["id"]))  # ids are ASCII, so this is ordinal order
    matches = []
    for score, skill in found[:max(0, limit)]:
        match = {"id": skill["id"], "title": skill["title"],
                 "confidence": "high" if score >= 8 else "medium" if score >= 5 else "low", "score": score}
        for name in MATCH_FIELDS:
            value = skill.get(name)
            if value is not None:
                match[name] = value
        matches.append(match)
    return {"lexicon_version": lexicon["version"], "matches": matches}


def as_text(entry, library=None, number=None, confidence=True):
    head = "%s%s" % ("%d. " % number if number else "", entry["title"])
    head += " [%s] (%s)" % (entry["confidence"], entry["id"]) if confidence and "confidence" in entry else " (%s)" % entry["id"]
    lines = [head, "   Looks like: " + entry.get("looks_like", ""), "   Cause: " + entry.get("cause", "")]
    for step in entry.get("confirm") or []:
        lines.append("   Confirm: " + step["do"] + (" Run: " + step["run"] if step.get("run") else "")
                     + (" Expect: " + step["expect"] if step.get("expect") else ""))
    for fix in entry.get("fix") or []:
        lines.append("   Fix (%s): %s" % (fix["who"], fix["do"]))
        for name in sorted(fix.get("settings") or {}):
            if library is None or name in (library, "server"):
                lines.append("      %s: %s" % (name, fix["settings"][name]))
    for avoid in entry.get("avoid") or []:
        lines.append("   Avoid: " + avoid)
    if entry.get("docs"):
        lines.append("   Docs: " + ", ".join(entry["docs"]))
    return "\n".join(lines)


def run_cases(lexicon, path):
    with open(path, encoding="utf-8") as handle:
        cases = json.load(handle)["cases"]
    failed = 0
    for case in cases:
        matches = diagnose(lexicon, case["text"], case.get("status"), case.get("library"))["matches"]
        got = matches[0]["id"] if matches else None
        if got != case.get("expect"):
            failed += 1
            print("FAIL %s: expected %s, got %s" % (case["name"], case.get("expect"), got))
    print("%d cases, %d failed" % (len(cases), failed))
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="diagnose.py", description="Match what was seen against the Ark support lexicon.")
    parser.add_argument("text", nargs="*", help="what was seen: an error message, a URL, a log line")
    parser.add_argument("--status", type=int)
    parser.add_argument("--library", choices=["server", "dotnet", "python", "node", "browser", "rust"])
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--area")
    parser.add_argument("--skill")
    parser.add_argument("--cases")
    parser.add_argument("--lexicon", help="another lexicon file than the one beside this skill")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return 0 if stop.code == 0 else 2
    lexicon = load(args.lexicon)

    if args.cases:
        return run_cases(lexicon, args.cases)

    if args.list:
        skills = [s for s in lexicon["skills"] if not args.area or s["area"] == args.area]
        if args.json:
            print(json.dumps([{"id": s["id"], "area": s["area"], "title": s["title"]} for s in skills], indent=2))
        else:
            for s in skills:
                print("%-46s %-13s %s" % (s["id"], s["area"], s["title"]))
        return 0 if skills else 1

    if args.skill:
        skill = next((s for s in lexicon["skills"] if s["id"] == args.skill), None)
        if skill is None:
            print("No skill '%s'. --list shows every id." % args.skill, file=sys.stderr)
            return 1
        print(json.dumps(skill, indent=2, ensure_ascii=False) if args.json else as_text(skill, args.library, confidence=False))
        return 0

    text = " ".join(args.text) if args.text else ("" if sys.stdin.isatty() else sys.stdin.read())
    if not text.strip():
        parser.print_usage(sys.stderr)
        return 2
    report = diagnose(lexicon, text, args.status, args.library)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif not report["matches"]:
        print("No known issue matched. Add what the page or the log said word for word, the address in the "
              "address bar and the HTTP status; --list shows everything that is known.")
    else:
        print("\n\n".join(as_text(m, args.library, n + 1) for n, m in enumerate(report["matches"])))
    return 0 if report["matches"] else 1


if __name__ == "__main__":
    sys.exit(main())
