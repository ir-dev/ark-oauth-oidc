"""
Ark Support: the lexicon of known issues, the matcher over it, the ark-doctor command and the
hints the library adds to its own failures.

The shared cases (``support_cases.json``) and the lexicon are generated files that grow, so the
tests of the rules build a small lexicon of their own, and the test of the cases names no skill.
"""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import metadata
from pathlib import Path
from urllib.parse import quote, unquote

import pytest

import ark_oauth_client
from ark_oauth_client import ArkOAuthClient, ArkOAuthError, support
from ark_oauth_client.support import callback_probe, cli, core, hints

CASES = json.loads(Path(__file__).with_name("support_cases.json").read_text(encoding="utf-8"))["cases"]

MATCH_FIELDS = [
    "id", "title", "confidence", "score", "area", "side", "severity", "looks_like", "cause",
    "confirm", "probe", "fix", "avoid", "standards", "docs",
]  # fmt: skip


def _first(report):
    return report["matches"][0]["id"] if report["matches"] else None


# -- the shared cases ----------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_every_shared_case_is_matched_to_the_skill_it_names(case):
    report = support.diagnose(case["text"], case.get("status"), case.get("library"))

    assert _first(report) == case["expect"]
    assert report["lexicon_version"] == support.lexicon_version()["version"]


def test_the_cases_file_is_not_empty():
    assert len(CASES) >= 15 and any(case["expect"] is None for case in CASES)


# -- the lexicon as shipped ------------------------------------------------------


def test_the_lexicon_is_inside_the_package_and_says_what_it_is():
    version = support.lexicon_version()
    every = support.skills()

    assert set(version) == {"version", "updated"}
    assert isinstance(version["version"], int) and len(version["updated"]) == 10
    assert every and all(support.skill(entry["id"]) == entry for entry in every)
    assert support.skill("no-such-skill") is None
    # The module is reachable from the package root too.
    assert ark_oauth_client.support.diagnose is support.diagnose


def test_a_report_has_exactly_the_fields_of_the_specification():
    case = next(case for case in CASES if case["expect"])
    report = support.diagnose(case["text"], case.get("status"), case.get("library"))

    assert list(report) == ["lexicon_version", "matches"]
    assert list(report["matches"][0]) == MATCH_FIELDS
    json.dumps(report)  # passed between tools as JSON, so it has to be JSON


# -- the rules, on a lexicon small enough to read ---------------------------------


def _skill(id, signals, libraries=("*",), **more):
    return {
        "id": id,
        "title": f"Title of {id}",
        "area": "sign-in",
        "libraries": list(libraries),
        "side": "client",
        "severity": "blocker",
        "looks_like": f"What {id} is taken for.",
        "symptoms": ["a symptom"],
        "signals": signals,
        "cause": f"The cause of {id}.",
        "confirm": [{"do": "Look."}],
        "fix": [{"who": "developer", "do": "Fix it."}],
        "avoid": [],
        **more,
    }


@pytest.fixture
def lexicon(monkeypatch):
    """Replaces the shipped lexicon with the skills a test passes in."""

    def use(*skills, version=7):
        monkeypatch.setattr(
            core,
            "_lexicon",
            {"lexicon": "ark-support", "version": version, "updated": "2026-01-01", "skills": list(skills)},
        )

    return use


def test_percent_escapes_are_decoded_when_they_are_ascii_and_well_formed():
    assert support.haystack("ISS=https%3A%2F%2FIdp") == "iss=https%3a%2f%2fidp\niss=https://idp"
    # Lower and upper case hex both; the decoded text is lower-cased like the rest.
    assert support.haystack("%41%4a%4A").endswith("\najj")
    # 0x80 and above is part of a multi-byte character and stays as it was typed.
    assert support.haystack("caf%C3%A9 %7F %80").endswith("\ncaf%c3%a9 \x7f %80")
    # Malformed: not two hex digits, or cut off at the end.
    assert support.haystack("%zz %4 %4g 100% %").endswith("\n%zz %4 %4g 100% %")
    assert support.haystack("a%2").endswith("\na%2") and support.haystack("%").endswith("\n%")
    # A plus is a plus, not a space, and a decoded percent is not decoded a second time.
    assert support.haystack("a+b %2541").endswith("\na+b %41")


def test_a_term_is_found_in_either_form_whatever_its_case(lexicon):
    lexicon(_skill("link", [{"all": ["ISS=https://"]}]))

    assert _first(support.diagnose("/cb?iss=https%3A%2F%2Fidp.example.com")) == "link"
    assert _first(support.diagnose("/cb?ISS=HTTPS://idp.example.com")) == "link"
    assert _first(support.diagnose("/cb?iss=idp.example.com")) is None
    assert _first(support.diagnose(None)) is None


def test_all_any_and_none_decide_together(lexicon):
    lexicon(_skill("s", [{"all": ["alpha", "beta"], "any": ["gamma", "delta"], "none": ["omega"]}]))

    assert _first(support.diagnose("alpha beta delta")) == "s"
    assert _first(support.diagnose("alpha delta")) is None  # every `all` term
    assert _first(support.diagnose("alpha beta")) is None  # one `any` term
    assert _first(support.diagnose("alpha beta gamma omega")) is None  # no `none` term


def test_a_signal_that_names_nothing_to_find_never_matches(lexicon):
    lexicon(_skill("empty", [{"none": ["x"]}, {"weight": 10}, {"all": [], "any": []}]))

    assert support.diagnose("anything at all")["matches"] == []


def test_a_status_is_the_one_given_or_else_stands_alone_in_the_text(lexicon):
    lexicon(_skill("forbidden", [{"status": 403}]), _skill("both", [{"all": ["signin"], "status": 403}]))

    assert _first(support.diagnose("", status=403)) == "forbidden"
    assert _first(support.diagnose("it said 403", status=404)) is None  # a given status decides
    assert _first(support.diagnose("it said 403.")) == "forbidden"
    assert _first(support.diagnose("403")) == "forbidden"
    assert _first(support.diagnose("HTTP/1.1 403\nForbidden")) == "forbidden"
    assert _first(support.diagnose("status=%34%30%33")) == "forbidden"  # found in the decoded half
    for inside in ("14031", "4030", "1403", "request 40312 took 4031ms"):
        assert support.diagnose(inside)["matches"] == []
    assert _first(support.diagnose("id 14031, then 403")) == "forbidden"  # a later one that stands alone
    assert [m["id"] for m in support.diagnose("/signin", status=403)["matches"]] == ["both", "forbidden"]


def test_the_score_is_the_best_weight_plus_one_for_each_further_signal_up_to_three(lexicon):
    hit = {"all": ["x"]}
    lexicon(
        _skill("default-weight", [hit]),
        _skill("weight-nine", [{**hit, "weight": 9}, {"all": ["absent"], "weight": 10}]),
        _skill("two-signals", [{**hit, "weight": 6}, {**hit, "weight": 4}]),
        _skill("six-signals", [{**hit, "weight": 2}] * 5 + [{**hit, "weight": 4}]),
        _skill("weak", [{**hit, "weight": 2}, {**hit, "weight": 1}]),
        _skill("no-signal", [{"all": ["absent"]}]),
    )

    found = {m["id"]: (m["score"], m["confidence"]) for m in support.diagnose("x", max=10)["matches"]}
    assert found == {
        "default-weight": (5, "medium"),
        "weight-nine": (9, "high"),
        "two-signals": (7, "medium"),
        "six-signals": (7, "medium"),  # 4, and no more than 3 for the five others
        "weak": (3, "low"),
    }


def test_confidence_is_high_from_eight_and_medium_from_five(lexicon):
    lexicon(*[_skill(f"w{weight:02d}", [{"all": ["x"], "weight": weight}]) for weight in (4, 5, 7, 8)])

    found = {m["score"]: m["confidence"] for m in support.diagnose("x")["matches"]}
    assert found == {4: "low", 5: "medium", 7: "medium", 8: "high"}


def test_matches_come_highest_score_first_and_then_by_id(lexicon):
    hit = {"all": ["x"]}
    lexicon(
        _skill("b-skill", [hit]),
        _skill("a10", [hit]),
        _skill("zz-top", [{**hit, "weight": 9}]),
        _skill("a-skill", [hit]),
        _skill("a1", [hit]),
    )

    assert [m["id"] for m in support.diagnose("x")["matches"]] == [
        "zz-top", "a-skill", "a1", "a10", "b-skill",
    ]  # fmt: skip


def test_a_named_library_hides_the_skills_that_cannot_show_there(lexicon):
    hit = [{"all": ["x"]}]
    lexicon(
        _skill("everywhere", hit, libraries=["*"]),
        _skill("node-only", hit, libraries=["node"]),
        _skill("python-and-rust", hit, libraries=["python", "rust"]),
    )

    def ids(library):
        return [m["id"] for m in support.diagnose("x", library=library)["matches"]]

    assert ids(None) == ["everywhere", "node-only", "python-and-rust"]
    assert ids("python") == ["everywhere", "python-and-rust"]
    assert ids("  Node ") == ["everywhere", "node-only"]
    assert ids("dotnet") == ["everywhere"]
    assert ids("") == ids("   ") == ids(None)  # a blank library is no library


def test_five_matches_are_returned_unless_another_number_is_asked_for(lexicon):
    lexicon(*[_skill(f"s{n}", [{"all": ["x"], "weight": n}]) for n in range(1, 8)])

    assert [m["id"] for m in support.diagnose("x")["matches"]] == ["s7", "s6", "s5", "s4", "s3"]
    assert [m["id"] for m in support.diagnose("x", max=2)["matches"]] == ["s7", "s6"]
    assert len(support.diagnose("x", max=100)["matches"]) == 7
    assert support.diagnose("x", max=0)["matches"] == []
    assert support.diagnose("x", max=-3)["matches"] == []


def test_a_match_carries_the_skill_and_the_lexicon_version(lexicon):
    lexicon(
        _skill(
            "full",
            [{"all": ["x"], "weight": 8}],
            probe="callback-query-url",
            standards=["RFC 9207"],
            docs=["README.md"],
            since="2.1.2",
        ),
        _skill("bare", [{"all": ["x"]}]),
        version=3,
    )

    report = support.diagnose("x")
    full, bare = report["matches"]
    assert report["lexicon_version"] == 3
    assert list(full) == list(bare) == MATCH_FIELDS
    assert (full["probe"], full["standards"], full["docs"]) == ("callback-query-url", ["RFC 9207"], ["README.md"])
    assert (bare["probe"], bare["standards"], bare["docs"]) == (None, [], [])
    assert full["cause"] == "The cause of full." and full["looks_like"] == "What full is taken for."


# -- as text -------------------------------------------------------------------


def _report_to_format(lexicon):
    lexicon(
        _skill(
            "first",
            [{"all": ["x"], "weight": 9}],
            confirm=[
                {"do": "Ask twice.", "run": "curl -i {app}", "expect": "403 then 200"},
                {"do": "Look at the log."},
            ],
            fix=[
                {
                    "who": "operator",
                    "do": "Change the registration.",
                    "settings": {"server": "Console: Sign-in answer"},
                },
                {
                    "who": "developer",
                    "do": "Or ask for it.",
                    "settings": {"python": "response_mode=\"form_post\"", "node": "responseMode", "dotnet": "ResponseMode"},
                },
                {"who": "hosting", "do": "Or switch the rule off."},
            ],
            avoid=["Removing iss.", "Turning the firewall off."],
            docs=["README.md", "TROUBLESHOOTING.md"],
        ),
        _skill("second", [{"all": ["x"]}]),
    )
    return support.diagnose("x")


def test_a_report_as_text_shows_every_librarys_setting_when_none_is_named(lexicon):
    assert support.format_report(_report_to_format(lexicon)) == "\n".join(
        [
            "1. Title of first [high] (first)",
            "   Looks like: What first is taken for.",
            "   Cause: The cause of first.",
            "   Confirm: Ask twice. Run: curl -i {app} Expect: 403 then 200",
            "   Confirm: Look at the log.",
            "   Fix (operator): Change the registration.",
            "      server: Console: Sign-in answer",
            "   Fix (developer): Or ask for it.",
            "      dotnet: ResponseMode",
            "      node: responseMode",
            '      python: response_mode="form_post"',
            "   Fix (hosting): Or switch the rule off.",
            "   Avoid: Removing iss.",
            "   Avoid: Turning the firewall off.",
            "   Docs: README.md, TROUBLESHOOTING.md",
            "",
            "2. Title of second [medium] (second)",
            "   Looks like: What second is taken for.",
            "   Cause: The cause of second.",
            "   Confirm: Look.",
            "   Fix (developer): Fix it.",
        ]
    )


def test_a_report_as_text_for_one_library_shows_its_setting_and_the_servers(lexicon):
    text = support.format_report(_report_to_format(lexicon), " Python ")

    assert '      python: response_mode="form_post"' in text
    assert "      server: Console: Sign-in answer" in text
    assert "node:" not in text and "dotnet:" not in text


def test_an_empty_report_says_so_and_points_at_the_list():
    for empty in ({"lexicon_version": 1, "matches": []}, {}, None):
        text = support.format_report(empty, "python")
        assert text.startswith("No known issue matched.") and "ark-doctor --list" in text


# -- the command ---------------------------------------------------------------


def _doctor(*arguments, stdin=None, tty=False):
    """Runs ark-doctor in this process: (exit code, stdout, stderr)."""
    source = io.StringIO(stdin or "")
    source.isatty = lambda: tty  # type: ignore[method-assign]
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(list(arguments), stdin=source, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _arguments(case):
    extra = ["--library", case.get("library") or "any"]
    if case.get("status") is not None:
        extra += ["--status", str(case["status"])]
    return extra


def test_the_command_answers_every_shared_case_as_the_function_does():
    # Piped in, as a log line would be: a case may begin with a dash, which typed would be an option.
    for case in CASES:
        code, out, err = _doctor("--json", *_arguments(case), stdin=case["text"])
        assert _first(json.loads(out)) == case["expect"], case["name"]
        assert (code, err) == (0 if case["expect"] else 1, ""), case["name"]


def test_the_command_prints_the_report_as_text_and_exits_zero_on_a_match(lexicon):
    lexicon(_skill("known", [{"all": ["boom"], "weight": 9}]))

    code, out, err = _doctor("it went boom")
    assert (code, err) == (0, "")
    assert out == support.format_report(support.diagnose("it went boom", library="python"), "python") + "\n"
    assert out.startswith("1. Title of known [high] (known)\n")


def test_the_command_exits_one_when_nothing_matched(lexicon):
    lexicon(_skill("known", [{"all": ["boom"]}]))

    code, out, _ = _doctor("all quiet")
    assert code == 1 and out.startswith("No known issue matched.")
    code, out, _ = _doctor("all quiet", "--json")
    assert code == 1 and json.loads(out) == {"lexicon_version": 7, "matches": []}


def test_the_command_looks_under_python_unless_told_otherwise(lexicon):
    lexicon(_skill("dotnet-thing", [{"all": ["boom"]}], libraries=["dotnet"]))

    code, out, _ = _doctor("boom")
    assert code == 1 and "--library any" in out
    assert _doctor("boom", "--library", "dotnet")[0] == 0
    assert _doctor("boom", "--library", "any")[0] == 0
    assert _doctor("boom", "--library=DotNet", "--json")[0] == 0


def test_the_command_takes_the_status_and_reads_the_text_from_stdin(lexicon):
    lexicon(_skill("refused", [{"all": ["signin"], "status": 403}]))

    assert _doctor("/signin", "--status", "403")[0] == 0
    assert _doctor("/signin", "--status", "500")[0] == 1
    assert _doctor(stdin="GET /signin -> 403\n")[0] == 0
    assert _doctor("-", stdin="GET /signin -> 403\n", tty=True)[0] == 0
    # Several words without quotes are one observation.
    assert _doctor("GET", "/signin", "403")[0] == 0


def test_the_command_lists_every_skill(lexicon):
    lexicon(_skill("one", [{"all": ["x"]}]), _skill("another-one", [{"all": ["y"]}]))

    code, out, _ = _doctor("--list")
    assert code == 0
    assert out.splitlines() == ["one          Title of one", "another-one  Title of another-one"]

    code, out, _ = _doctor("--list", "--json")
    assert code == 0
    assert json.loads(out) == [
        {"id": "one", "title": "Title of one"},
        {"id": "another-one", "title": "Title of another-one"},
    ]


def test_the_command_shows_one_skill_in_full_or_says_it_is_unknown(lexicon):
    one = _skill(
        "one",
        [{"all": ["x"]}],
        probe="callback-query-url",
        fix=[{"who": "developer", "do": "Ask for it.", "settings": {"python": "p", "node": "n"}}],
        since="2.1.2",
    )
    lexicon(one)

    code, out, err = _doctor("--skill", "one")
    assert (code, err) == (0, "")
    assert out.startswith("Title of one (one)\n")
    for expected in ("Symptom: a symptom", "Since: 2.1.2", "      node: n", "      python: p",
                     "Probe: ark-doctor probe-callback <redirect_uri> <issuer>"):  # fmt: skip
        assert expected in out

    code, out, _ = _doctor("--skill", "one", "--json")
    assert code == 0 and json.loads(out) == one

    code, out, err = _doctor("--skill", "missing")
    assert (code, out) == (1, "") and "no skill is called 'missing'" in err
    code, out, err = _doctor("--skill", "missing", "--json")
    assert code == 1 and json.loads(out) is None


@pytest.mark.parametrize(
    "arguments",
    [
        [],  # nothing typed, and nothing piped in
        ["--status", "forbidden", "boom"],
        ["--no-such-option"],
        ["--library", "cobol", "boom"],
        ["--list", "boom"],
        ["--list", "--skill", "one"],
        ["--skill"],
        ["probe-callback"],
        ["probe-callback", "https://app.example.com/signin-oidc"],
        ["probe-callback", "ftp://app.example.com/signin-oidc", "https://idp.example.com/t"],
        ["probe-callback", "https://app.example.com/signin-oidc", "idp.example.com/t"],
        ["probe-callback", "file:///etc/hosts", "https://idp.example.com/t"],
    ],
)
def test_a_command_line_that_cannot_be_acted_on_is_a_usage_error(arguments):
    code, out, err = _doctor(*arguments, tty=True)

    assert code == 2 and out == ""
    assert err.startswith("ark-doctor: ") and "usage: ark-doctor" in err


def test_nothing_but_white_space_piped_in_is_a_usage_error():
    assert _doctor(stdin="  \n")[0] == 2


def test_the_command_is_installed_with_the_package_and_runs_as_a_module():
    # The installed distribution carries the command: the editable install of the source tree, or
    # the built wheel in release.yml's wheel check, which copies tests/ alone (no pyproject.toml).
    installed = metadata.distribution("ark-oauth-client").entry_points
    scripts = {(ep.name, ep.value) for ep in installed if ep.group == "console_scripts"}
    assert ("ark-doctor", "ark_oauth_client.support.cli:main") in scripts
    pyproject = Path(__file__).parent.parent / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8")
        assert '[project.scripts]\nark-doctor = "ark_oauth_client.support.cli:main"' in text

    case = next(c for c in CASES if c["expect"])
    ran = subprocess.run(
        [sys.executable, "-m", "ark_oauth_client.support", "--json", *_arguments(case)],
        input=case["text"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (ran.returncode, ran.stderr) == (0, "")
    assert _first(json.loads(ran.stdout)) == case["expect"]

    version = subprocess.run(
        [sys.executable, "-m", "ark_oauth_client.support", "--version"],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert (version.returncode, version.stdout) == (0, f"ark-doctor {ark_oauth_client.__version__}\n")


# -- the callback probe ----------------------------------------------------------


class _Site:
    """An application's host: `answer(path, query)` gives the status for each GET it receives."""

    def __init__(self, answer):
        site = self
        self.seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                path, _, query = self.path.partition("?")
                site.seen.append({"path": path, "query": query, "agent": self.headers.get("User-Agent")})
                status = answer(path, query)
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", "/followed")
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/signin-oidc"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._server.shutdown()
        self._server.server_close()


def _firewall(refusal=403):
    """Refuses a query string that, once decoded, links to another host; redirects otherwise."""
    return lambda _path, query: refusal if "://" in unquote(query) else 302


ISSUER = "https://idp.example.com/my_idp"


def test_the_probe_finds_a_firewall_that_refuses_iss_as_a_link():
    with _Site(_firewall()) as site:
        result = support.probe_callback(site.url, ISSUER)

    assert result == {
        "probe": "callback-query-url",
        "blocked": True,
        "with_link": 403,
        "without_link": 302,
        "skill": "callback-403-firewall-iss",
        "note": result["note"],
    }
    assert list(result) == ["probe", "blocked", "with_link", "without_link", "skill", "note"]
    assert "403" in result["note"] and "302" in result["note"]
    # Two GETs, the redirect not followed, each naming the command and its version.
    assert [(seen["path"], seen["query"]) for seen in site.seen] == [
        ("/signin-oidc", f"ark_probe=1&iss={quote(ISSUER, safe='')}"),
        ("/signin-oidc", f"ark_probe=1&iss={quote('idp.example.com/my_idp', safe='')}"),
    ]
    assert {seen["agent"] for seen in site.seen} == {f"ark-doctor/{ark_oauth_client.__version__}"}


def test_the_probes_skill_is_in_the_lexicon_and_names_the_probe():
    assert support.skill(callback_probe.SKILL_ID)["probe"] == callback_probe.PROBE_ID


@pytest.mark.parametrize(
    "answer, blocked, statuses",
    [
        (_firewall(406), True, (406, 302)),
        (lambda _path, _query: 302, False, (302, 302)),
        (lambda _path, _query: 400, False, (400, 400)),
        (lambda _path, _query: 403, None, (403, 403)),  # refused either way: not the link
        (lambda _path, query: 403 if "%3A%2F%2F" in query else 406, True, (403, 406)),
    ],
)
def test_the_probe_says_blocked_only_when_the_link_makes_the_difference(answer, blocked, statuses):
    with _Site(answer) as site:
        result = support.probe_callback(site.url, ISSUER)

    assert (result["blocked"], result["with_link"], result["without_link"]) == (blocked, *statuses)
    assert result["skill"] == ("callback-403-firewall-iss" if blocked else None)
    assert result["note"]


def test_the_probe_is_inconclusive_when_a_request_gets_no_answer():
    with _Site(_firewall()) as site:
        gone = site.url  # the port is closed again once the block ends
    result = support.probe_callback(gone, ISSUER, timeout=2)

    assert (result["blocked"], result["with_link"], result["without_link"], result["skill"]) == (
        None, None, None, None,
    )  # fmt: skip
    assert "got no answer" in result["note"]
    assert _doctor("probe-callback", gone, ISSUER)[0] == 1


def test_the_probe_keeps_a_query_string_the_callback_address_already_has():
    with _Site(_firewall()) as site:
        support.probe_callback(site.url + "?tenant=a", ISSUER)

    assert site.seen[0]["query"].startswith("tenant=a&ark_probe=1&iss=https%3A%2F%2F")


@pytest.mark.parametrize(
    "redirect_uri, issuer",
    [
        ("ftp://app.example.com/cb", ISSUER),
        ("file:///etc/hosts", ISSUER),
        ("/signin-oidc", ISSUER),
        ("https://app.example.com/cb", "idp.example.com/my_idp"),
        ("https://app.example.com/cb", "javascript://idp.example.com"),
        ("https://app.example.com/cb", ""),
    ],
)
def test_the_probe_asks_only_http_and_https_addresses(redirect_uri, issuer):
    asked = []
    with pytest.raises(ValueError, match="must be an http or https URL"):
        support.probe_callback(redirect_uri, issuer, fetch=lambda url, _t: asked.append(url) or (200, None))
    assert asked == []


def test_the_command_runs_the_probe():
    with _Site(_firewall()) as site:
        code, out, err = _doctor("probe-callback", site.url, ISSUER)
        assert (code, err) == (0, "")
        assert out.splitlines()[:3] == [
            "callback-query-url: blocked",
            "   With the link: 403",
            "   Without the link: 302",
        ]
        assert "ark-doctor --skill callback-403-firewall-iss" in out

        code, out, err = _doctor("probe-callback", site.url, ISSUER, "--json")
        assert (code, err) == (0, "")
        assert json.loads(out) == support.probe_callback(site.url, ISSUER)

    with _Site(lambda _path, _query: 302) as site:
        code, out, _ = _doctor("probe-callback", site.url, ISSUER)
        assert code == 0 and out.startswith("callback-query-url: not blocked\n")


# -- hints on the library's own failures -------------------------------------------


def _hints(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("ark-support: ")]


def test_a_failure_the_lexicon_knows_for_certain_is_named_in_the_log_and_on_the_error(lexicon, caplog):
    lexicon(_skill("certain", [{"all": ["tenant is asleep"], "weight": 9}]))
    error = ArkOAuthError("server_error", "The tenant is asleep.")
    log = logging.getLogger("ark_oauth_client.test")

    with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
        match = hints.note_failure(error, log)
        again = hints.note_failure(error, log)  # further out: the same answer, and no second line

    assert match is again is error.support
    assert (match["id"], match["confidence"]) == ("certain", "high")
    assert _hints(caplog) == ["ark-support: certain: Title of certain. Run: ark-doctor --skill certain"]
    assert caplog.records[0].levelno == logging.WARNING
    assert str(error) == "server_error: The tenant is asleep."


def test_a_likely_match_is_not_mentioned(lexicon, caplog):
    lexicon(
        _skill("likely", [{"all": ["tenant is asleep"], "weight": 7}]),
        _skill("elsewhere", [{"all": ["tenant is asleep"], "weight": 10}], libraries=["dotnet"]),
    )
    error = ArkOAuthError("server_error", "The tenant is asleep.")

    with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
        assert hints.note_failure(error, logging.getLogger("ark_oauth_client.test")) is None

    assert error.support is None and _hints(caplog) == []


def test_the_status_of_a_failed_request_is_part_of_what_is_looked_up(lexicon):
    lexicon(_skill("refused", [{"all": ["server_error"], "status": 403, "weight": 9}]))
    log = logging.getLogger("ark_oauth_client.test")

    assert hints.note_failure(ArkOAuthError("server_error", "no.", status=403), log)["id"] == "refused"
    assert hints.note_failure(ArkOAuthError("server_error", "no.", status=500), log) is None
    assert hints.note_failure(ArkOAuthError("server_error", "it said 403."), log)["id"] == "refused"


def test_a_hint_that_cannot_be_worked_out_never_surfaces(monkeypatch, caplog):
    def broken(*_args, **_kwargs):
        raise RuntimeError("the lexicon is unreadable")

    monkeypatch.setattr(hints, "diagnose", broken)
    error = ArkOAuthError("invalid_request", "anything")

    with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
        assert hints.note_failure(error, logging.getLogger("ark_oauth_client.test")) is None
        assert hints.note_failure(ValueError("not ours"), None) is None  # type: ignore[arg-type]

    assert error.support is None and _hints(caplog) == []


def test_an_error_carries_no_match_until_one_is_found():
    assert ArkOAuthError("invalid_grant").support is None


def test_a_discovery_failure_is_raised_as_before_with_the_match_on_it(idp, lexicon, caplog):
    lexicon(_skill("wrong-tenant", [{"all": ["not_found", ".well-known/"], "weight": 9}]))
    client = ArkOAuthClient(
        authority=f"{idp.base_url}/no_such_tenant", client_id="web-app", require_https=False
    )

    with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
        with pytest.raises(ArkOAuthError) as failed:
            client.metadata()
        report = client.check_setup()

    assert (failed.value.error, failed.value.status) == ("not_found", 404)
    assert failed.value.support["id"] == "wrong-tenant"
    assert report["discovery_ok"] is False and "not_found" in report["discovery_error"]
    assert _hints(caplog) == [
        "ark-support: wrong-tenant: Title of wrong-tenant. Run: ark-doctor --skill wrong-tenant"
    ] * 2  # two lookups, two failures
