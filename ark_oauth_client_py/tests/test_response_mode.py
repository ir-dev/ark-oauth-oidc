"""
The response mode: what a sign-in asks for, and a callback that takes the answer however it comes.

The provider's operator can register a mode per client, so an application that names none has to
read a GET and a POST alike. A form post arrives from the provider's page without the session
cookie; the relay page is what brings it back with one.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlparse

import pytest
from flask import Flask, jsonify

from ark_oauth_client import ArkCallbackRelay, ArkConfigError, ArkOAuthClient, ArkOAuthError
from ark_oauth_client.flask import add_ark_oidc_client, ark_flask

from .test_flask import SECRET, _at_provider, make_app

RELAYED = ["code", "state", "iss", "error", "error_description", "error_uri", "session_state"]


class _Form(HTMLParser):
    """The one form of a page: its method, its action, its hidden inputs, and the page's scripts."""

    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.method = self.action = None
        self.fields = {}
        self.buttons = []
        self.scripts = []
        self._in_script = False
        self._in_button = False
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self.method, self.action = attributes.get("method"), attributes.get("action")
        elif tag == "input" and attributes.get("type") == "hidden":
            self.fields[attributes["name"]] = attributes.get("value", "")
        elif tag == "script":
            self._in_script = True
            self.scripts.append("")
        elif tag == "button":
            self._in_button = True
            self.buttons.append("")

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "button":
            self._in_button = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts[-1] += data
        elif self._in_button:
            self.buttons[-1] += data


def _query(url):
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


def _answer_by_form_post(client):
    """/login, then the provider: the fields its form_post page would post to the callback."""
    login = client.get("/login")
    assert login.status_code == 302
    status, _location, page = _at_provider(login.headers["Location"])
    assert status == 200
    form = _Form(page)
    assert form.method == "post" and urlparse(form.action).path == "/signin-oidc"
    return form.fields


def _answer_by_query(client):
    login = client.get("/login")
    _status, location, _body = _at_provider(login.headers["Location"])
    return _query(location)


# -- what a sign-in asks for -------------------------------------------------


def _client(idp, **overrides):
    options = {
        "authority": idp.issuer,
        "client_id": "web-app",
        "redirect_uri": "http://127.0.0.1:9999/signin-oidc",
        "require_https": False,
    }
    options.update(overrides)
    return ArkOAuthClient(**options)


def test_no_response_mode_is_sent_unless_the_application_names_one(idp):
    assert "response_mode" not in _query(_client(idp).create_authorization_url().url)
    assert "response_mode" not in _query(_client(idp, response_mode="").create_authorization_url().url)
    assert _client(idp).config.response_mode is None


@pytest.mark.parametrize("mode", ["query", "form_post", "fragment"])
def test_a_response_mode_the_application_names_is_sent(idp, mode):
    configured = _client(idp, response_mode=mode).create_authorization_url()
    assert _query(configured.url)["response_mode"] == mode

    for_one_request = _client(idp).create_authorization_url(response_mode=mode)
    assert _query(for_one_request.url)["response_mode"] == mode


def test_a_pushed_request_carries_a_response_mode_only_when_one_is_named(idp):
    options = {"client_id": "confidential-app", "client_secret": "top-secret", "use_par": True}
    _client(idp, **options).create_authorization_url()
    _client(idp, **options, response_mode="form_post").create_authorization_url()

    pushed = [r["form"] for r in idp.requests if r["path"].endswith("/oauth2/par")]
    assert "response_mode" not in pushed[0]
    assert pushed[1]["response_mode"] == "form_post"


def test_a_mistyped_response_mode_stops_start_up(idp):
    with pytest.raises(ArkConfigError, match="'response_mode' is 'form-post'"):
        _client(idp, response_mode="form-post")
    with pytest.raises(ArkConfigError, match="response_mode"):
        add_ark_oidc_client(
            Flask(__name__),
            {"authority": idp.issuer, "client_id": "web-app", "ResponseMode": "post"},
            secret=SECRET,
        )
    with pytest.raises(ArkConfigError, match="response_mode"):
        _client(idp).create_authorization_url(response_mode="post")


@pytest.mark.parametrize(
    "how", ["keyword", "keywords only", "config key", "appsettings section", "ark_flask keyword"]
)
def test_the_flask_integration_sends_the_response_mode_it_was_given(idp, how):
    app = Flask(__name__)
    section = {"authority": idp.issuer, "client_id": "web-app", "require_https_metadata": False}
    options = {"cookie_secure": False, "secret": SECRET}
    if how == "keyword":
        auth = add_ark_oidc_client(app, section, response_mode="form_post", **options)
    elif how == "keywords only":
        auth = add_ark_oidc_client(app, **section, response_mode="form_post", **options)
    elif how == "config key":
        auth = add_ark_oidc_client(app, {**section, "response_mode": "form_post"}, **options)
    elif how == "appsettings section":
        appsettings = {"ark_oauth_client": {**section, "ResponseMode": "form_post"}}
        auth = add_ark_oidc_client(app, appsettings, **options)
    else:
        auth = ark_flask(app, **section, response_mode="form_post", **options)
    app.add_url_rule("/setup", "setup", lambda: jsonify(auth.setup_model().to_dict()))

    with app.test_client() as client:
        assert client.get("/setup").get_json()["response_mode"] == "form_post"
        assert _query(client.get("/login").headers["Location"])["response_mode"] == "form_post"
    assert auth.client.config.response_mode == "form_post"


# -- the provider's side, as the stub plays it ---------------------------------


def test_the_provider_answers_in_the_mode_registered_for_the_client(idp):
    client = _client(idp)

    transaction = client.create_authorization_url()
    status, location, _ = _at_provider(transaction.url)
    assert status == 302 and set(_query(location)) == {"code", "state", "iss"}
    # iss arrives percent-encoded, which is the form a firewall reads as a link.
    assert "iss=http%3A%2F%2F" in location

    idp.clients["web-app"]["response_mode"] = "form_post"
    transaction = client.create_authorization_url()
    status, location, page = _at_provider(transaction.url)
    form = _Form(page)
    assert (status, location) == (200, None)
    assert (form.method, form.action) == ("post", "http://127.0.0.1:9999/signin-oidc")
    assert set(form.fields) == {"code", "state", "iss"}

    assert client.handle_callback(form.fields, transaction).access_token


def test_a_mode_other_than_the_registered_one_is_refused_and_says_so(idp, caplog):
    idp.clients["web-app"]["response_mode"] = "form_post"
    client = _client(idp, response_mode="query")
    transaction = client.create_authorization_url()

    # The refusal comes back in the registered mode, so that it arrives.
    status, _location, page = _at_provider(transaction.url)
    fields = _Form(page).fields
    assert status == 200 and fields["error"] == "invalid_request"

    with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
        with pytest.raises(ArkOAuthError) as refused:
            client.handle_callback(fields, transaction)

    assert refused.value.error == "invalid_request"
    assert (
        "this client is registered for response_mode form_post; the request asked for query."
        in refused.value.error_description
    )
    # Known to the support lexicon for certain, so the error carries the match and the log names it.
    assert refused.value.support["confidence"] == "high"
    hints = [r.getMessage() for r in caplog.records if r.getMessage().startswith("ark-support: ")]
    assert hints == [
        f"ark-support: {refused.value.support['id']}: {refused.value.support['title']}. "
        f"Run: ark-doctor --skill {refused.value.support['id']}"
    ]


# -- the callback, by POST -----------------------------------------------------


def test_a_post_callback_that_carries_the_cookie_signs_in(idp):
    idp.clients["web-app"]["response_mode"] = "form_post"
    app, _ = make_app(idp)
    with app.test_client() as client:
        fields = _answer_by_form_post(client)
        callback = client.post("/signin-oidc", data=fields)

        assert (callback.status_code, callback.headers["Location"]) == (302, "/")
        assert client.get("/").data == b"signed in"
        assert client.get("/me").get_json()["sub"] == "alice@example.com"


def test_a_post_callback_without_the_cookie_gets_the_relay_page(idp):
    idp.clients["web-app"]["response_mode"] = "form_post"
    app, _ = make_app(idp)
    cross_site = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        fields = _answer_by_form_post(client)
        # The provider's page posts from another site, so the browser sends no Lax cookie.
        response = cross_site.post("/signin-oidc", data=fields)

    assert response.status_code == 200
    assert response.headers["Content-Type"] == "text/html; charset=utf-8"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "Set-Cookie" not in response.headers

    page = response.get_data(as_text=True)
    form = _Form(page)
    assert "Signing you in…" in page
    assert (form.method, form.action) == ("post", "/signin-oidc")
    assert form.fields == {**fields, "ark_relay": "1"}
    assert form.buttons == ["Continue"]

    # The policy allows the page's one script by the hash of its exact text.
    assert form.scripts == ["document.forms[0].submit()"]
    digest = base64.b64encode(hashlib.sha256(form.scripts[0].encode()).digest()).decode()
    assert response.headers["Content-Security-Policy"] == (
        f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )


def test_the_relayed_post_signs_in(idp):
    idp.clients["web-app"]["response_mode"] = "form_post"
    app, _ = make_app(idp)
    cross_site = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        fields = _answer_by_form_post(client)
        relay = _Form(cross_site.post("/signin-oidc", data=fields).get_data(as_text=True))
        assert relay.fields["ark_relay"] == "1"

        # The page's own POST is same-origin, so this time the cookie comes with it.
        callback = client.post(relay.action, data=relay.fields)

        assert (callback.status_code, callback.headers["Location"]) == (302, "/")
        assert client.get("/").data == b"signed in"


def test_a_relayed_post_without_the_cookie_fails_and_is_not_relayed_again(idp):
    idp.clients["web-app"]["response_mode"] = "form_post"
    app, _ = make_app(idp)
    no_cookies = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        fields = _answer_by_form_post(client)
        response = no_cookies.post("/signin-oidc", data={**fields, "ark_relay": "1"})

    assert response.status_code == 400
    assert response.mimetype == "text/plain"
    assert b"could not be matched to a request from this browser" in response.data
    assert b"<form" not in response.data


def test_a_post_with_the_cookie_and_no_sign_in_behind_it_gets_the_ordinary_error(idp):
    app, _ = make_app(idp)
    with app.test_client() as client:
        client.get("/login")  # a cookie, and a sign-in this answer does not belong to
        response = client.post("/signin-oidc", data={"code": "x", "state": "not-this-one"})

    assert response.status_code == 400
    assert b"could not be matched" in response.data


def test_the_relay_page_echoes_only_an_authorization_response_and_escapes_it(idp):
    app, _ = make_app(idp)
    hostile = "\"><script>alert(1)</script>'&"
    sent = {name: f"{name}-{hostile}" for name in RELAYED}
    with app.test_client() as cross_site:
        response = cross_site.post(
            "/signin-oidc",
            data={**sent, "returnTo": "https://evil.example.com/", "extra": "never-echoed"},
            headers={"Host": "evil.example.com"},
        )

    page = response.get_data(as_text=True)
    form = _Form(page)
    assert response.status_code == 200
    # Exactly the seven fields and the marker, with their values intact once parsed back.
    assert form.fields == {**sent, "ark_relay": "1"}
    assert "never-echoed" not in page and "evil.example.com" not in page
    # A path, whatever Host the request claimed.
    assert form.action == "/signin-oidc"
    # And nothing of a value reads as markup: the page still has one script, its own.
    assert "<script>alert(1)</script>" not in page
    assert "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#x27;&amp;" in page
    assert form.scripts == [ArkCallbackRelay.SCRIPT]


def test_the_relay_page_posts_back_under_the_path_the_application_is_mounted_at(idp):
    app, _ = make_app(idp)
    with app.test_client() as cross_site:
        response = cross_site.post(
            "/signin-oidc", base_url="http://localhost/portal", data={"code": "c", "state": "s"}
        )

    assert _Form(response.get_data(as_text=True)).action == "/portal/signin-oidc"


@pytest.mark.parametrize("field", RELAYED)
def test_a_value_too_long_to_be_an_answer_is_not_relayed(idp, field):
    app, _ = make_app(idp)
    with app.test_client() as cross_site:
        fits = cross_site.post("/signin-oidc", data={"state": "s", field: "x" * 4096})
        too_long = cross_site.post("/signin-oidc", data={"state": "s", field: "x" * 5000})

    assert fits.status_code == 200 and b"ark_relay" in fits.data
    assert too_long.status_code == 400
    assert b"could not be matched" in too_long.data and b"<form" not in too_long.data


def test_a_body_over_64_kb_is_not_read(idp):
    app, _ = make_app(idp)
    with app.test_client() as client:
        fields = _answer_by_query(client)
        response = client.post("/signin-oidc", data={**fields, "padding": "x" * (64 * 1024)})
        assert response.status_code == 400
        assert b"larger than an authorization response" in response.data
        # Refused before the code was looked at: the same answer still signs in.
        assert client.post("/signin-oidc", data=fields).status_code == 302


def test_a_post_that_is_not_a_form_carries_no_answer(idp):
    app, _ = make_app(idp)
    with app.test_client() as client:
        fields = _answer_by_query(client)
        response = client.post("/signin-oidc", json=fields)

    assert response.status_code == 400
    assert b"could not be matched" in response.data


def test_a_get_callback_is_never_answered_with_the_relay_page(idp):
    app, _ = make_app(idp)
    with app.test_client() as no_cookies:
        response = no_cookies.get("/signin-oidc?code=x&state=y")

    assert response.status_code == 400
    assert b"<form" not in response.data


@pytest.mark.parametrize("auth_error_path", [None, "/sign-in-failed"])
def test_an_error_answer_by_post_is_reported_as_a_get_would_report_it(idp, auth_error_path):
    overrides = {"auth_error_path": auth_error_path} if auth_error_path else {}
    app, _ = make_app(idp, **overrides)

    def refused(send):
        with app.test_client() as client:
            state = _query(client.get("/login").headers["Location"])["state"]
            answer = {
                "error": "login_required",
                "error_description": "the user is not signed in.",
                "state": state,
                "iss": idp.issuer,
            }
            return send(client, answer)

    by_get = refused(lambda client, answer: client.get("/signin-oidc", query_string=answer))
    by_post = refused(lambda client, answer: client.post("/signin-oidc", data=answer))

    assert by_post.status_code == by_get.status_code == (302 if auth_error_path else 400)
    assert by_post.data == by_get.data
    assert by_post.headers.get("Location") == by_get.headers.get("Location")
    shown = by_post.headers["Location"] if auth_error_path else by_post.get_data(as_text=True)
    assert "login_required" in shown


def test_an_error_answer_survives_the_relay(idp):
    """The cross-site case of the test above: the refusal reaches the application by way of the page."""
    app, _ = make_app(idp)
    cross_site = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        state = _query(client.get("/login").headers["Location"])["state"]
        answer = {"error": "access_denied", "error_description": "no.", "state": state, "iss": idp.issuer}
        relay = _Form(cross_site.post("/signin-oidc", data=answer).get_data(as_text=True))
        response = client.post(relay.action, data=relay.fields)

    assert relay.fields == {**answer, "ark_relay": "1"}
    assert response.status_code == 400
    assert response.get_data(as_text=True) == "Sign-in failed: access_denied: no."


def test_an_application_that_names_query_is_told_why_the_provider_refuses_it(idp, caplog):
    idp.clients["web-app"]["response_mode"] = "form_post"
    app, _ = make_app(idp, response_mode="query")
    cross_site = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        login = client.get("/login")
        assert _query(login.headers["Location"])["response_mode"] == "query"
        _status, _location, page = _at_provider(login.headers["Location"])
        relay = _Form(cross_site.post("/signin-oidc", data=_Form(page).fields).get_data(as_text=True))
        with caplog.at_level(logging.WARNING, logger="ark_oauth_client"):
            response = client.post(relay.action, data=relay.fields)

    assert response.status_code == 400
    assert (
        "invalid_request: this client is registered for response_mode form_post; the request "
        "asked for query." in response.get_data(as_text=True)
    )
    # One line, though the failure passed through the client and the integration both.
    assert len([r for r in caplog.records if r.getMessage().startswith("ark-support: ")]) == 1


# -- the whole way round ---------------------------------------------------------


def test_an_operator_can_move_a_running_application_to_form_post(idp):
    """Nothing about the application changes: only the client's registration at the provider."""
    app, auth = make_app(idp)
    with app.test_client() as client:
        fields = _answer_by_query(client)
        assert client.get("/signin-oidc", query_string=fields).status_code == 302
        assert client.get("/").data == b"signed in"

    idp.clients["web-app"]["response_mode"] = "form_post"
    cross_site = app.test_client()  # a browser that holds no cookie of this application's
    with app.test_client() as client:
        login = client.get("/login?returnTo=/billing")
        assert "response_mode" not in _query(login.headers["Location"])
        _status, _location, page = _at_provider(login.headers["Location"])
        from_provider = _Form(page)

        relay = _Form(
            cross_site.post(urlparse(from_provider.action).path, data=from_provider.fields).get_data(
                as_text=True
            )
        )
        callback = client.post(relay.action, data=relay.fields)

        assert (callback.status_code, callback.headers["Location"]) == (302, "/billing")
        assert client.get("/billing").data == b"billing"
    assert auth.client.config.response_mode is None


# -- the set-up report ---------------------------------------------------------


def test_the_setup_report_shows_the_response_mode(idp):
    app, _ = make_app(idp)
    with app.test_client() as client:
        unset = client.get("/setup").get_json()
    app, _ = make_app(idp, response_mode="form_post")
    with app.test_client() as client:
        named = client.get("/setup").get_json()
    app, _ = make_app(idp, response_mode="fragment")
    with app.test_client() as client:
        unsupported = client.get("/setup").get_json()

    assert (unset["response_mode"], unset["unsupported_response_mode"]) == ("provider decides", None)
    assert (named["response_mode"], named["unsupported_response_mode"]) == ("form_post", None)
    # The stub lists query and form_post, as a provider that does not offer fragment would.
    assert (unsupported["response_mode"], unsupported["unsupported_response_mode"]) == (
        "fragment",
        "fragment",
    )


def test_check_setup_raises_an_unsupported_response_mode_only_when_one_is_named(idp):
    unset = _client(idp).check_setup()
    named = _client(idp, response_mode="form_post").check_setup()
    unsupported = _client(idp, response_mode="fragment").check_setup()

    assert unset["response_mode"] == "provider decides"
    assert named["response_mode"] == "form_post"
    assert not [p for p in unset["problems"] + named["problems"] if "response_mode" in p]
    assert [p for p in unsupported["problems"] if "response_mode" in p] == [
        "The provider does not support response_mode 'fragment' (it lists query, form_post). "
        "Leave response_mode unset to let the provider decide."
    ]
