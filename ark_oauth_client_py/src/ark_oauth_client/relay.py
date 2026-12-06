"""
The page that brings a form-post sign-in back with its cookie.

With ``response_mode=form_post`` the provider's page posts the answer to the callback. That is a
POST from another site, and a browser sends no ``SameSite=Lax`` cookie with one, so the callback
cannot find the sign-in it started: the state, the nonce and the PKCE verifier are behind exactly
such a cookie. Loosening the cookie to ``SameSite=None`` would hand it to every cross-site request
there is. Instead the callback answers that first POST with this page, which posts the same values
once more. The second POST comes from the application's own origin, so the cookie rides along, and
it is processed as any callback is.

Nothing is trusted because of the relay. The values are the ones the browser was given anyway, and
every check (``state``, ``iss``, the nonce, PKCE) is made on the second POST exactly as on a GET.

Kept away from any one web framework: :mod:`ark_oauth_client.flask` serves it, and a callback
written by hand for Django or FastAPI can do the same with :meth:`ArkCallbackRelay.wanted`,
:meth:`ArkCallbackRelay.build` and :attr:`ArkCallbackRelay.HEADERS`.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape
from typing import Any, Dict, Mapping

__all__ = ["ArkCallbackRelay"]


def _sha256_base64(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


class ArkCallbackRelay:
    """Decides when the relay page is owed, and builds it."""

    #: The only fields of the first POST that are written into the page. Anything else the request
    #: carried is dropped: the page echoes what an authorization response is made of, nothing more.
    FIELDS = ("code", "state", "iss", "error", "error_description", "error_uri", "session_state")

    #: Marks the second POST. A body that carries it is never relayed again, so a browser that
    #: sends no cookie at all gets the ordinary failure and not a loop.
    MARKER = "ark_relay"

    #: A value longer than this is not an authorization response; it is not relayed.
    MAX_VALUE_LENGTH = 4096

    #: How much of a callback's body is read at all.
    MAX_BODY_BYTES = 64 * 1024

    #: The page's one script, and the page's policy allows this exact text and no other. The hash
    #: below is worked out from the same constant the page is built from, so the two cannot drift.
    SCRIPT = "document.forms[0].submit()"
    SCRIPT_HASH = _sha256_base64(SCRIPT)

    CSP = (
        f"default-src 'none'; script-src 'sha256-{SCRIPT_HASH}'; style-src 'unsafe-inline'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )

    CONTENT_TYPE = "text/html; charset=utf-8"

    #: Sent with the page. It holds an authorization code, so it is never stored and never named
    #: in a Referer header.
    HEADERS: Mapping[str, str] = {
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": CSP,
    }

    _STYLE = (
        "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
        "font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:#f4f6fb;"
        "color:#16192b}"
        "@media (prefers-color-scheme:dark){body{background:#0d1017;color:#e8ecf5}}"
        "main{text-align:center}"
        "button{font:inherit;padding:10px 18px;border-radius:9px;cursor:pointer;"
        "border:1px solid currentColor;background:transparent;color:inherit;margin-top:14px}"
    )

    @classmethod
    def wanted(cls, method: str, form: Mapping[str, Any], *, has_cookie: bool) -> bool:
        """
        Whether this request is the first, cross-site POST: a POST, not relayed before, carrying
        none of the cookies the sign-in in progress is found through, and small enough to be an
        authorization response.

        A request that does carry the cookie is processed as it is: if its sign-in cannot be found,
        that is the ordinary failure, and another round trip would not change it.
        """
        if str(method).upper() != "POST" or has_cookie or cls.MARKER in form:
            return False
        return all(
            len(str(form[name])) <= cls.MAX_VALUE_LENGTH for name in cls.FIELDS if name in form
        )

    @classmethod
    def build(cls, action: str, form: Mapping[str, Any]) -> str:
        """
        The page. ``action`` is the callback's own path, from configuration: never a full URL and
        never anything read from a ``Host`` header, so the values can only be posted back to the
        application that was sent them.

        The button is there for a browser that does not run the script, which an application's own
        stricter Content-Security-Policy can bring about.
        """
        fields: Dict[str, str] = {name: str(form[name]) for name in cls.FIELDS if name in form}
        fields[cls.MARKER] = "1"
        inputs = "".join(
            f'<input type="hidden" name="{escape(name, quote=True)}" value="{escape(value, quote=True)}">'
            for name, value in fields.items()
        )
        return "".join(
            [
                '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                '<meta name="robots" content="noindex, nofollow">',
                f"<title>Signing you in…</title><style>{cls._STYLE}</style></head>",
                "<body><main><p>Signing you in…</p>",
                f'<form method="post" action="{escape(action, quote=True)}">{inputs}',
                '<button type="submit">Continue</button></form></main>',
                f"<script>{cls.SCRIPT}</script>",
                "</body></html>",
            ]
        )
