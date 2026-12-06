"""
The automated check for the skill ``callback-403-firewall-iss`` (probe id ``callback-query-url``).

Every answer to a sign-in carries ``iss``, the identity server's own address (RFC 9207). A web
application firewall in front of the application may take a query-string value that is a link to
another host for an attack, and answer the callback with its own 403 before the application runs.
The application then logs nothing, which is what makes it hard to see.

The check asks the callback address twice, once with ``iss`` as the link it really is and once with
the same value less its scheme, and compares the two answers. Nothing is signed in and nothing is
changed: both requests are GETs that carry no code and no state.
"""

from __future__ import annotations

import http.client
import socket
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import quote, urlsplit

__all__ = ["PROBE_ID", "SKILL_ID", "probe_callback"]

PROBE_ID = "callback-query-url"
SKILL_ID = "callback-403-firewall-iss"
TIMEOUT_SECONDS = 10.0

#: What a firewall answers with when it refuses a request: 403 everywhere, 406 from ModSecurity on
#: some shared hosts.
_REFUSALS = (403, 406)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is the application's answer, and the answer is what is being asked for."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _http_url(value: str, name: str) -> str:
    """Only http and https: this is a check of a web address, never a way to read anything else."""
    text = (value or "").strip()
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError(f"{name} must be an http or https URL, but is '{value}'.")
    return text


def _status_of(url: str, timeout: float) -> Tuple[Optional[int], Optional[str]]:
    """``(status, None)``, or ``(None, why)`` when no answer came back."""
    from .. import __version__

    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": f"ark-doctor/{__version__}", "Accept": "*/*"}
    )
    try:
        # The scheme was checked by _http_url, so this never opens a file: or ftp: address.
        with opener.open(request, timeout=timeout) as response:  # nosec B310
            return int(response.status), None
    except urllib.error.HTTPError as error:  # a status, not a failure to reach the server
        return int(error.code), None
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        socket.timeout,
        TimeoutError,
        OSError,
        ValueError,
    ) as error:
        return None, str(getattr(error, "reason", None) or error) or type(error).__name__


def probe_callback(
    redirect_uri: str,
    issuer: str,
    *,
    timeout: float = TIMEOUT_SECONDS,
    fetch: Optional[Callable[[str, float], Tuple[Optional[int], Optional[str]]]] = None,
) -> Dict[str, Any]:
    """
    Tells whether something in front of ``redirect_uri`` refuses a callback because ``iss`` is a
    link.

    Two GET requests, redirects not followed::

        A: {redirect_uri}?ark_probe=1&iss={issuer, percent-encoded}
        B: {redirect_uri}?ark_probe=1&iss={issuer without its scheme, percent-encoded}

    Returns ``{"probe", "blocked", "with_link", "without_link", "skill", "note"}``. ``blocked`` is
    ``True`` when A is refused (403 or 406) and B is answered differently, ``False`` when A is not
    refused, and ``None`` when the two answers do not settle it or a request failed; ``note`` says
    which. Raises :class:`ValueError` for an address that is not http or https.

    ``fetch`` replaces the HTTP call, as ``(url, timeout) -> (status, error)``, for a test or for a
    host that is reached through a proxy.
    """
    target = _http_url(redirect_uri, "redirect_uri")
    link = _http_url(issuer, "issuer")
    bare = link.split("://", 1)[1]

    joiner = "&" if "?" in target else "?"
    with_link_url = f"{target}{joiner}ark_probe=1&iss={quote(link, safe='')}"
    without_link_url = f"{target}{joiner}ark_probe=1&iss={quote(bare, safe='')}"

    send = fetch or _status_of
    with_link, with_error = send(with_link_url, timeout)
    without_link, without_error = send(without_link_url, timeout)

    blocked: Optional[bool]
    if with_link is None or without_link is None:
        blocked = None
        failed = "with the link" if with_link is None else "without the link"
        reason = with_error if with_link is None else without_error
        note = (
            f"The request {failed} got no answer ({reason or 'no reason given'}), so nothing can "
            "be said. Check the address and that this machine can reach it."
        )
    elif with_link not in _REFUSALS:
        blocked = False
        note = (
            f"The callback address answered {with_link} with iss as a link, so nothing in front of "
            "the application refuses it from here. A firewall may still treat another network "
            "differently."
        )
    elif without_link != with_link:
        blocked = True
        note = (
            f"The callback address answers {with_link} when iss is a link and {without_link} when "
            "it is not: something in front of the application reads iss as a link to another host "
            f"and refuses it. Run: ark-doctor --skill {SKILL_ID}"
        )
    else:
        blocked = None
        note = (
            f"The callback address answers {with_link} with and without a link in iss, so the link "
            "is not what is refused here. Something refuses the address itself."
        )

    return {
        "probe": PROBE_ID,
        "blocked": blocked,
        "with_link": with_link,
        "without_link": without_link,
        "skill": SKILL_ID if blocked else None,
        "note": note,
    }
