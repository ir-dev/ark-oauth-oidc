"""
Ark Support: a lexicon of known issues, and a matcher over it.

Paste what was seen (an error message, the address from the address bar, a log line) and get the
known issues it fits, each with its cause, a way to confirm it and the fix::

    from ark_oauth_client import support

    report = support.diagnose(
        "/signin-oidc?code=abc&state=def&iss=https%3A%2F%2Fidp.example.com%2Fmy_idp  403 Forbidden",
        library="python",
    )
    print(support.format_report(report, "python"))

The same lexicon ships in the identity server and in every client library, and the matching rules
are the same in each, so an answer here is the answer a colleague gets in .NET or Node. It is
deterministic: no model, no network, no clock.

From a shell it is the ``ark-doctor`` command, installed with this package (or
``python -m ark_oauth_client.support``).
"""

from .callback_probe import probe_callback
from .core import diagnose, format_report, haystack, lexicon_version, skill, skills
from .hints import LIBRARY, note_failure

__all__ = [
    "diagnose",
    "skills",
    "skill",
    "format_report",
    "lexicon_version",
    "probe_callback",
    "note_failure",
    "haystack",
    "LIBRARY",
]
