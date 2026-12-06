"""
The hint this library adds where it already reports a failure.

A failed sign-in or an unreadable discovery document is reported as it always was: the same error
type, message, status and redirect. Beside it, when the lexicon knows the failure for certain, one
line goes to the log naming the skill, and the match is left on the error as ``error.support``, so
that the person reading either has the cause and the fix one command away.

Only a ``high`` match is ever mentioned. A hint that is sometimes wrong sends somebody the wrong
way at the moment they are least able to tell.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from .core import diagnose

__all__ = ["LIBRARY", "note_failure"]

#: This library's name in the lexicon.
LIBRARY = "python"


def note_failure(error: BaseException, logger: logging.Logger) -> Optional[Dict[str, Any]]:
    """
    Looks a failure's text up in the lexicon, and returns the match when it is a confident one.

    A failure is looked up once, by whoever is nearest its cause: an error that already carries an
    answer is not looked up again further out, and so is not logged twice.

    Never raises. A hint that cannot be worked out is no reason for a sign-in to fail differently.
    """
    try:
        if "support" in getattr(error, "__dict__", {}):
            return error.support  # type: ignore[attr-defined]

        # The HTTP status, where the failure was an answer from the provider (0 when it was not).
        status = getattr(error, "status", None) or None
        report = diagnose(str(error), status=status, library=LIBRARY, max=1)
        match = report["matches"][0] if report["matches"] else None
        if match is not None and match.get("confidence") != "high":
            match = None

        try:
            error.support = match  # type: ignore[attr-defined]
        except Exception:  # nosec B110 - an exception type without a __dict__ still gets the log line
            pass

        if match is not None:
            logger.warning(
                "ark-support: %s: %s. Run: ark-doctor --skill %s",
                match["id"],
                match["title"],
                match["id"],
            )
        return match
    except Exception:  # nosec B110 - see the docstring: the hint must never be the failure
        return None
