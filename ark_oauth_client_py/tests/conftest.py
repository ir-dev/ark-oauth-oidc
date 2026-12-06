from __future__ import annotations

import pytest

from .stub_idp import UPDATED_AT, StubIdp


@pytest.fixture(scope="module")
def idp():
    with StubIdp() as server:
        yield server


@pytest.fixture(autouse=True)
def _reset(idp):
    """Each test starts with an empty request log and the default user."""
    idp.requests.clear()
    idp.revoked.clear()
    idp.ark_claims = ["billing.admin", "reports.read"]
    idp.access_token_lifetime = 3600
    idp.publish_audience = True
    idp.rotate_refresh_tokens = True
    idp.agents = {}
    for record in idp.clients.values():
        record.pop("response_mode", None)
    idp.user_claims_at = {}
    idp.user = {
        "sub": "alice@example.com",
        "name": "Alice Example",
        "email": "alice@example.com",
        "email_verified": True,
        "updated_at": UPDATED_AT,
    }
    yield
