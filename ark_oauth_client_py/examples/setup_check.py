"""
Checking the setup — run it in CI, or render it on a health page.

    ARK_AUTHORITY=... ARK_CLIENT_ID=... python examples/setup_check.py

Pairs local configuration with the provider's live metadata and reports what does not line up: a
wrong port, a stopped provider, an issuer mismatch, a scope this client is not registered for, an
authentication method the tenant does not offer. Without it, the first symptom of any of these is
`invalid_request` on a page a user is looking at.

Exits non-zero when something is wrong, so it fails a pipeline rather than a sign-in.
"""

import sys

from ark_oauth_client import ArkAuthConfig, ArkOAuthClient, ArkSetupProbe

from config import ORIGIN, REQUIRE_HTTPS, client_config


def main():
    config = ArkAuthConfig.from_mapping(client_config())

    # The renderable view: everything an operator needs to check a registration. Outside a request
    # the probe cannot know what sign-out sends, so it is told: the Flask integration's /logout sends
    # {origin}/ unless post_logout_redirect_uri is set (auth.setup_model() inside a request says
    # so itself). Every returnUrl the app passes to /ark/sign-out is one more address to register.
    model = ArkSetupProbe(config).probe(
        origin=ORIGIN,
        post_logout_redirect_uri=config.post_logout_redirect_uri or f"{ORIGIN}/",
    )
    print(f"authority          : {model.authority}")
    print(f"client_id          : {model.client_id}")
    print(f"redirect_uri       : {model.redirect_uri}   <- register this exactly")
    print(f"post_logout_uri    : {model.post_logout_redirect_uri}   <- and this")
    print(f"response mode      : {model.response_mode}")
    print(f"discovery          : {'ok' if model.discovery_ok else model.discovery_error}")

    if model.discovery_ok:
        print(f"issuer             : {model.issuer}")
        print(f"issuer mismatch    : {model.issuer_mismatch}")
        print(f"dynamic reg.       : {model.supports_dynamic_registration}")
        print(f"client credentials : {model.supports_client_credentials}")
        print(f"admin console      : {model.admin_console_url}")
        print(f"integration page   : {model.integration_page_url}")
        if model.unsupported_scopes:
            print(f"unpublished scopes : {', '.join(model.unsupported_scopes)}")
        if model.unsupported_response_mode:
            print(f"unsupported mode   : {model.unsupported_response_mode}")

    # The protocol client's own report adds the problems as sentences.
    client = ArkOAuthClient(
        authority=config.resolve_authority(),
        client_id=config.client_id,
        client_secret=config.client_secret or None,
        require_https=REQUIRE_HTTPS,
        # Unset unless the section names one: the provider then answers in the registered mode.
        response_mode=config.response_mode,
    )
    report = client.check_setup(origin=ORIGIN)

    if report["problems"]:
        print("\nProblems:")
        for problem in report["problems"]:
            print(f"  - {problem}")
        sys.exit(1)

    print("\nNo problems found.")


if __name__ == "__main__":
    main()
