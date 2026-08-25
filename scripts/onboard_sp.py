#!/usr/bin/env python3
"""
Admin-gated SP onboarding: register a relying party with the IDP.

Onboarding is deliberately NOT self-service -- it requires the admin bearer
token. A new SP is just a DB row (POST /admin/clients); no IDP redeploy is
needed, but an operator action is.

    python -m scripts.onboard_sp \
        --idp-issuer http://localhost:8000 \
        --admin-token "$IDP_ADMIN_BEARER_TOKEN" \
        --client-name "Acme Notes" \
        --redirect-uri http://localhost:8100/callback \
        --webhook-url http://localhost:8100/webhooks/idp-notification \
        --public-jwk '<the JSON printed by generate_sp_keypair>'

Prints the assigned client_id -- set it as SP_CLIENT_ID for that instance.
"""

from __future__ import annotations

import argparse
import json

import httpx


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idp-issuer", required=True)
    parser.add_argument("--admin-token", required=True)
    parser.add_argument("--client-name", required=True)
    parser.add_argument("--redirect-uri", required=True, action="append",
                        help="may be given more than once")
    parser.add_argument("--webhook-url", default=None)
    parser.add_argument("--public-jwk", required=True, help="public JWK as a JSON string")
    args = parser.parse_args()

    public_jwk = json.loads(args.public_jwk)
    resp = httpx.post(
        f"{args.idp_issuer}/admin/clients",
        headers={"Authorization": f"Bearer {args.admin_token}"},
        json={
            "client_name": args.client_name,
            "redirect_uris": args.redirect_uri,
            "public_jwk": public_jwk,
            "webhook_url": args.webhook_url,
        },
        timeout=10.0,
    )
    resp.raise_for_status()
    client_id = resp.json()["client_id"]
    print(client_id)


if __name__ == "__main__":
    main()
