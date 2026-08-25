#!/usr/bin/env python3
"""
Admin-gated: mint a one-time enrollment link for a seeded user.

The returned URL is opened by a human in a real browser to register their
first passkey (a WebAuthn registration cannot be scripted). The link is
single-use and short-lived.

    python -m scripts.create_enrollment_link \
        --idp-issuer http://localhost:8000 \
        --admin-token "$IDP_ADMIN_BEARER_TOKEN" \
        --username alice

Prints the enrollment URL.
"""

from __future__ import annotations

import argparse

import httpx


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idp-issuer", required=True)
    parser.add_argument("--admin-token", required=True)
    parser.add_argument("--username", required=True)
    args = parser.parse_args()

    resp = httpx.post(
        f"{args.idp_issuer}/admin/enrollment-links",
        headers={"Authorization": f"Bearer {args.admin_token}"},
        json={"username": args.username},
        timeout=10.0,
    )
    resp.raise_for_status()
    print(resp.json()["enroll_url"])


if __name__ == "__main__":
    main()
