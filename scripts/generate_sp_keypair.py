#!/usr/bin/env python3
"""
Generate an SP's OWN Ed25519 keypair BEFORE onboarding.

This is the load-bearing ordering of the zero-trust workload-identity model:
the SP mints its own key, encrypts the private half at rest with its own
KEK, and hands the IDP ONLY the public half. The IDP never sees a private
key, and a full IDP database compromise yields zero ability to impersonate
this SP.

    SP_KEY_ENCRYPTION_KEY=<kek> python -m scripts.generate_sp_keypair \
        --out sp/data/sp_a_private_jwk.enc --kid sp-a-key

Prints the PUBLIC JWK (as JSON) to stdout -- feed that to scripts.onboard_sp.
Writes the KEK-encrypted PRIVATE JWK to --out.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from common.crypto import SecretBox
from common.jose_keys import generate_signing_key


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="path for the encrypted private JWK")
    parser.add_argument("--kid", default="sp-key", help="key id embedded in the JWK")
    args = parser.parse_args()

    kek = os.environ.get("SP_KEY_ENCRYPTION_KEY")
    if not kek:
        raise SystemExit("SP_KEY_ENCRYPTION_KEY must be set (see scripts.generate_kek)")

    generated = generate_signing_key(args.kid)
    box = SecretBox(kek)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(box.encrypt_str(json.dumps(generated.private_jwk)))

    print(json.dumps(generated.public_jwk))
    print(f"# encrypted private JWK written to {out_path}", flush=True)


if __name__ == "__main__":
    main()
