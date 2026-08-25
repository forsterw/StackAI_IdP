#!/usr/bin/env python3
"""
Print a fresh key-encryption-key (KEK).

Use one for IDP_KEY_ENCRYPTION_KEY and a SEPARATE one for each SP's
SP_KEY_ENCRYPTION_KEY -- workloads never share KEKs.

    python -m scripts.generate_kek
"""

from __future__ import annotations

from common.crypto import SecretBox


def main() -> None:
    print(SecretBox.generate_kek())


if __name__ == "__main__":
    main()
