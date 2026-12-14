"""Recipient note key derivation.

Paper reference:
    Section 12.1: Recipient Channels.

Experimental Jubjub/BLS12-381 profile.

Derives the HtAE root key from a validated
ECDH shared point and an ephemeral public point.
"""

from typing import Final


POINT_BYTES: Final[int] = 32


def derive_note_key(
    shared_secret: bytes,
    pk_eph: bytes,
) -> bytes:

    """Derive a canonical 32-byte HtAE root key."""

    if not isinstance(shared_secret, bytes):
        raise TypeError(
            "Shared secret must be bytes."
        )

    if not isinstance(pk_eph, bytes):
        raise TypeError(
            "Ephemeral public key must be bytes."
        )

    if len(shared_secret) != POINT_BYTES:
        raise ValueError(
            "Shared secret must be exactly 32 bytes."
        )

    if len(pk_eph) != POINT_BYTES:
        raise ValueError(
            "Ephemeral public key must be exactly 32 bytes."
        )

    from sbtc._core import derive_note_key_bytes

    return derive_note_key_bytes(
        shared_secret,
        pk_eph,
    )