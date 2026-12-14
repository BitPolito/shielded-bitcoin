"""Experimental HtAE boundary for Shielded Bitcoin.

Ciphertext format:
    c0 || c1 || Ta || Tc

All cryptographic operations are performed by the Rust backend.
"""

from __future__ import annotations

from typing import Final

from sbtc.safe import (
    FIELD_BYTES,
    FULL_HTAE_CIPHERTEXT_BYTES,
    _canonical_field_bytes,
    pack_note_51,
    unpack_note_51,
)


# --- Protocol parameters ----------------------------------

HTAE_AD_FIELDS: Final[int] = 4
HTAE_AD_BYTES: Final[int] = HTAE_AD_FIELDS * FIELD_BYTES

HTAE_KEY_BYTES: Final[int] = FIELD_BYTES

HTAE_CIPHERTEXT_BYTES: Final[int] = (
    FULL_HTAE_CIPHERTEXT_BYTES
)


# --- Associated data validation ---------------------------

def _canonical_ad_bytes(associated_data: bytes) -> bytes:

    if (
        not isinstance(associated_data, bytes)
        or len(associated_data) != HTAE_AD_BYTES
    ):
        raise ValueError(
            "HtAE associated data must be exactly 128 bytes"
        )

    for i in range(HTAE_AD_FIELDS):

        start = i * FIELD_BYTES
        end = start + FIELD_BYTES

        _canonical_field_bytes(
            associated_data[start:end],
            f"ad[{i}]",
        )

    return associated_data


# --- HtAE encryption -------------------------------------

def htae_encrypt_blocks(
    key: bytes,
    nonce: bytes,
    associated_data: bytes,
    plaintext: bytes,
) -> bytes:

    """Encrypt a 51-byte note into a 128-byte ciphertext."""

    from sbtc._core import htae_encrypt_field_blocks

    k = _canonical_field_bytes(key, "key")
    n = _canonical_field_bytes(nonce, "nonce")
    ad = _canonical_ad_bytes(associated_data)

    m0, m1 = pack_note_51(plaintext)

    c0, c1, ta, tc = htae_encrypt_field_blocks(
        k,
        n,
        ad,
        m0,
        m1,
    )

    return (
        bytes(c0)
        + bytes(c1)
        + bytes(ta)
        + bytes(tc)
    )


# --- HtAE decryption -------------------------------------

def htae_decrypt_blocks(
    key: bytes,
    nonce: bytes,
    associated_data: bytes,
    ciphertext: bytes,
) -> bytes:

    """Authenticate and decrypt a 128-byte HtAE ciphertext."""

    from sbtc._core import htae_decrypt_field_blocks

    k = _canonical_field_bytes(key, "key")
    n = _canonical_field_bytes(nonce, "nonce")
    ad = _canonical_ad_bytes(associated_data)

    if (
        not isinstance(ciphertext, bytes)
        or len(ciphertext) != HTAE_CIPHERTEXT_BYTES
    ):
        raise ValueError(
            "HtAE ciphertext must be exactly 128 bytes"
        )

    c0 = _canonical_field_bytes(
        ciphertext[:32], "c0"
    )

    c1 = _canonical_field_bytes(
        ciphertext[32:64], "c1"
    )

    ta = _canonical_field_bytes(
        ciphertext[64:96], "Ta"
    )

    tc = _canonical_field_bytes(
        ciphertext[96:128], "Tc"
    )

    m0, m1 = htae_decrypt_field_blocks(
        k,
        n,
        ad,
        c0,
        c1,
        ta,
        tc,
    )

    return unpack_note_51(
        bytes(m0),
        bytes(m1),
    )