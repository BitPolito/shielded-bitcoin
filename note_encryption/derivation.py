"""Domain-separated note seed derivation.

Paper reference:
    Section 5: Note Model.

Experimental Jubjub/BLS12-381 profile.

All cryptographic derivations are performed in Rust.
"""

from note_encryption.plaintext import RSEED_LEN


def derive_note_material(
    rseed: bytes,
) -> tuple[bytes, bytes]:

    """Derive (rho, sk_eph) from a 32-byte note seed.

    Returns:
        rho: canonical BLS12-381 Fr encoding.
        sk_eph: canonical nonzero Jubjub scalar encoding.

    Both outputs are exactly 32 bytes, little-endian.
    """

    if not isinstance(rseed, bytes):
        raise TypeError("rseed must be bytes.")

    if len(rseed) != RSEED_LEN:
        raise ValueError(
            "rseed must be exactly 32 bytes."
        )

    from sbtc._core import (
        derive_note_material as native_derive,
    )

    rho, sk_eph = native_derive(rseed)

    return rho, sk_eph