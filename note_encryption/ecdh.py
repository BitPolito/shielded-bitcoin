"""ECDH for Shielded Bitcoin recipient channels.

Paper references:
    - Section 5: Note Model.
    - Section 6: Key and Address Model.
    - Section 12.1: Recipient Channels.

Experimental Jubjub/BLS12-381 profile.

This module reuses the existing phase-2 curve backend.
It does not implement a KDF or authenticated encryption.
"""

from key_derivation import params
from key_derivation.address import diversify_hash

from sbtc.curve import get_curve


# --- Internal scalar multiplication ----------------------

def _multiply_jubjub(
    scalar_bytes: bytes,
    point: bytes,
) -> bytes:

    """Multiply a canonical Jubjub scalar by a valid point."""

    if not isinstance(scalar_bytes, bytes):
        raise TypeError("Scalar must be bytes.")

    if not isinstance(point, bytes):
        raise TypeError("Point must be bytes.")

    curve = get_curve("bls12_381")

    scalar = curve.Scalar.from_canonical_bytes(
        scalar_bytes
    )

    validated_point = curve.decode_point(point)

    if validated_point != point:
        raise ValueError(
            "Noncanonical Jubjub point."
        )

    return curve.point_mul(
        scalar,
        validated_point,
    )


# --- Ephemeral public key --------------------------------

def derive_ephemeral_public_key(
    sk_eph: bytes,
    d: bytes,
) -> bytes:

    """Compute pk_eph = [sk_eph] DiversifyHash(d)."""

    if not isinstance(d, bytes):
        raise TypeError("Diversifier must be bytes.")

    if get_curve(params.PROFILE).profile != "bls12_381":
        raise ValueError(
            "Incompatible key derivation profile."
        )

    g_d = diversify_hash(d)

    return _multiply_jubjub(
        sk_eph,
        g_d,
    )


# --- Elliptic Curve Diffie-Hellman ------------------------

def ecdh(
    secret_scalar: bytes,
    public_point: bytes,
) -> bytes:

    """Compute the raw ECDH shared point.

    Sender:
        S = [sk_eph] pk_d

    Recipient:
        S = [sk_view] pk_eph

    Returns:
        Canonical compressed Jubjub point (32 bytes).

    The returned point is secret key material.
    It must be processed by the note KDF before use.
    """

    return _multiply_jubjub(
        secret_scalar,
        public_point,
    )