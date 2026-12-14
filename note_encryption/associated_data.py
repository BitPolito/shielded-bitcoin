"""
Canonical associated data for recipient note encryption.

BitPolito SAFE + HtAE profile:
    AD = (profile_id, pk_eph.x, pk_eph.y, output_index)

The four components are encoded as canonical
BLS12-381 Fr elements.

This module does not implement HtAE or authentication, but only the canonical encoding of the associated data.
"""

from typing import Final

from sbtc.curve import get_curve
from sbtc.safe import FIELD_BYTES


PROFILE_ID: Final[int] = 1
PROFILE_NAME: Final[str] = "bls12_381"

AD_FIELD_COUNT: Final[int] = 4
AD_BYTES: Final[int] = AD_FIELD_COUNT * FIELD_BYTES


def recipient_ad_fields(
    pk_eph: bytes,
    output_index: int,
) -> tuple[bytes, bytes, bytes, bytes]:
    """
    Return the four canonical field elements
    representing the recipient associated data.
    """

    if not isinstance(pk_eph, bytes):
        raise TypeError("pk_eph must be bytes.")

    if type(output_index) is not int:
        raise TypeError("output_index must be an integer.")

    if not 0 <= output_index < 2**32:
        raise ValueError(
            "output_index must fit in uint32."
        )

    curve = get_curve(PROFILE_NAME)

    # Reject invalid, identity or non-subgroup points.
    validated_point = curve.decode_point(pk_eph)

    # Reject alternative noncanonical encodings.
    if validated_point != pk_eph:
        raise ValueError(
            "Noncanonical ephemeral public key."
        )

    x, y = curve.point_coords(validated_point)

    profile_field = PROFILE_ID.to_bytes(
        FIELD_BYTES,
        "little",
    )

    index_field = output_index.to_bytes(
        FIELD_BYTES,
        "little",
    )

    return (
        profile_field,
        x,
        y,
        index_field,
    )


def encode_recipient_ad(
    pk_eph: bytes,
    output_index: int,
) -> bytes:
    """
    Serialize the four associated-data field elements
    into a canonical 128-byte representation.
    """

    return b"".join(
        recipient_ad_fields(pk_eph, output_index)
    )