"""Curve interface.

Only `Scalar` is implemented here. Every group operation is intentionally left
unimplemented: the paper does not fix the curve, and the real implementation
must come from a vetted library compatible with the proving system (e.g. a
SNARK-friendly curve such as Jubjub). Replace the stubs below, keeping the
same signatures, and the rest of the package keeps working.
"""
from __future__ import annotations

from typing import Any #variable can be of any type, useful because we haven't implemented the curve yet

# Opaque point type: its representation depends on the chosen curve, now we keep Any.
Point = Any

# Order of the prime-order subgroup of Jubjub.
#
# Jubjub is defined over the scalar field of BLS12-381, but its own
# scalar field has a different modulus.
#
# ORDER is the modulus used for scalar multiplication on Jubjub.
# It must NOT be confused with the Jubjub base field modulus,
# which is also the scalar field modulus of BLS12-381.
#
# Reference: ark-ed-on-bls12-381 (Jubjub scalar field Fr).
ORDER = 6554484396890773809930967563523245729705921265872317281365359162392183254199


class Scalar:
    """Non-zero scalar modulo the group order."""

    __slots__ = ("_v",) #slots used to avoid that the class can have arbitrary attributes, now it will only accept the attribute _v, which is the value of the scalar

    def __init__(self, value: int):
        value %= ORDER
        if value == 0:
            raise ValueError("the zero scalar is not allowed")
        self._v = value

    @classmethod
    def from_bytes(cls, data: bytes) -> "Scalar":
        """ScalarFromBytes: interpret 32 little-endian bytes as an integer.

        PROVISIONAL IMPLEMENTATION:
        The integer is reduced modulo the prime-order subgroup of Jubjub.

        Modular reduction introduces a small distribution bias when the
        input is uniformly distributed over 256 bits. The final protocol
        must specify whether to use modular reduction, rejection sampling,
        or another suitable hash-to-scalar construction.

        This method rejects zero scalars through the Scalar constructor.
        """

        if not isinstance(data, bytes):
            raise TypeError("Scalar encoding must be bytes.")

        if len(data) != 32:
            raise ValueError("exactly 32 bytes are required")

        return cls(int.from_bytes(data, "little"))

    @classmethod
    def from_canonical_bytes(cls, data: bytes) -> "Scalar":
        """Decode a canonical 32-byte little-endian Jubjub scalar.

        Unlike ScalarFromBytes, this method does not reduce the
        decoded integer modulo the subgroup order.

        Non-canonical encodings (values >= ORDER) are rejected.
        Zero is also rejected because this Scalar class represents
        non-zero scalars, as required for secret key material.

        This method will be used when decoding serialized scalars
        that must already be in canonical form.
        """

        if not isinstance(data, bytes):
            raise TypeError("Scalar encoding must be bytes.")

        if len(data) != 32:
            raise ValueError("exactly 32 bytes are required")

        value = int.from_bytes(data, "little")

        if value == 0 or value >= ORDER:
            raise ValueError("Invalid canonical Jubjub scalar.")

        return cls(value)

    def to_bytes(self) -> bytes:
        """BytesFromScalar: canonical 32-byte little-endian encoding.

        The scalar is already reduced modulo the Jubjub subgroup order,
        so the resulting representation is canonical.
        """
        return self._v.to_bytes(32, "little")

    @property #property to call the value of the scalar without using the _v attribute directly and without using the function call, so we can use scalar.value instead of scalar.value()
    def value(self) -> int:
        return self._v

    def __repr__(self) -> str:  # never expose the value, so if somebody prints a Scalar instance, it will not leak the value of the scalar but will show "Scalar(<redacted>)"
        return "Scalar(<redacted>)"


# --- Group operations: NOT IMPLEMENTED (interface only) ----------------------

def point_mul(k: int, point: Point) -> Point:
    """Scalar multiplication [k]point."""
    raise NotImplementedError("point_mul: select a curve library")


def encode_point(point: Point) -> bytes: #to convert a point to bytes
    """Canonical compressed encoding of a point."""
    raise NotImplementedError("encode_point: select a curve library")


def decode_point(data: bytes) -> Point: #to convert bytes to a point
    """Canonical decoding; must reject every non-canonical encoding."""
    raise NotImplementedError("decode_point: select a curve library")


def hash_to_curve(tag: bytes, msg: bytes) -> Point: #transform a message into a point on the curve, will be used to construct a generator Gd from d
    """Deterministic hash to a prime-order subgroup point (for DiversifyHash)."""
    raise NotImplementedError("hash_to_curve: select a curve library")
