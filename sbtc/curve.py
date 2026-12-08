"""High-level curve interface dispatching to Jubjub or Baby Jubjub by profile.

Supports both explicit profile objects (`Curve("bls12_381")` / `Curve("bn254")`)
and module-level functions (`Scalar`, `point_mul`, `encode_point`, `decode_point`,
`hash_to_curve`) bound to the active profile.
"""
from __future__ import annotations

from typing import Literal, Union

from sbtc._core import BabyJubjubBackend, JubjubBackend

Point = bytes
ProfileName = Literal["bls12_381", "bn254", "jubjub", "baby_jubjub"]
CanonicalProfile = Literal["bls12_381", "bn254"]

# Subgroup orders (read directly from the Rust arkworks backends)
JUBJUB_ORDER: int = JubjubBackend().order
BABY_JUBJUB_ORDER: int = BabyJubjubBackend().order


def _normalize_profile(profile: str) -> CanonicalProfile:
    p = profile.lower().strip()
    if p in ("bls12_381", "jubjub"):
        return "bls12_381"
    if p in ("bn254", "baby_jubjub", "babyjubjub"):
        return "bn254"
    raise ValueError(
        f"Unsupported curve profile '{profile}'. Expected 'bls12_381' (jubjub) or 'bn254' (baby_jubjub)."
    )


class Scalar:
    """Non-zero scalar modulo the active curve's prime-order subgroup."""

    __slots__ = ("_v", "_order")
    ORDER: int = JUBJUB_ORDER

    def __init__(self, value: int):
        order = self.ORDER
        value %= order
        if value == 0:
            raise ValueError("the zero scalar is not allowed")
        self._v = value
        self._order = order

    @classmethod
    def from_bytes(cls, data: bytes) -> "Scalar":
        """ScalarFromBytes: interpret 32 little-endian bytes and reduce mod ORDER."""
        if not isinstance(data, bytes):
            raise TypeError("Scalar encoding must be bytes.")
        if len(data) != 32:
            raise ValueError("exactly 32 bytes are required")
        return cls(int.from_bytes(data, "little"))

    @classmethod
    def from_canonical_bytes(cls, data: bytes) -> "Scalar":
        """Decode a canonical 32-byte little-endian scalar without modular reduction."""
        if not isinstance(data, bytes):
            raise TypeError("Scalar encoding must be bytes.")
        if len(data) != 32:
            raise ValueError("exactly 32 bytes are required")

        value = int.from_bytes(data, "little")
        if value == 0 or value >= cls.ORDER:
            raise ValueError("Invalid canonical scalar.")

        return cls(value)

    def to_bytes(self) -> bytes:
        """BytesFromScalar: canonical 32-byte little-endian encoding."""
        return self._v.to_bytes(32, "little")

    @property
    def value(self) -> int:
        return self._v

    @property
    def order(self) -> int:
        return self._order

    def __repr__(self) -> str:
        return "Scalar(<redacted>)"


class JubjubScalar(Scalar):
    ORDER = JUBJUB_ORDER


class BabyJubjubScalar(Scalar):
    ORDER = BABY_JUBJUB_ORDER


class Curve:
    """Embedded Twisted Edwards curve selected by proving profile."""

    def __init__(self, profile: ProfileName = "bls12_381"):
        self.profile: CanonicalProfile = _normalize_profile(profile)
        if self.profile == "bls12_381":
            self._backend = JubjubBackend()
            self.Scalar: type[Scalar] = JubjubScalar
        else:
            self._backend = BabyJubjubBackend()
            self.Scalar: type[Scalar] = BabyJubjubScalar
        self.order: int = self.Scalar.ORDER

    def point_mul(self, k: Union[int, Scalar], point: Point) -> Point:
        """Scalar multiplication [k]point."""
        if not isinstance(point, bytes):
            raise TypeError("Point must be bytes.")

        if isinstance(k, Scalar):
            if k.order != self.order:
                raise ValueError("Scalar belongs to a different curve order.")
            scalar_bytes = k.to_bytes()
        elif isinstance(k, int) and not isinstance(k, bool):
            scalar_bytes = self.Scalar(k).to_bytes()
        else:
            raise TypeError("Scalar multiplier k must be an int or Scalar.")

        return self._backend.point_mul(scalar_bytes, point)

    def encode_point(self, point: Point) -> bytes:
        """Canonical compressed encoding of a point."""
        if not isinstance(point, bytes):
            raise TypeError("Point must be bytes.")
        return self._backend.validate_point(point)

    def decode_point(self, data: bytes) -> Point:
        """Canonical decoding; rejects every non-canonical or non-subgroup encoding."""
        if not isinstance(data, bytes):
            raise TypeError("Point encoding must be bytes.")
        return self._backend.validate_point(data)

    def hash_to_curve(self, tag: bytes, msg: bytes) -> Point:
        """Deterministic hash to a prime-order subgroup point (for DiversifyHash)."""
        if not isinstance(tag, bytes) or not isinstance(msg, bytes):
            raise TypeError("tag and msg must be bytes.")
        return self._backend.hash_to_curve(tag, msg)

    def point_coords(self, point: Point) -> tuple[bytes, bytes]:
        """Extract affine (x, y) in the curve's base field (SNARK Fr) for Poseidon KDF."""
        if not isinstance(point, bytes):
            raise TypeError("Point must be bytes.")
        return self._backend.point_coords(point)


# --- Module-level active profile & drop-in functions -------------------------

_CURVES: dict[CanonicalProfile, Curve] = {
    "bls12_381": Curve("bls12_381"),
    "bn254": Curve("bn254"),
}
_ACTIVE_CURVE: Curve = _CURVES["bls12_381"]
ORDER: int = _ACTIVE_CURVE.order
Scalar.ORDER = ORDER


def get_curve(profile: ProfileName | None = None) -> Curve:
    """Return the Curve instance for `profile` (or the currently active one)."""
    if profile is None:
        return _ACTIVE_CURVE
    return _CURVES[_normalize_profile(profile)]


def set_profile(profile: ProfileName) -> Curve:
    """Switch the module-level active curve profile ('bls12_381' or 'bn254')."""
    global _ACTIVE_CURVE, ORDER
    _ACTIVE_CURVE = _CURVES[_normalize_profile(profile)]
    ORDER = _ACTIVE_CURVE.order
    Scalar.ORDER = ORDER
    return _ACTIVE_CURVE


def point_mul(k: Union[int, Scalar], point: Point) -> Point:
    """Scalar multiplication [k]point on the active profile curve."""
    return _ACTIVE_CURVE.point_mul(k, point)


def encode_point(point: Point) -> bytes:
    """Canonical compressed encoding of a point on the active profile curve."""
    return _ACTIVE_CURVE.encode_point(point)


def decode_point(data: bytes) -> Point:
    """Canonical decoding on the active profile curve."""
    return _ACTIVE_CURVE.decode_point(data)


def hash_to_curve(tag: bytes, msg: bytes) -> Point:
    """Deterministic hash to a prime-order subgroup point on the active profile curve."""
    return _ACTIVE_CURVE.hash_to_curve(tag, msg)


def point_coords(point: Point) -> tuple[bytes, bytes]:
    """Extract affine (x, y) coordinates on the active profile curve."""
    return _ACTIVE_CURVE.point_coords(point)