from __future__ import annotations

from typing import Literal, Sequence, Union
from sbtc._core import PoseidonBls12381, PoseidonBn254

CurveName = Literal["bls12_381", "bn254"]
FieldInput = Union[int, bytes]

# Scalar field moduli (Fr) for both curves
BLS12_381_FR_MODULUS = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BN254_FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001

MAX_PACK_BYTES = 31

def pack31(data: bytes) -> bytes:
    """Pack up to 31 bytes into a canonical 32-byte little-endian field element.

    Cap inputs at 31 bytes (248 bits): strictly less than the prime field modulus p
    on both BLS12-381 (255-bit) and BN254 (254-bit). This guarantees an injective
    byte-to-field mapping without modular wrap-around collisions.
    """
    if len(data) > MAX_PACK_BYTES:
        raise ValueError(
            f"Input exceeds {MAX_PACK_BYTES}-byte injective limit: got {len(data)} bytes"
        )
    return data.ljust(32, b"\x00")


def pack_fixed(data: bytes, expected_len: int) -> bytes:
    """Pack a fixed-width protocol field (expected_len <= 31) into a 32-byte LE element."""
    if expected_len > MAX_PACK_BYTES:
        raise ValueError(
            f"expected_len exceeds {MAX_PACK_BYTES}-byte limit: {expected_len}"
        )
    if len(data) != expected_len:
        raise ValueError(f"Expected exactly {expected_len} bytes, got {len(data)}")
    return data.ljust(32, b"\x00")


def pack_bytes(data: bytes) -> list[bytes]:
    """Chunk an arbitrary-length byte string into 31-byte canonical field elements."""
    return [
        pack31(data[i : i + MAX_PACK_BYTES])
        for i in range(0, len(data), MAX_PACK_BYTES)
    ]


class PoseidonHasher:
    """High-level Python wrapper for the Rust/arkworks Poseidon implementation."""

    def __init__(
        self,
        curve: CurveName = "bls12_381",
        rate: int = 2,
        full_rounds: int = 8,
        partial_rounds: int = 57,
        alpha: int = 5,
    ) -> None:
        self.curve = curve

        if curve == "bls12_381":
            self._modulus = BLS12_381_FR_MODULUS
            self._backend = PoseidonBls12381(rate, full_rounds, partial_rounds, alpha)
        elif curve == "bn254":
            self._modulus = BN254_FR_MODULUS
            self._backend = PoseidonBn254(rate, full_rounds, partial_rounds, alpha)
        else:
            raise ValueError(f"Unsupported curve: {curve}. Expected 'bls12_381' or 'bn254'.")

    @property
    def modulus_bit_size(self) -> int:
        """Bit size of the underlying scalar field modulus."""
        return self._backend.modulus_bit_size

    def to_bytes(self, value: FieldInput) -> bytes:
        """Convert an int or bytes value into a canonical 32-byte little-endian buffer."""
        if isinstance(value, bytes):
            if len(value) != 32:
                raise ValueError(f"Expected 32 bytes, got {len(value)}.")
            return value

        if isinstance(value, int):
            if value < 0 or value >= self._modulus:
                raise ValueError(f"Integer out of range for {self.curve} scalar field.")
            return value.to_bytes(32, "little")

        raise TypeError(f"Unsupported input type: {type(value)}. Expected int or bytes.")

    @staticmethod
    def to_int(digest: bytes) -> int:
        """Convert a 32-byte little-endian digest into a Python integer."""
        return int.from_bytes(digest, "little")

    def hash(self, inputs: Sequence[FieldInput]) -> bytes:
        """Compute the Poseidon hash of a sequence of field elements and return 32 bytes."""
        serialized = [self.to_bytes(x) for x in inputs]
        return self._backend.hash(serialized)

    def hash_int(self, inputs: Sequence[FieldInput]) -> int:
        """Compute the Poseidon hash and return the resulting field element as an int."""
        return self.to_int(self.hash(inputs))

    def hash_many(self, batches: Sequence[Sequence[FieldInput]]) -> list[bytes]:
        """Batch-hash multiple input sequences to minimize FFI call overhead."""
        serialized_batches = [
            [self.to_bytes(x) for x in batch]
            for batch in batches
        ]
        return self._backend.hash_many(serialized_batches)