from __future__ import annotations

from typing import Literal, Sequence, Union
from sbtc._core import PoseidonBls12381, PoseidonBn254

CurveName = Literal["bls12_381", "bn254"]
FieldInput = Union[int, bytes]

# Scalar field moduli (Fr) for both curves
BLS12_381_FR_MODULUS = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BN254_FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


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