"""Experimental Python boundary for SAFE AE over two BLS12-381 Fr elements.

This module does NOT implement HtAE, ECDH, or recipient-note encryption.
The secret key passed to `safe_encrypt_blocks` MUST eventually come from HtAE.
The plaintext codec is the 31+20-byte profile selected for Shielded Bitcoin.
"""

from __future__ import annotations #future is a module that helps with forward compatibility of Python code. The annotations feature allows for postponed evaluation of type hints, which can be useful for avoiding issues with circular imports or when using types that are defined later in the code.

from typing import Final #Final is used to indicate that a variable or attribute should not be reassigned after its initial assignment. It is a way to enforce immutability in Python code, providing clarity and preventing accidental changes to important values.

FIELD_BYTES: Final[int] = 32
NOTE_BYTES: Final[int] = 51
BLOCK0_BYTES: Final[int] = 31
BLOCK1_BYTES: Final[int] = 20
AE_CIPHERTEXT_BYTES: Final[int] = 96  # c0 || c1 || tag; excludes HtAE Tc
FULL_HTAE_CIPHERTEXT_BYTES: Final[int] = 128  # reserved for the next stage
BLS12_381_FR_MODULUS: Final[int] = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def _canonical_field_bytes(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != FIELD_BYTES:
        raise ValueError(f"{name} must be 32 bytes")
    if int.from_bytes(value, "little") >= BLS12_381_FR_MODULUS:
        raise ValueError(f"{name} is not a canonical BLS12-381 field element")
    return value


def pack_note_51(plaintext: bytes) -> tuple[bytes, bytes]:
    """Injectively embed the *exactly 51-byte* note into two field elements."""
    if not isinstance(plaintext, bytes) or len(plaintext) != NOTE_BYTES:
        raise ValueError("note plaintext must be exactly 51 bytes")
    return (
        plaintext[:BLOCK0_BYTES].ljust(FIELD_BYTES, b"\x00"), #ljust pads the first 31 bytes of the plaintext to 32 bytes by adding a null byte at the end, ensuring that it fits into a field element.
        plaintext[BLOCK0_BYTES:].ljust(FIELD_BYTES, b"\x00"), #again, but this time it takes the remaining 20 bytes of the plaintext and pads it to 32 bytes with null bytes, creating the second field element.
    )


def unpack_note_51(block0: bytes, block1: bytes) -> bytes:
    """Reject noncanonical padding; never silently discard unexpected bytes."""
    _canonical_field_bytes(block0, "block0")
    _canonical_field_bytes(block1, "block1")
    if block0[BLOCK0_BYTES:] != b"\x00":
        raise ValueError("block0 has nonzero padding")
    if block1[BLOCK1_BYTES:] != b"\x00" * (FIELD_BYTES - BLOCK1_BYTES):
        raise ValueError("block1 has nonzero padding")
    return block0[:BLOCK0_BYTES] + block1[:BLOCK1_BYTES]


def safe_encrypt_blocks(
    key_material: tuple[bytes, bytes], nonce: bytes, plaintext: bytes
) -> bytes:
    """SAFE-only encryption: output 96 bytes. *Not* committing encryption."""
    from sbtc._core import safe_encrypt_field_blocks

    if len(key_material) != 2:
        raise ValueError("SAFE requires two key field elements")
    k0 = _canonical_field_bytes(key_material[0], "key0")
    k1 = _canonical_field_bytes(key_material[1], "key1")
    n = _canonical_field_bytes(nonce, "nonce")
    m0, m1 = pack_note_51(plaintext)
    c0, c1, tag = safe_encrypt_field_blocks(k0, k1, n, m0, m1)
    return bytes(c0) + bytes(c1) + bytes(tag)


def safe_decrypt_blocks(
    key_material: tuple[bytes, bytes], nonce: bytes, ciphertext: bytes
) -> bytes:
    """Authenticate first, then unpack the 51-byte note. Raise on failure."""
    from sbtc._core import safe_decrypt_field_blocks

    if len(key_material) != 2:
        raise ValueError("SAFE requires two key field elements")
    k0 = _canonical_field_bytes(key_material[0], "key0")
    k1 = _canonical_field_bytes(key_material[1], "key1")
    n = _canonical_field_bytes(nonce, "nonce")
    if not isinstance(ciphertext, bytes) or len(ciphertext) != AE_CIPHERTEXT_BYTES:
        raise ValueError("SAFE-only ciphertext must be exactly 96 bytes")
    c0 = _canonical_field_bytes(ciphertext[:32], "c0")
    c1 = _canonical_field_bytes(ciphertext[32:64], "c1")
    tag = _canonical_field_bytes(ciphertext[64:96], "tag")
    m0, m1 = safe_decrypt_field_blocks(k0, k1, n, c0, c1, tag)
    return unpack_note_51(bytes(m0), bytes(m1))


def nonce_from_public_coordinates(x: bytes, y: bytes, output_index: int) -> bytes:
    """Public nonce derivation, whose point validation belongs to the caller."""
    from sbtc._core import safe_nonce_from_public

    _canonical_field_bytes(x, "x")
    _canonical_field_bytes(y, "y")
    if not isinstance(output_index, int) or isinstance(output_index, bool):
        raise TypeError("output_index must be int")
    if not 0 <= output_index < 2**32:
        raise ValueError("output_index must fit in uint32")
    return bytes(safe_nonce_from_public(x, y, output_index))
