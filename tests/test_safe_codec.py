"""Pure-Python tests, runnable even before maturin compiles the Rust extension."""

import pytest
from sbtc.safe import pack_note_51, unpack_note_51, safe_encrypt_blocks, safe_decrypt_blocks
from sbtc._core import (safe_encrypt_field_blocks, safe_decrypt_field_blocks,)


def test_51_byte_roundtrip_and_edge_values():
    for pt in [bytes(51), bytes(range(51)), b'\xff' * 51, b'\x00'*50 + b'\x01']:
        m0,m1 = pack_note_51(pt)
        assert len(m0) == len(m1) == 32
        assert m0[31] == 0
        assert m1[20:] == bytes(12)
        assert unpack_note_51(m0,m1) == pt


def test_rejects_noncanonical_padding():
    m0,m1 = pack_note_51(bytes(range(51)))
    with pytest.raises(ValueError):
        unpack_note_51(m0[:31] + b'\x01',m1)
    with pytest.raises(ValueError):
        unpack_note_51(m0,m1[:20] + b'\x01'+m1[21:])


def test_rejects_wrong_plaintext_width():
    with pytest.raises(ValueError):
        pack_note_51(b'\x00'*50)
    with pytest.raises(ValueError):
        pack_note_51(b'\x00'*52)


def test_safe_rust_roundtrip_if_extension_installed():
    pytest.importorskip('sbtc._core')
    from sbtc._core import safe_encrypt_field_blocks
    key=(bytes([17])+bytes(31), bytes([29])+bytes(31))
    nonce=bytes([7])+bytes(31)
    pt=bytes(range(51))
    ct=safe_encrypt_blocks(key, nonce, pt)
    assert len(ct)==96
    assert safe_decrypt_blocks(key,nonce,ct)==pt

    bad=bytearray(ct)
    bad[64] ^= 0x01
    with pytest.raises(ValueError):
        safe_decrypt_blocks(key,nonce,bytes(bad))

from sbtc.safe import BLS12_381_FR_MODULUS


def _fe(value: int) -> bytes:
    return value.to_bytes(32, "little")


SAFE_TEST_KEY = (_fe(17), _fe(29))
SAFE_TEST_NONCE = _fe(7)
SAFE_TEST_PLAINTEXT = bytes(range(51))


@pytest.mark.parametrize("block_index", [0, 1, 2])
def test_safe_rejects_modified_ciphertext(block_index):
    ct = safe_encrypt_blocks(
        SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        SAFE_TEST_PLAINTEXT,
    )

    blocks = [
        ct[0:32],
        ct[32:64],
        ct[64:96],
    ]

    value = int.from_bytes(
        blocks[block_index], "little"
    )

    blocks[block_index] = _fe(
        (value + 1) % BLS12_381_FR_MODULUS
    )

    modified_ct = b"".join(blocks)

    with pytest.raises(ValueError):
        safe_decrypt_blocks(
            SAFE_TEST_KEY,
            SAFE_TEST_NONCE,
            modified_ct,
        )


def test_safe_rejects_wrong_nonce():
    ct = safe_encrypt_blocks(
        SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        SAFE_TEST_PLAINTEXT,
    )

    wrong_nonce = _fe(8)

    with pytest.raises(ValueError):
        safe_decrypt_blocks(
            SAFE_TEST_KEY,
            wrong_nonce,
            ct,
        )


@pytest.mark.parametrize(
    "wrong_key",
    [
        (_fe(18), _fe(29)),
        (_fe(17), _fe(30)),
    ],
)
def test_safe_rejects_wrong_key(wrong_key):
    ct = safe_encrypt_blocks(
        SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        SAFE_TEST_PLAINTEXT,
    )

    with pytest.raises(ValueError):
        safe_decrypt_blocks(
            wrong_key,
            SAFE_TEST_NONCE,
            ct,
        )


@pytest.mark.parametrize("length", [0, 32, 95, 97, 128])
def test_safe_rejects_wrong_ciphertext_length(length):
    with pytest.raises(ValueError):
        safe_decrypt_blocks(
            SAFE_TEST_KEY,
            SAFE_TEST_NONCE,
            bytes(length),
        )


@pytest.mark.parametrize(
    "plaintext",
    [
        bytes(51),
        b"\xff" * 51,
        bytes(range(51)),
    ],
)
def test_safe_plaintext_boundary_roundtrip(plaintext):
    ct = safe_encrypt_blocks(
        SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        plaintext,
    )

    assert len(ct) == 96

    assert safe_decrypt_blocks(
        SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        ct,
    ) == plaintext


@pytest.mark.parametrize("field_index", range(5))
@pytest.mark.parametrize(
    "invalid_field",
    [
        bytes(31),
        bytes(33),
        _fe(BLS12_381_FR_MODULUS),
        _fe(BLS12_381_FR_MODULUS + 1),
    ],
)
def test_native_encrypt_rejects_invalid_fields(
    field_index,
    invalid_field,
):
    from sbtc._core import safe_encrypt_field_blocks

    arguments = [
        _fe(17),
        _fe(29),
        _fe(7),
        _fe(100),
        _fe(200),
    ]

    arguments[field_index] = invalid_field

    with pytest.raises(ValueError):
        safe_encrypt_field_blocks(*arguments)


@pytest.mark.parametrize("field_index", range(6))
@pytest.mark.parametrize(
    "invalid_field",
    [
        bytes(31),
        bytes(33),
        _fe(BLS12_381_FR_MODULUS),
        _fe(BLS12_381_FR_MODULUS + 1),
    ],
)
def test_native_decrypt_rejects_invalid_fields(
    field_index,
    invalid_field,
):


    ct = safe_encrypt_field_blocks(
        _fe(17),
        _fe(29),
        _fe(7),
        _fe(100),
        _fe(200),
    )

    arguments = [
        _fe(17),
        _fe(29),
        _fe(7),
        *map(bytes, ct),
    ]

    arguments[field_index] = invalid_field

    with pytest.raises(ValueError):
        safe_decrypt_field_blocks(*arguments)


def test_safe_rejects_authenticated_invalid_padding():
    from sbtc._core import safe_encrypt_field_blocks

    # Valid Fr element, but invalid note encoding.
    invalid_m0 = _fe(2**248)
    m1 = _fe(0)

    blocks = safe_encrypt_field_blocks(
        *SAFE_TEST_KEY,
        SAFE_TEST_NONCE,
        invalid_m0,
        m1,
    )

    ct = b"".join(map(bytes, blocks))

    with pytest.raises(ValueError, match="padding"):
        safe_decrypt_blocks(
            SAFE_TEST_KEY,
            SAFE_TEST_NONCE,
            ct,
        )