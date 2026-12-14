"""Independent known-answer tests for the SBTC SAFE profile."""

import pytest

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
    safe_encrypt_blocks,
    safe_decrypt_blocks,
    nonce_from_public_coordinates,
)


P = BLS12_381_FR_MODULUS


def fe(value: int) -> bytes:
    return value.to_bytes(32, "little")


@pytest.mark.parametrize(
    "key0, key1, nonce, plaintext, expected_hex",
    [
        (
            17,
            29,
            7,
            bytes(range(51)),
            (
                "4af6d635bb06d2fdb24d92ba6f3ac461"
                "53545b51534d03943ae5e10f2ce15f2f"
                "f9207952c060b5af705d6570bbc84cd9"
                "5a2c3e7e80076b4a04d9350ef68e404c"
                "c1aa114c261fe34c15f274b591a666bd"
                "1b2f79aeee18181a93920d1a1f17ac68"
            ),
        ),
        (
            1,
            2,
            0,
            bytes(51),
            (
                "08563cb61f243d117631a4dea046cf9f"
                "5d01d31da4ddb2a6dbb9486ddf9acb0a"
                "3c4793321811263cb205be504883c5ad"
                "7f83b3770e22dab1618a71042b5bcf1a"
                "953b6206b7821f54d2b7776b2c84cdb6"
                "4ab14503191de1c959d0bffa0669a74a"
            ),
        ),
        (
            P - 1,
            P - 2,
            P - 1,
            b"\xff" * 51,
            (
                "6fce0ff7b53778fe05f2e722e1ae9ea4"
                "31f83e0f4fd5aad20ab7ccbaebfe0c73"
                "1971c17bb8fbebec4f665f6b06295346"
                "f7a71c58f97454a7ecf10fc772a15429"
                "e254497ff11b80ecbfd050d1c8e85318"
                "f55ce5f44e08ddfb52ecb9c15d13f270"
            ),
        ),
    ],
)
def test_safe_known_answer(
    key0,
    key1,
    nonce,
    plaintext,
    expected_hex,
):
    key = (fe(key0), fe(key1))
    nonce_bytes = fe(nonce)

    expected = bytes.fromhex(expected_hex)

    assert len(expected) == 96

    actual = safe_encrypt_blocks(
        key,
        nonce_bytes,
        plaintext,
    )

    assert actual == expected

    assert safe_decrypt_blocks(
        key,
        nonce_bytes,
        expected,
    ) == plaintext


def test_safe_nonce_known_answer():
    expected = bytes.fromhex(
        "2b8dae052cd8ac853207aec95c8a8865"
        "8336f5b681ef3e334a2cebf6672e7a44"
    )

    actual = nonce_from_public_coordinates(
        fe(89),
        fe(233),
        0,
    )

    assert actual == expected