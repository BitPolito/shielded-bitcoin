import pytest

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
    pack_note_51,
)

from sbtc.htae import (
    HTAE_AD_BYTES,
    HTAE_CIPHERTEXT_BYTES,
    htae_encrypt_blocks,
    htae_decrypt_blocks,
)


P = BLS12_381_FR_MODULUS


def fe(value: int) -> bytes:
    return value.to_bytes(32, "little")


KEY = fe(17)
NONCE = fe(7)

AD = b"".join([
    fe(1),
    fe(89),
    fe(233),
    fe(0),
])

PLAINTEXT = bytes(range(51))


@pytest.fixture
def ciphertext():
    return htae_encrypt_blocks(
        KEY, NONCE, AD, PLAINTEXT
    )


# --- Correctness -----------------------------------------


@pytest.mark.parametrize(
    "plaintext",
    [
        bytes(51),
        b"\xff" * 51,
        bytes(range(51)),
    ],
)
def test_htae_roundtrip(plaintext):

    ct = htae_encrypt_blocks(
        KEY, NONCE, AD, plaintext
    )

    assert len(ct) == HTAE_CIPHERTEXT_BYTES
    assert len(ct) == 128

    recovered = htae_decrypt_blocks(
        KEY, NONCE, AD, ct
    )

    assert recovered == plaintext


def test_htae_matches_native_backend():

    from sbtc._core import htae_encrypt_field_blocks

    m0, m1 = pack_note_51(PLAINTEXT)

    native = htae_encrypt_field_blocks(
        KEY, NONCE, AD, m0, m1
    )

    assert len(native) == 4

    assert htae_encrypt_blocks(
        KEY, NONCE, AD, PLAINTEXT
    ) == b"".join(native)


# --- Authentication --------------------------------------


@pytest.mark.parametrize("index", range(4))
def test_htae_rejects_modified_ciphertext(
    ciphertext,
    index,
):

    blocks = [
        ciphertext[i:i + 32]
        for i in range(0, 128, 32)
    ]

    value = int.from_bytes(
        blocks[index], "little"
    )

    blocks[index] = fe((value + 1) % P)

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY,
            NONCE,
            AD,
            b"".join(blocks),
        )


def test_htae_rejects_wrong_key(ciphertext):

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            fe(18), NONCE, AD, ciphertext
        )


def test_htae_rejects_wrong_nonce(ciphertext):

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY, fe(8), AD, ciphertext
        )


@pytest.mark.parametrize("index", range(4))
def test_htae_rejects_modified_ad(
    ciphertext,
    index,
):

    fields = [
        AD[i:i + 32]
        for i in range(0, 128, 32)
    ]

    value = int.from_bytes(
        fields[index], "little"
    )

    fields[index] = fe((value + 1) % P)

    modified_ad = b"".join(fields)

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY,
            NONCE,
            modified_ad,
            ciphertext,
        )


# --- Canonical encoding ----------------------------------


@pytest.mark.parametrize(
    "length",
    [0, 96, 127, 129],
)
def test_htae_rejects_invalid_ciphertext_length(length):

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY, NONCE, AD, bytes(length)
        )


@pytest.mark.parametrize(
    "length",
    [0, 50, 52],
)
def test_htae_rejects_invalid_plaintext_length(length):

    with pytest.raises(ValueError):
        htae_encrypt_blocks(
            KEY, NONCE, AD, bytes(length)
        )


@pytest.mark.parametrize(
    "length",
    [0, 127, 129],
)
def test_htae_rejects_invalid_ad_length(length):

    with pytest.raises(ValueError):
        htae_encrypt_blocks(
            KEY,
            NONCE,
            bytes(length),
            PLAINTEXT,
        )


@pytest.mark.parametrize("index", range(4))
def test_htae_rejects_noncanonical_ad(index):

    fields = [
        AD[i:i + 32]
        for i in range(0, HTAE_AD_BYTES, 32)
    ]

    fields[index] = fe(P)

    with pytest.raises(ValueError):
        htae_encrypt_blocks(
            KEY,
            NONCE,
            b"".join(fields),
            PLAINTEXT,
        )


@pytest.mark.parametrize("index", range(4))
def test_htae_rejects_noncanonical_ciphertext(
    ciphertext,
    index,
):

    fields = [
        ciphertext[i:i + 32]
        for i in range(0, 128, 32)
    ]

    fields[index] = fe(P)

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY,
            NONCE,
            AD,
            b"".join(fields),
        )


@pytest.mark.parametrize(
    "invalid_key",
    [bytes(31), bytes(33), fe(P)],
)
def test_htae_rejects_invalid_key(invalid_key):

    with pytest.raises(ValueError):
        htae_encrypt_blocks(
            invalid_key, NONCE, AD, PLAINTEXT
        )


@pytest.mark.parametrize(
    "invalid_nonce",
    [bytes(31), bytes(33), fe(P)],
)
def test_htae_rejects_invalid_nonce(invalid_nonce):

    with pytest.raises(ValueError):
        htae_encrypt_blocks(
            KEY, invalid_nonce, AD, PLAINTEXT
        )


def test_htae_rejects_authenticated_invalid_padding():

    from sbtc._core import htae_encrypt_field_blocks

    m0 = fe(2**248)
    m1 = fe(0)

    blocks = htae_encrypt_field_blocks(
        KEY, NONCE, AD, m0, m1
    )

    ct = b"".join(blocks)

    with pytest.raises(ValueError, match="padding"):
        htae_decrypt_blocks(
            KEY, NONCE, AD, ct
        )

def test_htae_with_recipient_associated_data():

    from sbtc.curve import get_curve

    from sbtc.safe import (
        nonce_from_public_coordinates,
    )

    from note_encryption.associated_data import (
        encode_recipient_ad,
    )

    curve = get_curve("bls12_381")

    pk_eph = curve.hash_to_curve(
        b"sbtc/htae-test",
        bytes(range(11)),
    )

    output_index = 0

    x, y = curve.point_coords(pk_eph)

    nonce = nonce_from_public_coordinates(
        x, y, output_index
    )

    ad = encode_recipient_ad(
        pk_eph, output_index
    )

    ct = htae_encrypt_blocks(
        KEY, nonce, ad, PLAINTEXT
    )

    assert htae_decrypt_blocks(
        KEY, nonce, ad, ct
    ) == PLAINTEXT

    wrong_ad = encode_recipient_ad(
        pk_eph, output_index + 1
    )

    with pytest.raises(ValueError):
        htae_decrypt_blocks(
            KEY, nonce, wrong_ad, ct
        )