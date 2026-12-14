import pytest

from dataclasses import replace

from models.note import Note

from key_derivation.address import derive_address
from key_derivation.keys import WalletKeys

from note_encryption.recipient import (
    RecipientOutput,
    RecipientDecryptionError,
    encrypt_recipient_note,
    decrypt_recipient_note,
)

from note_encryption.derivation import (
    derive_note_material,
)

from note_encryption.ecdh import ecdh

from note_encryption.kdf import derive_note_key

from note_encryption.plaintext import (
    encode_note_plaintext,
)

from note_encryption.associated_data import (
    encode_recipient_ad,
)

from sbtc.curve import (
    get_curve,
    set_profile,
)

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
    nonce_from_public_coordinates,
)

from sbtc.htae import (
    htae_encrypt_blocks,
    htae_decrypt_blocks,
)


D = bytes(range(11))
RSEED = bytes(range(32))

P = BLS12_381_FR_MODULUS


@pytest.fixture
def wallet():

    return WalletKeys(
        bytes(range(32)),
        profile="bls12_381",
    )


@pytest.fixture
def address(wallet):

    return derive_address(
        wallet.vk_in,
        D,
    )


@pytest.fixture
def note():

    return Note(
        v=100_000,
        d=D,
        rseed=RSEED,
    )


@pytest.fixture
def output(note, address):

    return encrypt_recipient_note(
        note,
        address,
        0,
    )

# --- Correctness -----------------------------------------


@pytest.mark.parametrize(
    "index",
    [0, 1, 2**32 - 1],
)
def test_recipient_decryption_roundtrip(
    wallet,
    address,
    note,
    index,
):

    output = encrypt_recipient_note(
        note,
        address,
        index,
    )

    recovered = decrypt_recipient_note(
        output,
        wallet.vk_in,
        index,
    )

    assert recovered == note


def test_recipient_decryption_rejects_wrong_wallet(
    output,
):

    other_wallet = WalletKeys(
        b"\xff" * 32,
        profile="bls12_381",
    )

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            output,
            other_wallet.vk_in,
            0,
        )


def test_recipient_decryption_rejects_wrong_index(
    output,
    wallet,
):

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            output,
            wallet.vk_in,
            1,
        )

# --- Ciphertext integrity --------------------------------


@pytest.mark.parametrize(
    "block_index",
    [0, 1, 2, 3],
)
def test_recipient_decryption_rejects_tampering(
    output,
    wallet,
    block_index,
):

    ciphertext = bytearray(output.ct_note)

    start = block_index * 32
    end = start + 32

    value = int.from_bytes(
        ciphertext[start:end],
        "little",
    )

    ciphertext[start:end] = (
        (value + 1) % P
    ).to_bytes(32, "little")

    modified = replace(
        output,
        ct_note=bytes(ciphertext),
    )

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            modified,
            wallet.vk_in,
            0,
        )

# --- Ephemeral public key validation ----------------------


@pytest.mark.parametrize(
    "invalid_point",
    [
        bytes(32),

        # Identity point.
        (1).to_bytes(32, "little"),

        # Order-two point.
        (P - 1).to_bytes(32, "little"),

        # Noncanonical point encoding.
        b"\xff" * 32,
    ],
)
def test_recipient_decryption_rejects_invalid_point(
    output,
    wallet,
    invalid_point,
):

    modified = replace(
        output,
        pk_eph=invalid_point,
    )

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            modified,
            wallet.vk_in,
            0,
        )


def test_recipient_decryption_rejects_wrong_valid_point(
    output,
    wallet,
):

    curve = get_curve("bls12_381")

    alternative_point = curve.point_mul(
        2,
        output.pk_eph,
    )

    modified = replace(
        output,
        pk_eph=alternative_point,
    )

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            modified,
            wallet.vk_in,
            0,
        )

# --- Post-decryption consistency -------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"rseed": b"\xff" * 32},
        {"d": b"\xff" * 11},
    ],
    ids=[
        "inconsistent-rseed",
        "inconsistent-diversifier",
    ],
)
def test_recipient_rejects_authenticated_inconsistent_note(
    wallet,
    address,
    note,
    output,
    changes,
):

    # Derive the original valid encryption key.
    _, sk_eph = derive_note_material(
        note.rseed
    )

    shared = ecdh(
        sk_eph,
        address.pk_d,
    )

    key = derive_note_key(
        shared,
        output.pk_eph,
    )

    curve = get_curve("bls12_381")

    x, y = curve.point_coords(
        output.pk_eph
    )

    nonce = nonce_from_public_coordinates(
        x,
        y,
        0,
    )

    ad = encode_recipient_ad(
        output.pk_eph,
        0,
    )

    # Construct an inconsistent note.
    malformed_note = replace(
        note,
        **changes,
    )

    malformed_plaintext = (
        encode_note_plaintext(
            malformed_note
        )
    )

    # Encrypt using the original legitimate key.
    malformed_ciphertext = htae_encrypt_blocks(
        key,
        nonce,
        ad,
        malformed_plaintext,
    )

    # HtAE authentication succeeds.
    recovered = htae_decrypt_blocks(
        key,
        nonce,
        ad,
        malformed_ciphertext,
    )

    assert recovered == malformed_plaintext

    # But protocol consistency must fail.
    malformed_output = RecipientOutput(
        pk_eph=output.pk_eph,
        ct_note=malformed_ciphertext,
    )

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            malformed_output,
            wallet.vk_in,
            0,
        )

# --- API validation -------------------------------------


def test_recipient_decryption_rejects_invalid_output_type(
    wallet,
):

    with pytest.raises(TypeError):

        decrypt_recipient_note(
            None,
            wallet.vk_in,
            0,
        )


def test_recipient_decryption_rejects_invalid_key_type(
    output,
    wallet,
):

    with pytest.raises(TypeError):

        decrypt_recipient_note(
            output,
            wallet.sk_spend,
            0,
        )


def test_recipient_decryption_rejects_boolean_index(
    output,
    wallet,
):

    with pytest.raises(TypeError):

        decrypt_recipient_note(
            output,
            wallet.vk_in,
            True,
        )


@pytest.mark.parametrize(
    "index",
    [-1, 2**32],
)
def test_recipient_decryption_rejects_invalid_index(
    output,
    wallet,
    index,
):

    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            output,
            wallet.vk_in,
            index,
        )


# --- Profile independence --------------------------------


def test_recipient_decryption_is_profile_independent(
    output,
    wallet,
    note,
):

    original_profile = get_curve().profile

    try:

        set_profile("bn254")

        recovered = decrypt_recipient_note(
            output,
            wallet.vk_in,
            0,
        )

        assert recovered == note

    finally:

        set_profile(original_profile)