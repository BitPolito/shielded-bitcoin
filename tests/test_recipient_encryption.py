import pytest

from dataclasses import replace

from models.note import Note

from key_derivation.address import (
    Address,
    derive_address,
)

from key_derivation.keys import WalletKeys

from note_encryption.recipient import (
    RecipientOutput,
    encrypt_recipient_note,
    create_recipient_note,
)

from note_encryption.derivation import (
    derive_note_material,
)

from note_encryption.ecdh import (
    derive_ephemeral_public_key,
    ecdh,
)

from note_encryption.kdf import (
    derive_note_key,
)

from note_encryption.associated_data import (
    encode_recipient_ad,
)

from note_encryption.plaintext import (
    encode_note_plaintext,
)

from sbtc.curve import get_curve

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

# --- Correctness -----------------------------------------


@pytest.mark.parametrize(
    "value",
    [0, 100_000, 2**64 - 1],
)
def test_recipient_encryption_matches_manual_pipeline(
    wallet,
    address,
    note,
    value,
):

    note = replace(note, v=value)

    index = 0

    # High-level encryption.
    output = encrypt_recipient_note(
        note,
        address,
        index,
    )

    assert isinstance(
        output,
        RecipientOutput,
    )

    assert len(output.pk_eph) == 32
    assert len(output.ct_note) == 128

    # Reconstruct the lower-level pipeline.
    _, sk_eph = derive_note_material(
        note.rseed
    )

    expected_pk = derive_ephemeral_public_key(
        sk_eph,
        note.d,
    )

    shared = ecdh(
        sk_eph,
        address.pk_d,
    )

    key = derive_note_key(
        shared,
        expected_pk,
    )

    curve = get_curve("bls12_381")

    x, y = curve.point_coords(expected_pk)

    nonce = nonce_from_public_coordinates(
        x,
        y,
        index,
    )

    ad = encode_recipient_ad(
        expected_pk,
        index,
    )

    plaintext = encode_note_plaintext(note)

    expected_ct = htae_encrypt_blocks(
        key,
        nonce,
        ad,
        plaintext,
    )

    assert output.pk_eph == expected_pk
    assert output.ct_note == expected_ct

    # Decrypt using the recipient's viewing scalar.
    sk_view = wallet.vk_in.sk_view().to_bytes()

    recipient_shared = ecdh(
        sk_view,
        output.pk_eph,
    )

    recipient_key = derive_note_key(
        recipient_shared,
        output.pk_eph,
    )

    recovered = htae_decrypt_blocks(
        recipient_key,
        nonce,
        ad,
        output.ct_note,
    )

    assert recovered == plaintext


def test_recipient_encryption_binds_output_index(
    note,
    address,
):

    first = encrypt_recipient_note(
        note, address, 0
    )

    second = encrypt_recipient_note(
        note, address, 1
    )

    assert first.pk_eph == second.pk_eph
    assert first.ct_note != second.ct_note


def test_recipient_encryption_binds_note_seed(
    note,
    address,
):

    first = encrypt_recipient_note(
        note, address, 0
    )

    modified_note = replace(
        note,
        rseed=b"\xff" * 32,
    )

    second = encrypt_recipient_note(
        modified_note,
        address,
        0,
    )

    assert first.pk_eph != second.pk_eph
    assert first.ct_note != second.ct_note

    # --- Diversifier consistency -----------------------------


def test_recipient_rejects_mismatched_diversifier(
    note,
    address,
):

    modified_note = replace(
        note,
        d=b"\xff" * 11,
    )

    with pytest.raises(
        ValueError,
        match="diversifiers do not match",
    ):

        encrypt_recipient_note(
            modified_note,
            address,
            0,
        )


# --- Public key validation ------------------------------


@pytest.mark.parametrize(
    "invalid_point",
    [
        bytes(31),

        # Identity point.
        (1).to_bytes(32, "little"),

        # Order-two point.
        (BLS12_381_FR_MODULUS - 1).to_bytes(
            32, "little"
        ),

        # Noncanonical encoding.
        b"\xff" * 32,
    ],
)
def test_recipient_rejects_invalid_public_key(
    note,
    address,
    invalid_point,
):

    invalid_address = Address(
        d=address.d,
        pk_d=invalid_point,
    )

    with pytest.raises(ValueError):

        encrypt_recipient_note(
            note,
            invalid_address,
            0,
        )


# --- Output index validation ----------------------------


@pytest.mark.parametrize(
    "index",
    [-1, 2**32],
)
def test_recipient_rejects_invalid_index(
    note,
    address,
    index,
):

    with pytest.raises(ValueError):

        encrypt_recipient_note(
            note,
            address,
            index,
        )


@pytest.mark.parametrize(
    "index",
    [True, 0.0, None],
)
def test_recipient_rejects_invalid_index_type(
    note,
    address,
    index,
):

    with pytest.raises(TypeError):

        encrypt_recipient_note(
            note,
            address,
            index,
        )


# --- Note plaintext validation --------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"v": 2**64},
        {"rseed": bytes(31)},
    ],
)
def test_recipient_rejects_invalid_note_payload(
    note,
    address,
    changes,
):

    invalid_note = replace(
        note,
        **changes,
    )

    with pytest.raises(ValueError):

        encrypt_recipient_note(
            invalid_note,
            address,
            0,
        )


def test_recipient_rejects_invalid_note_type(address):

    with pytest.raises(TypeError):

        encrypt_recipient_note(
            None,
            address,
            0,
        )


def test_recipient_rejects_invalid_address_type(note):

    with pytest.raises(TypeError):

        encrypt_recipient_note(
            note,
            None,
            0,
        )


# --- RecipientOutput structure --------------------------


@pytest.mark.parametrize(
    "length",
    [0, 67, 129],
)
def test_recipient_output_rejects_invalid_ciphertext_length(
    length,
):

    with pytest.raises(ValueError):

        RecipientOutput(
            pk_eph=bytes(32),
            ct_note=bytes(length),
        )

# --- Fresh note creation ---------------------------------


def test_create_recipient_note_uses_fresh_seed(
    address,
    monkeypatch,
):

    seeds = iter([
        bytes(range(32)),
        b"\xff" * 32,
    ])

    def fake_token_bytes(length):

        assert length == 32

        return next(seeds)

    monkeypatch.setattr(
        "note_encryption.recipient.token_bytes",
        fake_token_bytes,
    )

    note1, output1 = create_recipient_note(
        100_000,
        address,
        0,
    )

    note2, output2 = create_recipient_note(
        100_000,
        address,
        0,
    )

    assert note1.rseed == bytes(range(32))
    assert note2.rseed == b"\xff" * 32

    assert note1.rseed != note2.rseed

    assert note1.d == address.d
    assert note2.d == address.d

    assert note1.v == note2.v == 100_000

    assert output1.pk_eph != output2.pk_eph
    assert output1.ct_note != output2.ct_note