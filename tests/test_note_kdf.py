import pytest

from note_encryption.kdf import derive_note_key

from sbtc.curve import (
    get_curve,
    set_profile,
)

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
)


P = BLS12_381_FR_MODULUS


@pytest.fixture
def points():

    curve = get_curve("bls12_381")

    return tuple(
        curve.hash_to_curve(
            b"sbtc/note-kdf-test",
            bytes([i]),
        )
        for i in [1, 2, 3]
    )


# --- Correctness -----------------------------------------


def test_note_kdf_is_deterministic(points):

    shared, pk_eph, _ = points

    key1 = derive_note_key(shared, pk_eph)
    key2 = derive_note_key(shared, pk_eph)

    assert key1 == key2
    assert isinstance(key1, bytes)
    assert len(key1) == 32

    assert (
        0 <= int.from_bytes(key1, "little") < P
    )


@pytest.mark.parametrize("index", [0, 1])
def test_note_kdf_binds_both_points(
    points,
    index,
):

    shared, pk_eph, alternative = points

    original = derive_note_key(
        shared,
        pk_eph,
    )

    modified = [shared, pk_eph]
    modified[index] = alternative

    assert derive_note_key(
        *modified
    ) != original


# --- Length validation -----------------------------------


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("length", [0, 31, 33])
def test_note_kdf_rejects_invalid_length(
    points,
    index,
    length,
):

    from sbtc._core import derive_note_key_bytes

    inputs = list(points[:2])
    inputs[index] = bytes(length)

    with pytest.raises(ValueError):
        derive_note_key(*inputs)

    # The native boundary must validate length too.
    with pytest.raises(ValueError):
        derive_note_key_bytes(*inputs)


# --- Point validation ------------------------------------


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize(
    "invalid_point",
    [
        # Identity point (0, 1).
        (1).to_bytes(32, "little"),

        # Order-two point (0, -1).
        (P - 1).to_bytes(32, "little"),

        # Noncanonical field encoding.
        b"\xff" * 32,
    ],
)
def test_note_kdf_rejects_invalid_points(
    points,
    index,
    invalid_point,
):

    inputs = list(points[:2])
    inputs[index] = invalid_point

    with pytest.raises(ValueError):
        derive_note_key(*inputs)


# --- Type validation -------------------------------------


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize(
    "invalid_type",
    [
        None,
        "a" * 32,
        bytearray(32),
    ],
)
def test_note_kdf_rejects_invalid_type(
    points,
    index,
    invalid_type,
):

    inputs = list(points[:2])
    inputs[index] = invalid_type

    with pytest.raises(TypeError):
        derive_note_key(*inputs)


# --- Profile independence --------------------------------


def test_note_kdf_is_profile_independent(points):

    original_profile = get_curve().profile

    shared, pk_eph, _ = points

    try:

        set_profile("bls12_381")

        key1 = derive_note_key(
            shared,
            pk_eph,
        )

        set_profile("bn254")

        key2 = derive_note_key(
            shared,
            pk_eph,
        )

        assert key1 == key2

    finally:

        set_profile(original_profile)

# --- Independent KDF reference ---------------------------

from test_htae_vectors import (
    pattern_tag,
    permute,
    fe,
)


D_KDF = 0x5342544300000040


def reference_note_kdf(
    shared_coords: tuple[int, int],
    ephemeral_coords: tuple[int, int],
) -> bytes:

    tag = pattern_tag(
        D_KDF,
        [
            ("A", 5),
            ("S", 1),
        ],
    )

    inputs = [
        1,
        *shared_coords,
        *ephemeral_coords,
    ]

    state = [tag, 0, 0]

    for i, value in enumerate(inputs):

        if i and i % 2 == 0:
            state = permute(state)

        position = 1 + i % 2

        state[position] = (
            state[position] + value
        ) % P

    return fe(
        permute(state)[1]
    )

# --- Known-answer tests ----------------------------------


@pytest.mark.parametrize(
    "shared_hex, ephemeral_hex, expected_hex",
    [
        (
            "101870c9a56b20aaad114d966d979234"
            "91c7c02033496dba6af3947610f1e1ca",

            "794a166fce6699344661d49bda9c4521"
            "8614e7cf4188d9b32b8e5e8130812568",

            "4e7557dc76ae68700b116908bc32db61"
            "5bb40a0153d648657951ed9f3793ed6e",
        ),
        (
            "7849898f89d5aa17abdfe5294adf6a25"
            "3e1fa9af9c4c55c084ed47fcd782b681",

            "fcfaaabfe579d07fe905ce493d4e39be"
            "04910b73cbf57b39d963797918054333",

            "de9c40bc3ece1cf6efa5a872f3ce9a11"
            "a72831bc306addc1b26b22faef784009",
        ),
        (
            "a614a9da9192df039d56427b86ea0b7b"
            "30a0e18ac8f9137b447af2cc668b6a53",

            "74266e8008d4f77505d7cdbd9a67f003"
            "de48bc329bc05db20495233379e92e23",

            "8667b7fca0bdaf3199175016abef0034"
            "c97fe475a04e66a49ee231cd8ddaa90a",
        ),
    ],
    ids=[
        "vector-1",
        "vector-2",
        "vector-3",
    ],
)
def test_note_kdf_known_answer(
    shared_hex,
    ephemeral_hex,
    expected_hex,
):

    shared = bytes.fromhex(shared_hex)
    pk_eph = bytes.fromhex(ephemeral_hex)
    expected = bytes.fromhex(expected_hex)

    assert len(shared) == 32
    assert len(pk_eph) == 32
    assert len(expected) == 32

    curve = get_curve("bls12_381")

    shared_coords = tuple(
        int.from_bytes(value, "little")
        for value in curve.point_coords(shared)
    )

    ephemeral_coords = tuple(
        int.from_bytes(value, "little")
        for value in curve.point_coords(pk_eph)
    )

    # Independent Python KDF.
    reference = reference_note_kdf(
        shared_coords,
        ephemeral_coords,
    )

    assert reference == expected

    # Actual Rust-backed KDF.
    actual = derive_note_key(
        shared,
        pk_eph,
    )

    assert actual == expected

    # --- ECDH / KDF / HtAE integration -----------------------


def test_recipient_channel_cryptographic_roundtrip():

    from models.note import Note

    from key_derivation.keys import WalletKeys
    from key_derivation.address import derive_address

    from note_encryption.derivation import (
        derive_note_material,
    )

    from note_encryption.ecdh import (
        derive_ephemeral_public_key,
        ecdh,
    )

    from note_encryption.plaintext import (
        encode_note_plaintext,
        decode_note_plaintext,
    )

    from note_encryption.associated_data import (
        encode_recipient_ad,
    )

    from sbtc.safe import (
        nonce_from_public_coordinates,
    )

    from sbtc.htae import (
        htae_encrypt_blocks,
        htae_decrypt_blocks,
    )

    # --- Recipient wallet --------------------------------

    recipient = WalletKeys(
        bytes(range(32)),
        profile="bls12_381",
    )

    d = bytes(range(11))

    address = derive_address(
        recipient.vk_in,
        d,
    )

    # --- Sender creates the note -------------------------

    note = Note(
        v=100_000,
        d=d,
        rseed=bytes(range(32)),
    )

    plaintext = encode_note_plaintext(note)

    _, sk_eph = derive_note_material(
        note.rseed
    )

    pk_eph = derive_ephemeral_public_key(
        sk_eph,
        note.d,
    )

    # --- Sender ECDH and KDF -----------------------------

    sender_shared = ecdh(
        sk_eph,
        address.pk_d,
    )

    sender_key = derive_note_key(
        sender_shared,
        pk_eph,
    )

    # --- Public encryption context -----------------------

    curve = get_curve("bls12_381")

    x, y = curve.point_coords(pk_eph)

    output_index = 0

    nonce = nonce_from_public_coordinates(
        x,
        y,
        output_index,
    )

    ad = encode_recipient_ad(
        pk_eph,
        output_index,
    )

    # --- Sender encryption -------------------------------

    ciphertext = htae_encrypt_blocks(
        sender_key,
        nonce,
        ad,
        plaintext,
    )

    assert len(ciphertext) == 128

    # --- Recipient ECDH and KDF --------------------------

    sk_view = (
        recipient.vk_in.sk_view().to_bytes()
    )

    recipient_shared = ecdh(
        sk_view,
        pk_eph,
    )

    recipient_key = derive_note_key(
        recipient_shared,
        pk_eph,
    )

    assert sender_shared == recipient_shared
    assert sender_key == recipient_key

    # --- Recipient decryption ----------------------------

    recovered = htae_decrypt_blocks(
        recipient_key,
        nonce,
        ad,
        ciphertext,
    )

    recovered_note = decode_note_plaintext(
        recovered
    )

    assert recovered == plaintext

    assert recovered_note.v == note.v
    assert recovered_note.d == note.d
    assert recovered_note.rseed == note.rseed

    # --- Unauthorized recipient --------------------------

    wrong_wallet = WalletKeys(
        b"\xff" * 32,
        profile="bls12_381",
    )

    wrong_sk_view = (
        wrong_wallet.vk_in.sk_view().to_bytes()
    )

    wrong_shared = ecdh(
        wrong_sk_view,
        pk_eph,
    )

    wrong_key = derive_note_key(
        wrong_shared,
        pk_eph,
    )

    assert wrong_key != sender_key

    with pytest.raises(ValueError):

        htae_decrypt_blocks(
            wrong_key,
            nonce,
            ad,
            ciphertext,
        )