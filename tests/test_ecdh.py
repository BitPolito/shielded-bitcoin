import pytest

from key_derivation.address import (
    derive_address,
    diversify_hash,
)

from key_derivation.keys import WalletKeys

from note_encryption.derivation import (
    derive_note_material,
)

from note_encryption.ecdh import (
    derive_ephemeral_public_key,
    ecdh,
)

from sbtc.curve import (
    get_curve,
    set_profile,
)

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
)


D = bytes(range(11))
RSEED = bytes(range(32))

JUBJUB_ORDER = get_curve("bls12_381").order


@pytest.fixture
def wallet():
    return WalletKeys(
        bytes(range(32)),
        profile="bls12_381",
    )


@pytest.fixture
def ephemeral_scalar():
    _, sk_eph = derive_note_material(RSEED)
    return sk_eph


# --- Correctness -----------------------------------------


@pytest.mark.parametrize(
    "d",
    [
        bytes(range(11)),
        b"\xff" * 11,
    ],
)
def test_ecdh_sender_recipient_agreement(
    wallet,
    ephemeral_scalar,
    d,
):

    address = derive_address(wallet.vk_in, d)

    sk_view = wallet.vk_in.sk_view().to_bytes()

    pk_eph = derive_ephemeral_public_key(
        ephemeral_scalar,
        d,
    )

    sender_secret = ecdh(
        ephemeral_scalar,
        address.pk_d,
    )

    recipient_secret = ecdh(
        sk_view,
        pk_eph,
    )

    assert sender_secret == recipient_secret
    assert len(sender_secret) == 32

    curve = get_curve("bls12_381")

    assert (
        curve.decode_point(sender_secret)
        == sender_secret
    )


def test_ephemeral_public_key_matches_curve(
    ephemeral_scalar,
):

    curve = get_curve("bls12_381")

    scalar = curve.Scalar.from_canonical_bytes(
        ephemeral_scalar
    )

    expected = curve.point_mul(
        scalar,
        diversify_hash(D),
    )

    actual = derive_ephemeral_public_key(
        ephemeral_scalar,
        D,
    )

    assert actual == expected


def test_ecdh_wrong_viewing_key(
    wallet,
    ephemeral_scalar,
):

    other_wallet = WalletKeys(
        b"\xff" * 32,
        profile="bls12_381",
    )

    address = derive_address(wallet.vk_in, D)

    pk_eph = derive_ephemeral_public_key(
        ephemeral_scalar,
        D,
    )

    correct_secret = ecdh(
        ephemeral_scalar,
        address.pk_d,
    )

    wrong_secret = ecdh(
        other_wallet.vk_in.sk_view().to_bytes(),
        pk_eph,
    )

    assert correct_secret != wrong_secret


def test_ephemeral_public_key_binds_diversifier(
    ephemeral_scalar,
):

    pk1 = derive_ephemeral_public_key(
        ephemeral_scalar,
        D,
    )

    pk2 = derive_ephemeral_public_key(
        ephemeral_scalar,
        b"\xff" * 11,
    )

    assert pk1 != pk2


# --- Profile independence --------------------------------


def test_ecdh_is_profile_independent(
    wallet,
    ephemeral_scalar,
):

    original_profile = get_curve().profile

    try:

        set_profile("bls12_381")

        address = derive_address(wallet.vk_in, D)

        pk1 = derive_ephemeral_public_key(
            ephemeral_scalar,
            D,
        )

        secret1 = ecdh(
            ephemeral_scalar,
            address.pk_d,
        )

        set_profile("bn254")

        pk2 = derive_ephemeral_public_key(
            ephemeral_scalar,
            D,
        )

        secret2 = ecdh(
            ephemeral_scalar,
            address.pk_d,
        )

        assert pk1 == pk2
        assert secret1 == secret2

    finally:

        set_profile(original_profile)


# --- Scalar validation -----------------------------------


@pytest.mark.parametrize(
    "invalid_scalar",
    [
        bytes(0),
        bytes(31),
        bytes(33),
        bytes(32),
        JUBJUB_ORDER.to_bytes(32, "little"),
        (JUBJUB_ORDER + 1).to_bytes(32, "little"),
    ],
)
def test_ecdh_rejects_invalid_scalar(
    invalid_scalar,
):

    point = diversify_hash(D)

    with pytest.raises(ValueError):
        ecdh(invalid_scalar, point)


# --- Point validation ------------------------------------


@pytest.mark.parametrize(
    "invalid_point",
    [
        bytes(31),
        bytes(33),

        # Identity point: (0, 1).
        (1).to_bytes(32, "little"),

        # Non-prime-subgroup point: (0, -1).
        (BLS12_381_FR_MODULUS - 1).to_bytes(
            32, "little"
        ),

        # Noncanonical field encoding.
        b"\xff" * 32,
    ],
)
def test_ecdh_rejects_invalid_point(
    ephemeral_scalar,
    invalid_point,
):

    with pytest.raises(ValueError):
        ecdh(
            ephemeral_scalar,
            invalid_point,
        )


# --- Type and diversifier validation ---------------------


def test_ecdh_rejects_invalid_scalar_type():

    with pytest.raises(TypeError):
        ecdh(
            17,
            diversify_hash(D),
        )


def test_ecdh_rejects_invalid_point_type(
    ephemeral_scalar,
):

    with pytest.raises(TypeError):
        ecdh(
            ephemeral_scalar,
            bytearray(32),
        )


def test_ephemeral_key_rejects_invalid_diversifier_type(
    ephemeral_scalar,
):

    with pytest.raises(TypeError):
        derive_ephemeral_public_key(
            ephemeral_scalar,
            "a" * 11,
        )


@pytest.mark.parametrize(
    "length",
    [0, 10, 12],
)
def test_ephemeral_key_rejects_invalid_diversifier_length(
    ephemeral_scalar,
    length,
):

    with pytest.raises(ValueError):
        derive_ephemeral_public_key(
            ephemeral_scalar,
            bytes(length),
        )