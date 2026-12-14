import pytest

from note_encryption.derivation import (
    derive_note_material,
)

from sbtc.safe import (
    BLS12_381_FR_MODULUS,
)

from sbtc.curve import (
    get_curve,
    set_profile,
)


# --- Independent protocol constants ----------------------

JUBJUB_ORDER = (
    6554484396890773809930967563523245729705921265872317281365359162392183254199
)

SEED = bytes(range(32))


# --- Correctness -----------------------------------------


def test_note_derivation_is_deterministic():

    first = derive_note_material(SEED)
    second = derive_note_material(SEED)

    assert first == second


@pytest.mark.parametrize(
    "index",
    [0, 15, 16, 31],
)
def test_note_derivation_binds_seed_bytes(index):

    rho, sk_eph = derive_note_material(SEED)

    modified = bytearray(SEED)
    modified[index] ^= 1

    new_rho, new_sk_eph = derive_note_material(
        bytes(modified)
    )

    assert rho != new_rho
    assert sk_eph != new_sk_eph


# --- Input validation -----------------------------------


@pytest.mark.parametrize(
    "length",
    [0, 16, 31, 33],
)
def test_note_derivation_rejects_invalid_length(length):

    from sbtc._core import (
        derive_note_material as native_derive,
    )

    invalid_seed = bytes(length)

    with pytest.raises(ValueError):
        derive_note_material(invalid_seed)

    # The native boundary must validate the length too.
    with pytest.raises(ValueError):
        native_derive(invalid_seed)


@pytest.mark.parametrize(
    "invalid_seed",
    [
        None,
        "a" * 32,
        bytearray(32),
        memoryview(bytes(32)),
    ],
)
def test_note_derivation_rejects_invalid_type(
    invalid_seed,
):

    with pytest.raises(TypeError):
        derive_note_material(invalid_seed)


# --- Profile independence --------------------------------


def test_note_derivation_is_profile_independent():

    original_profile = get_curve().profile

    try:

        set_profile("bls12_381")

        jubjub_result = derive_note_material(SEED)

        set_profile("bn254")

        bn254_result = derive_note_material(SEED)

        assert jubjub_result == bn254_result

    finally:

        set_profile(original_profile)

# --- Independent reference implementation -----------------

from test_htae_vectors import (
    P,
    pattern_tag,
    permute,
    fe,
)


D_RHO = 0x5342544300000030
D_EPH = 0x5342544300000031


def reference_hash_note_seed(
    rseed: bytes,
    domain: int,
) -> int:

    assert len(rseed) == 32

    limb0 = int.from_bytes(
        rseed[:16], "little"
    )

    limb1 = int.from_bytes(
        rseed[16:], "little"
    )

    tag = pattern_tag(
        domain,
        [
            ("A", 3),
            ("S", 1),
        ],
    )

    # Absorb profile ID and the first seed limb.
    state = permute([
        tag,
        1,
        limb0,
    ])

    # Absorb the second seed limb.
    state[1] = (state[1] + limb1) % P

    # Final permutation and squeeze.
    return permute(state)[1]


def reference_derive_note_material(
    rseed: bytes,
) -> tuple[bytes, bytes]:

    rho = reference_hash_note_seed(
        rseed,
        D_RHO,
    )

    eph_hash = reference_hash_note_seed(
        rseed,
        D_EPH,
    )

    sk_eph = eph_hash % JUBJUB_ORDER

    if sk_eph == 0:
        raise ValueError(
            "Zero ephemeral scalar"
        )

    return fe(rho), fe(sk_eph)

# --- Known-answer tests ----------------------------------


@pytest.mark.parametrize(
    "seed, expected_rho, expected_sk",
    [
        (
            bytes(32),

            "e8b55480734561462a5f64e93ff698a22"
            "ec956b7b358b164d864c497b01f3254",

            "f08573bc94db3533ab23e8ac0cd6501b"
            "31269933d2680f41c99db48fc1c0b206",
        ),
        (
            bytes(range(32)),

            "50de86d7ee057fa84ccb4a22959d2b4f"
            "3938dc4a88d7e0b4a70d1a255b3cea11",

            "4ca69a48f3730820686cfeae4510f697"
            "10f848af486c83936281e20e6accd409",
        ),
        (
            b"\xff" * 32,

            "3641b62091845b76f0209e039fa78434"
            "2ad2240fe74da459b58b2842bccb1728",

            "20a1b5f6d364650c1e6655558446c873"
            "5b486a9b80821e40951529bfbcf55800",
        ),
    ],
    ids=[
        "zero-seed",
        "incrementing-seed",
        "max-seed",
    ],
)
def test_note_derivation_known_answer(
    seed,
    expected_rho,
    expected_sk,
):

    expected = (
        bytes.fromhex(expected_rho),
        bytes.fromhex(expected_sk),
    )

    # Independent reference.
    reference = reference_derive_note_material(
        seed
    )

    assert reference == expected

    # Production Rust backend.
    actual = derive_note_material(seed)

    assert actual == expected

    rho, sk_eph = actual

    # Validate canonical encodings.
    assert len(rho) == 32
    assert len(sk_eph) == 32

    assert (
        0 <= int.from_bytes(rho, "little")
        < BLS12_381_FR_MODULUS
    )

    assert (
        0 < int.from_bytes(sk_eph, "little")
        < JUBJUB_ORDER
    )

    # Confirm the subgroup order independently
    # against the existing Jubjub backend.
    curve = get_curve("bls12_381")

    assert curve.order == JUBJUB_ORDER

    # Confirm interoperability with the curve API.
    scalar = curve.Scalar.from_canonical_bytes(
        sk_eph
    )

    assert scalar.to_bytes() == sk_eph