import pytest

from sbtc.curve import get_curve

from note_encryption.associated_data import (
    PROFILE_ID,
    AD_BYTES,
    recipient_ad_fields,
    encode_recipient_ad,
)


@pytest.fixture
def curve():
    return get_curve("bls12_381")


@pytest.fixture
def point(curve):
    return curve.hash_to_curve(
        b"sbtc/ad-test",
        bytes(range(11)),
    )


def test_recipient_ad_fields(curve, point):
    profile, x, y, index = recipient_ad_fields(
        point,
        7,
    )

    expected_x, expected_y = curve.point_coords(point)

    assert profile == PROFILE_ID.to_bytes(32, "little")
    assert x == expected_x
    assert y == expected_y
    assert index == (7).to_bytes(32, "little")

    assert all(
        len(field) == 32
        for field in (profile, x, y, index)
    )


def test_recipient_ad_canonical_serialization(point):
    fields = recipient_ad_fields(point, 0)
    encoded = encode_recipient_ad(point, 0)

    assert len(encoded) == AD_BYTES
    assert len(encoded) == 128
    assert encoded == b"".join(fields)


def test_recipient_ad_is_deterministic(point):
    assert encode_recipient_ad(
        point, 0
    ) == encode_recipient_ad(
        point, 0
    )


def test_recipient_ad_binds_output_index(point):
    assert encode_recipient_ad(
        point, 0
    ) != encode_recipient_ad(
        point, 1
    )


def test_recipient_ad_binds_ephemeral_point(
    curve,
    point,
):
    another_point = curve.point_mul(2, point)

    assert encode_recipient_ad(
        point, 0
    ) != encode_recipient_ad(
        another_point, 0
    )


@pytest.mark.parametrize(
    "index",
    [0, 2**32 - 1],
)
def test_recipient_ad_accepts_boundary_indices(
    point,
    index,
):
    fields = recipient_ad_fields(point, index)

    assert int.from_bytes(
        fields[3], "little"
    ) == index


@pytest.mark.parametrize("index", [-1, 2**32])
def test_recipient_ad_rejects_invalid_index(
    point,
    index,
):
    with pytest.raises(ValueError):
        recipient_ad_fields(point, index)


@pytest.mark.parametrize("index", [True, 1.5, "1"])
def test_recipient_ad_rejects_invalid_index_type(
    point,
    index,
):
    with pytest.raises(TypeError):
        recipient_ad_fields(point, index)


@pytest.mark.parametrize(
    "invalid_point",
    [
        bytes(31),
        bytes(33),
        b"\xff" * 32,
        b"\x01" + bytes(31),  # Edwards identity
    ],
)
def test_recipient_ad_rejects_invalid_point(
    invalid_point,
):
    with pytest.raises(ValueError):
        recipient_ad_fields(
            invalid_point,
            0,
        )