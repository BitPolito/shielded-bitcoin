import os
import pytest

import sbtc.curve as curve_mod
from sbtc.curve import (
    BABY_JUBJUB_ORDER,
    JUBJUB_ORDER,
    Curve,
    get_curve,
    set_profile,
)

PROFILES = ["bls12_381", "bn254"]
ALIASES = [
    ("bls12_381", "bls12_381", JUBJUB_ORDER),
    ("jubjub", "bls12_381", JUBJUB_ORDER),
    ("bn254", "bn254", BABY_JUBJUB_ORDER),
    ("baby_jubjub", "bn254", BABY_JUBJUB_ORDER),
]


@pytest.mark.parametrize("alias,canonical,expected_order", ALIASES)
def test_profile_resolution_and_orders(alias: str, canonical: str, expected_order: int):
    curve = Curve(alias)  # type: ignore[arg-type]
    assert curve.profile == canonical
    assert curve.order == expected_order
    assert curve.Scalar.ORDER == expected_order


def test_invalid_profile_rejected():
    with pytest.raises(ValueError, match="Unsupported curve profile"):
        Curve("secp256k1")  # type: ignore[arg-type]


@pytest.mark.parametrize("profile", PROFILES)
def test_scalar_validation_and_redaction(profile: str):
    curve = Curve(profile)  # type: ignore[arg-type]
    ScalarCls = curve.Scalar
    order = curve.order

    # Modular reduction in constructor and from_bytes
    s1 = ScalarCls(order + 42)
    assert s1.value == 42
    assert len(s1.to_bytes()) == 32
    assert ScalarCls.from_canonical_bytes(s1.to_bytes()).value == 42

    s2 = ScalarCls.from_bytes((order + 7).to_bytes(32, "little"))
    assert s2.value == 7

    # Zero scalar must be rejected everywhere
    with pytest.raises(ValueError, match="zero"):
        ScalarCls(0)
    with pytest.raises(ValueError, match="zero"):
        ScalarCls(order)
    with pytest.raises(ValueError, match="zero"):
        ScalarCls.from_bytes(b"\x00" * 32)
    with pytest.raises(ValueError):
        ScalarCls.from_canonical_bytes(b"\x00" * 32)

    # Canonical decoding must reject values >= ORDER
    with pytest.raises(ValueError, match="canonical"):
        ScalarCls.from_canonical_bytes(order.to_bytes(32, "little"))
    with pytest.raises(ValueError, match="canonical"):
        ScalarCls.from_canonical_bytes((order + 1).to_bytes(32, "little"))

    # Wrong lengths and types
    with pytest.raises(ValueError):
        ScalarCls.from_bytes(b"\x01" * 31)
    with pytest.raises(TypeError):
        ScalarCls.from_bytes("not-bytes")  # type: ignore[arg-type]

    # __repr__ must never leak secret scalar value
    assert "42" not in repr(s1)
    assert repr(s1) == "Scalar(<redacted>)"


@pytest.mark.parametrize("profile", PROFILES)
def test_shielded_bitcoin_alice_to_bob_ecdh_and_consistency(profile: str):
    """End-to-end check of Appendix C.7 & C.12 key agreement and consistency checks."""
    curve = Curve(profile)  # type: ignore[arg-type]
    tag = b"SHIELDED_BTC_DIVERSIFY_V1"

    # 1. Bob derives diversified payment address addr_d = (d, pk_d)
    d_bob = os.urandom(11)
    sk_view_bob = curve.Scalar.from_bytes(os.urandom(32))
    g_d = curve.hash_to_curve(tag, d_bob)
    pk_d_bob = curve.point_mul(sk_view_bob, g_d)

    assert len(g_d) == 32
    assert len(pk_d_bob) == 32
    assert curve.decode_point(curve.encode_point(pk_d_bob)) == pk_d_bob

    # 2. Alice generates ephemeral keypair and computes ECDH shared secret
    sk_eph = curve.Scalar.from_bytes(os.urandom(32))
    pk_eph = curve.point_mul(sk_eph.value, g_d)

    ss_alice_pt = curve.point_mul(sk_eph, pk_d_bob)
    ss_alice_xy = curve.point_coords(ss_alice_pt)

    # 3. Bob computes ECDH from published pk_eph and runs post-decryption checks
    ss_bob_pt = curve.point_mul(sk_view_bob, pk_eph)
    ss_bob_xy = curve.point_coords(ss_bob_pt)

    assert ss_alice_pt == ss_bob_pt
    assert ss_alice_xy == ss_bob_xy
    assert len(ss_alice_xy[0]) == 32 and len(ss_alice_xy[1]) == 32

    # Post-decryption consistency check (Section 16.1): [sk_eph]G_d == pk_eph
    g_d_recovered = curve.hash_to_curve(tag, d_bob)
    assert curve.point_mul(sk_eph, g_d_recovered) == pk_eph


def test_cross_profile_isolation():
    jubjub = Curve("bls12_381")
    baby = Curve("bn254")

    sk_jubjub = jubjub.Scalar(12345)
    g_baby = baby.hash_to_curve(b"TAG", b"\x01" * 11)

    # Scalar from Jubjub must not be accepted by Baby Jubjub
    with pytest.raises(ValueError, match="different curve order"):
        baby.point_mul(sk_jubjub, g_baby)

    # Point encoded on Baby Jubjub must be rejected by Jubjub decoder
    with pytest.raises(ValueError):
        jubjub.decode_point(g_baby)


@pytest.mark.parametrize("profile", PROFILES)
def test_rejects_identity_and_torsion_points(profile: str):
    curve = Curve(profile)  # type: ignore[arg-type]
    sk = curve.Scalar(99)

    # Twisted Edwards identity (0, 1) -> y = 1 in 32-byte LE
    identity_bytes = b"\x01" + b"\x00" * 31
    with pytest.raises(ValueError, match="Identity"):
        curve.decode_point(identity_bytes)
    with pytest.raises(ValueError, match="Identity"):
        curve.point_mul(sk, identity_bytes)

    # Invalid length and bool scalar guard
    with pytest.raises(ValueError):
        curve.decode_point(b"\x01" * 16)
    g_d = curve.hash_to_curve(b"TAG", b"\x02" * 11)
    with pytest.raises(TypeError):
        curve.point_mul(True, g_d)  # type: ignore[arg-type]


def test_module_level_profile_switching():
    try:
        set_profile("bn254")
        assert curve_mod.ORDER == BABY_JUBJUB_ORDER
        assert curve_mod.Scalar.ORDER == BABY_JUBJUB_ORDER
        assert get_curve().profile == "bn254"

        g_d = curve_mod.hash_to_curve(b"TAG", b"\x03" * 11)
        sk = curve_mod.Scalar.from_bytes(os.urandom(32))
        pk = curve_mod.point_mul(sk, g_d)
        assert curve_mod.decode_point(pk) == pk
    finally:
        # Restore default profile so other tests stay isolated
        set_profile("bls12_381")