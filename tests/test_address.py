"""Address derivation, serialization, and ownership rule tests."""
from dataclasses import FrozenInstanceError
import os
import pytest

from key_derivation import params
from key_derivation.address import (
    Address,
    derive_address,
    derive_pk_d_from_spend,
    diversify_hash,
    owns_input_note,
    random_diversifier,
)
from key_derivation.keys import VkIn, WalletKeys
from sbtc.curve import get_curve

PROFILES = ["bls12_381", "bn254"]
SEED = bytes(range(32))
D = bytes(range(11))


@pytest.fixture(params=PROFILES)
def active_profile(request, monkeypatch) -> str:
    """Run each test against both Jubjub (bls12_381) and Baby Jubjub (bn254)."""
    profile = request.param
    monkeypatch.setattr(params, "PROFILE", profile)
    return profile


# --- 1. Diversifier hashing -------------------------------------------------


def test_diversify_hash_deterministic(active_profile: str):
    assert diversify_hash(D) == diversify_hash(D)
    assert diversify_hash(bytes(11)) != diversify_hash(D)

    with pytest.raises(ValueError):
        diversify_hash(b"short")
    with pytest.raises(ValueError):
        diversify_hash(b"\x00" * (params.DIVERSIFIER_LEN + 1))


# --- 2. Address derivation, immutability & serialization --------------------


def test_address_roundtrip_and_invalid_payloads(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    a = derive_address(k.vk_in, D)
    raw = a.to_bytes()

    assert len(raw) == params.DIVERSIFIER_LEN + params.POINT_LEN
    assert Address.from_bytes(raw) == a

    # Wrong length (too short / too long)
    with pytest.raises(ValueError):
        Address.from_bytes(raw[:-1])
    with pytest.raises(ValueError):
        Address.from_bytes(raw + b"\x00")

    # Right length, but non-canonical / invalid compressed point (all 0xFF exceeds p)
    invalid_point_payload = D + (b"\xff" * params.POINT_LEN)
    with pytest.raises(ValueError):
        Address.from_bytes(invalid_point_payload)


def test_address_is_immutable(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    a = derive_address(k.vk_in, D)

    with pytest.raises(FrozenInstanceError):
        a.d = bytes(11)  # type: ignore[misc]


def test_diversified_addresses_are_distinct(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    pks = {derive_address(k.vk_in, random_diversifier()).pk_d for _ in range(5)}
    assert len(pks) == 5


def test_derive_address_rejects_invalid_diversifier(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    with pytest.raises(ValueError):
        derive_address(k.vk_in, b"short")


# --- 3. In-circuit ownership rule -------------------------------------------


def test_ownership_rule_accepts_owner(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    note_pk_d = derive_address(k.vk_in, D).pk_d
    assert derive_pk_d_from_spend(k.sk_spend, D) == note_pk_d
    assert owns_input_note(k.sk_spend, D, note_pk_d)


def test_ownership_rule_rejects_other_wallet(active_profile: str):
    mine = WalletKeys(SEED, profile=active_profile)
    other = WalletKeys(bytes(32), profile=active_profile)
    note_pk_d = derive_address(mine.vk_in, D).pk_d
    assert not owns_input_note(other.sk_spend, D, note_pk_d)


def test_ownership_rule_rejects_wrong_diversifier(active_profile: str):
    k = WalletKeys(SEED, profile=active_profile)
    note_pk_d = derive_address(k.vk_in, D).pk_d
    assert not owns_input_note(k.sk_spend, bytes(11), note_pk_d)


# --- 4. Watch-only ECDH & cross-profile safety ------------------------------


def test_watch_only_address_supports_ecdh(active_profile: str):
    """Sender and watch-only recipient (holding only vk_in) derive the same shared secret."""
    curve = get_curve(active_profile)
    k = WalletKeys(SEED, profile=active_profile)

    # Restore watch-only viewing key from raw bytes
    vk_in_only = VkIn(k.vk_in.to_bytes(), profile=active_profile)
    addr = derive_address(vk_in_only, D)

    # Sender picks ephemeral scalar and computes pk_eph = [sk_eph] G_d
    sk_eph = curve.Scalar.from_bytes(os.urandom(32))
    g_d = diversify_hash(addr.d)
    pk_eph = curve.point_mul(sk_eph, g_d)

    shared_sender = curve.point_mul(sk_eph, addr.pk_d)
    shared_recipient = curve.point_mul(vk_in_only.sk_view(), pk_eph)
    assert shared_sender == shared_recipient


def test_cross_profile_isolation_and_mismatch_rejection(monkeypatch):
    """Same seed/diversifier produces distinct points across profiles, and mixing fails."""
    monkeypatch.setattr(params, "PROFILE", "bls12_381")
    w_bls = WalletKeys(SEED, profile="bls12_381")
    raw_bls = derive_address(w_bls.vk_in, D).to_bytes()

    monkeypatch.setattr(params, "PROFILE", "bn254")
    w_bn = WalletKeys(SEED, profile="bn254")
    raw_bn = derive_address(w_bn.vk_in, D).to_bytes()

    assert raw_bls != raw_bn

    # Passing a BLS12-381 spend key while active profile is BN254 must fail loudly
    with pytest.raises(ValueError, match="different curve profile"):
        derive_pk_d_from_spend(w_bls.sk_spend, D)

def test_address_rejects_cross_profile_serialization(monkeypatch):
    """Serializing or deserializing an Address under the wrong active profile must fail."""
    monkeypatch.setattr(params, "PROFILE", "bls12_381")
    w_bls = WalletKeys(SEED, profile="bls12_381")
    addr_bls = derive_address(w_bls.vk_in, D)
    raw_bls = addr_bls.to_bytes()

    monkeypatch.setattr(params, "PROFILE", "bn254")
    w_bn = WalletKeys(SEED, profile="bn254")
    addr_bn = derive_address(w_bn.vk_in, D)
    raw_bn = addr_bn.to_bytes()

    # Jubjub point must fail validation when Baby Jubjub is active
    with pytest.raises(ValueError):
        addr_bls.to_bytes()
    with pytest.raises(ValueError):
        Address.from_bytes(raw_bls)

    # Baby Jubjub point must fail validation when Jubjub is active
    monkeypatch.setattr(params, "PROFILE", "bls12_381")
    with pytest.raises(ValueError):
        addr_bn.to_bytes()
    with pytest.raises(ValueError):
        Address.from_bytes(raw_bn)