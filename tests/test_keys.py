import os
import pickle
import pytest

from sbtc import PoseidonHasher
from sbtc.curve import get_curve
from key_derivation import params
from key_derivation.keys import (
    SkMaster,
    SkNf,
    SkSpend,
    VkIn,
    VkOut,
    WalletKeys,
    bytes32_to_two_limbs,
    derive_sk_nf_bytes,
    derive_sk_view,
    derive_vk_in_bytes,
    disclosure_view_keys,
    domain_tag,
)

PROFILES = ["bls12_381", "bn254"]


# --- 1. Encoding helpers & domain separation --------------------------------


def test_domain_tag_encoding_and_bounds():
    assert domain_tag(b"A") == b"A" + b"\x00" * 31
    assert domain_tag(b"X" * 31) == b"X" * 31 + b"\x00"
    assert len(domain_tag(params.LABEL_NF)) == 32
    assert len(domain_tag(params.LABEL_IN)) == 32
    assert len(domain_tag(params.LABEL_VIEW)) == 32

    with pytest.raises(ValueError, match="between 1 and 31"):
        domain_tag(b"")
    with pytest.raises(ValueError, match="between 1 and 31"):
        domain_tag(b"X" * 32)


def test_bytes32_to_two_limbs():
    raw = bytes(range(32))
    lo, hi = bytes32_to_two_limbs(raw)

    assert len(lo) == 32 and len(hi) == 32
    assert lo[16:] == b"\x00" * 16
    assert hi[16:] == b"\x00" * 16
    assert lo[:16] + hi[:16] == raw

    with pytest.raises(ValueError):
        bytes32_to_two_limbs(b"\x01" * 31)
    with pytest.raises(ValueError):
        bytes32_to_two_limbs(b"\x01" * 33)


# --- 2. Multi-profile key hierarchy (Jubjub & Baby Jubjub) ------------------


@pytest.mark.parametrize("profile", PROFILES)
def test_wallet_keys_derivation_determinism_and_separation(profile: str):
    curve = get_curve(profile)
    hasher = PoseidonHasher(curve=profile)

    seed = os.urandom(params.SEED_LEN)
    w1 = WalletKeys(seed, profile=profile)
    w2 = WalletKeys(seed, profile=profile)

    # Full determinism across repeated derivations
    assert w1.sk_master == w2.sk_master
    assert w1.sk_spend.serialized() == w2.sk_spend.serialized()
    assert w1.sk_nf == w2.sk_nf
    assert w1.vk_in == w2.vk_in
    assert w1.vk_out == w2.vk_out
    assert w1.vk_in.sk_view(hasher).to_bytes() == w2.vk_in.sk_view().to_bytes()

    # Scalar validity within the active curve's prime-order subgroup
    assert isinstance(w1.sk_spend.scalar, curve.Scalar)
    assert isinstance(w1.vk_in.sk_view(), curve.Scalar)
    assert 0 < w1.sk_spend.scalar.value < curve.order
    assert 0 < w1.vk_in.sk_view().value < curve.order

    # Domain separation across sibling branches
    assert w1.sk_nf.to_bytes() != w1.vk_in.to_bytes()
    assert w1.sk_master.to_bytes() != w1.vk_out.to_bytes()
    assert w1.sk_spend.serialized() != w1.sk_nf.to_bytes()
    assert w1.vk_in.sk_view().to_bytes() != w1.sk_spend.serialized()

    # Direct consistency with atomic derivation functions
    spend_ser = w1.sk_spend.serialized()
    assert w1.sk_nf.to_bytes() == derive_sk_nf_bytes(spend_ser, hasher)
    assert w1.vk_in.to_bytes() == derive_vk_in_bytes(spend_ser, hasher)
    assert (
        w1.vk_in.sk_view().to_bytes()
        == derive_sk_view(w1.vk_in.to_bytes(), hasher, curve).to_bytes()
    )


@pytest.mark.parametrize("profile", PROFILES)
def test_seed_avalanche_and_watch_only_ecdh(profile: str):
    curve = get_curve(profile)
    seed_a = b"\x42" * params.SEED_LEN
    seed_b = bytes([0x43]) + b"\x42" * (params.SEED_LEN - 1)

    wa = WalletKeys(seed_a, profile=profile)
    wb = WalletKeys(seed_b, profile=profile)

    assert wa.sk_master != wb.sk_master
    assert wa.sk_spend.serialized() != wb.sk_spend.serialized()
    assert wa.sk_nf != wb.sk_nf
    assert wa.vk_in != wb.vk_in
    assert wa.vk_out != wb.vk_out

    # Simulate a watch-only wallet imported solely from raw vk_in bytes
    vk_in_restored = VkIn(wa.vk_in.to_bytes(), profile=profile)
    sk_view = vk_in_restored.sk_view()

    g_d = curve.hash_to_curve(b"SHIELDED_BTC_DIVERSIFY_V1", os.urandom(11))
    pk_d = curve.point_mul(sk_view, g_d)

    sk_eph = curve.Scalar.from_bytes(os.urandom(32))
    pk_eph = curve.point_mul(sk_eph, g_d)

    assert curve.point_mul(sk_eph, pk_d) == curve.point_mul(sk_view, pk_eph)


def test_cross_profile_isolation():
    seed = b"\x99" * params.SEED_LEN
    w_bls = WalletKeys(seed, profile="bls12_381")
    w_bn = WalletKeys(seed, profile="bn254")

    # sk_master and vk_out use HKDF-SHA256 (curve-independent)
    assert w_bls.sk_master == w_bn.sk_master
    assert w_bls.vk_out == w_bn.vk_out

    # All curve and Poseidon derivations must differ across profiles
    assert w_bls.sk_nf.to_bytes() != w_bn.sk_nf.to_bytes()
    assert w_bls.vk_in.to_bytes() != w_bn.vk_in.to_bytes()
    assert w_bls.vk_in.sk_view().to_bytes() != w_bn.vk_in.sk_view().to_bytes()


# --- 3. Security, encapsulation & audit disclosure --------------------------


def test_secret_encapsulation_redaction_and_pickle_guard():
    seed = os.urandom(params.SEED_LEN)
    wallet = WalletKeys(seed, profile="bls12_381")

    secrets = [
        wallet.sk_master,
        wallet.sk_nf,
        wallet.vk_in,
        wallet.vk_out,
    ]

    # __repr__ must never leak secret key material
    assert repr(wallet) == "WalletKeys(<redacted>)"
    assert repr(wallet.sk_spend) == "SkSpend(<redacted>)"
    for sec in secrets:
        assert repr(sec) == f"{type(sec).__name__}(<redacted>)"
        assert sec.to_bytes().hex() not in repr(sec)

    # Serialization via pickle must be strictly forbidden
    for obj in [wallet, wallet.sk_spend, *secrets]:
        with pytest.raises(TypeError, match="serializing secrets is not allowed"):
            pickle.dumps(obj)

    # Distinct capability types must never compare equal even with identical bytes
    raw = b"\x11" * params.KEY_LEN
    assert SkNf(raw) != VkIn(raw)
    assert VkIn(raw) != VkOut(raw)
    assert SkMaster(raw) != SkNf(raw)

    # Secret wrappers must be unhashable (__hash__ = None)
    with pytest.raises(TypeError):
        hash(wallet.sk_nf)


def test_disclosure_view_keys_and_invalid_lengths():
    seed = os.urandom(params.SEED_LEN)
    wallet = WalletKeys(seed, profile="bn254")

    exported = disclosure_view_keys(wallet)
    assert len(exported) == 2
    assert isinstance(exported[0], VkIn)
    assert isinstance(exported[1], VkOut)
    assert exported[0] == wallet.vk_in
    assert exported[1] == wallet.vk_out

    with pytest.raises(ValueError, match="seed"):
        WalletKeys(b"\x00" * (params.SEED_LEN - 1))
    with pytest.raises(ValueError, match="seed"):
        WalletKeys(b"\x00" * (params.SEED_LEN + 1))

    with pytest.raises(ValueError, match="invalid key length"):
        SkMaster(b"\x01" * (params.KEY_LEN - 1))
    with pytest.raises(ValueError, match="invalid key length"):
        VkIn(b"\x01" * (params.KEY_LEN + 1))