import pickle

import pytest

from key_derivation import params
from key_derivation.curve import ORDER, Scalar
from key_derivation.keys import SkSpend, WalletKeys, disclosure_view_keys, hkdf

SEED = bytes(range(32))


# --- Scalar -------------------------------------------------------------------

def test_scalar_rules():
    with pytest.raises(ValueError):
        Scalar(0)
    with pytest.raises(ValueError):
        Scalar.from_bytes(bytes(32))
    with pytest.raises(ValueError):
        Scalar.from_bytes(b"\x01" * 31)
    s = Scalar.from_bytes(b"\xff" * 32)  # >= ORDER: reduced
    assert 0 < s.value < ORDER
    assert Scalar.from_bytes(s.to_bytes()).value == s.value
    assert "redacted" in repr(s)

def test_scalar_little_endian_encoding():
    """
    Verify that Jubjub scalars use a canonical
    32-byte little-endian representation.
    """

    scalar = Scalar(258)

    encoded = scalar.to_bytes()

    assert len(encoded) == 32

    # 258 = 0x0102, so little-endian starts with 02 01.
    assert encoded[:2] == b"\x02\x01"

    assert encoded[2:] == bytes(30)

    decoded = Scalar.from_bytes(encoded)

    assert decoded.value == scalar.value

def test_canonical_scalar_decoding():
    """
    Canonical decoding must accept valid Jubjub scalars
    without performing modular reduction.
    """

    scalar = Scalar(258)

    decoded = Scalar.from_canonical_bytes(
        scalar.to_bytes()
    )

    assert decoded.value == 258


def test_canonical_scalar_rejects_out_of_range():
    """
    An encoding greater than or equal to the subgroup
    order is non-canonical and must be rejected.
    """

    with pytest.raises(ValueError):
        Scalar.from_canonical_bytes(
            ORDER.to_bytes(32, "little")
        )

    with pytest.raises(ValueError):
        Scalar.from_canonical_bytes(
            (ORDER + 5).to_bytes(32, "little")
        )


def test_canonical_scalar_rejects_zero():
    """
    Secret key scalars must be non-zero.
    """

    with pytest.raises(ValueError):
        Scalar.from_canonical_bytes(bytes(32))
# --- Key derivation ------------------------------------------------------------

def test_deterministic_from_seed():
    a, b = WalletKeys(SEED), WalletKeys(SEED)
    assert a.sk_master == b.sk_master
    assert a.sk_spend.serialized() == b.sk_spend.serialized()
    assert a.sk_nf == b.sk_nf and a.vk_in == b.vk_in and a.vk_out == b.vk_out


def test_different_seed_different_keys():
    a, b = WalletKeys(SEED), WalletKeys(bytes(32))
    assert a.vk_in != b.vk_in
    assert a.sk_spend.serialized() != b.sk_spend.serialized()


def test_seed_length_enforced():
    for bad in (b"", bytes(31), bytes(33), b"password"):
        with pytest.raises(ValueError):
            WalletKeys(bad)


def test_domain_separation_same_input_different_outputs():
    """sk_nf and vk_in start from the same input (serialized sk_spend): without
    distinct labels they would coincide and vk_in would reveal sk_nf."""
    k = WalletKeys(SEED)
    assert k.sk_nf.to_bytes() != k.vk_in.to_bytes()
    ikm = k.sk_spend.serialized()
    labels = [params.LABEL_NF, params.LABEL_IN, params.LABEL_VIEW,
              params.LABEL_SPEND, params.LABEL_OUT, params.LABEL_MASTER]
    assert len({hkdf(ikm, label) for label in labels}) == len(labels)


def test_labels_are_distinct():
    labels = [params.LABEL_MASTER, params.LABEL_SPEND, params.LABEL_NF,
              params.LABEL_IN, params.LABEL_OUT, params.LABEL_VIEW,
              params.TAG_DIVERSIFY]
    assert len(set(labels)) == len(labels)


def test_vk_out_hangs_from_master_not_spend():
    k = WalletKeys(SEED)
    assert k.vk_out.to_bytes() == hkdf(k.sk_master.to_bytes(), params.LABEL_OUT)


def test_view_key_is_not_a_spend_key():
    k = WalletKeys(SEED)
    assert not hasattr(k.vk_in, "serialized")
    assert not isinstance(k.vk_in, SkSpend)


# --- Disclosure and secret hygiene ---------------------------------------------

def test_disclosure_exports_only_read_capabilities():
    k = WalletKeys(SEED)
    vin, vout = disclosure_view_keys(k)
    exported = {vin.to_bytes(), vout.to_bytes()}
    for secret in (SEED, k.sk_master.to_bytes(), k.sk_spend.serialized(),
                   k.sk_nf.to_bytes()):
        assert secret not in exported


def test_secrets_not_printable_or_picklable():
    k = WalletKeys(SEED)
    for obj in (k, k.sk_spend, k.sk_nf, k.vk_in, k.vk_out, k.sk_master):
        assert SEED.hex() not in repr(obj)
        assert "redacted" in repr(obj)
        with pytest.raises(TypeError):
            pickle.dumps(obj)
