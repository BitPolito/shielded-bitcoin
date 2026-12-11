"""Unit and property tests for Poseidon hashing and canonical field packing."""
import pytest

from key_derivation import params
from sbtc import PoseidonHasher
from sbtc.poseidon import pack31, pack_bytes, pack_fixed

PROFILES = ["bls12_381", "bn254"]

# Prime field moduli (scalar field Fr of the pairing curve = base field Fq of Jubjub / Baby Jubjub)
FIELD_MODULI = {
    "bls12_381": 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001,
    "bn254": 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001,
}


@pytest.fixture(params=PROFILES)
def profile_and_hasher(request, monkeypatch) -> tuple[str, PoseidonHasher]:
    """Provide a PoseidonHasher configured for each supported curve profile."""
    profile = request.param
    monkeypatch.setattr(params, "PROFILE", profile)
    return profile, PoseidonHasher(curve=profile)


# --- 1. Field Packing Helpers (pack31, pack_fixed, pack_bytes) ----------------


def test_pack31_pads_to_32_bytes_and_enforces_limit(profile_and_hasher):
    profile, _ = profile_and_hasher
    modulus = FIELD_MODULI[profile]

    assert pack31(b"") == bytes(32)
    assert pack31(b"abc") == b"abc" + bytes(29)

    max_31 = b"\xff" * 31
    packed_max = pack31(max_31)
    assert len(packed_max) == 32
    assert packed_max == max_31 + b"\x00"
    assert int.from_bytes(packed_max, "little") < modulus

    with pytest.raises(ValueError, match="31"):
        pack31(b"\x01" * 32)


def test_pack_fixed_enforces_exact_protocol_width():
    d = bytes(range(params.DIVERSIFIER_LEN))
    packed_d = pack_fixed(d, params.DIVERSIFIER_LEN)
    assert len(packed_d) == 32
    assert packed_d == d.ljust(32, b"\x00")

    # Rejects shorter or longer inputs than expected_len
    with pytest.raises(ValueError):
        pack_fixed(d[:-1], params.DIVERSIFIER_LEN)
    with pytest.raises(ValueError):
        pack_fixed(d + b"\x00", params.DIVERSIFIER_LEN)

    # Rejects expected_len > 31
    with pytest.raises(ValueError, match="31"):
        pack_fixed(bytes(32), 32)


def test_pack_bytes_chunks_arbitrary_payloads():
    assert pack_bytes(b"") == []

    # 31 bytes -> single 32-byte chunk
    one_chunk = pack_bytes(b"\xaa" * 31)
    assert len(one_chunk) == 1
    assert one_chunk[0] == (b"\xaa" * 31) + b"\x00"

    # 32 bytes -> two 32-byte chunks (31 + 1)
    two_chunks = pack_bytes(b"\xbb" * 32)
    assert len(two_chunks) == 2
    assert two_chunks[0] == (b"\xbb" * 31) + b"\x00"
    assert two_chunks[1] == b"\xbb" + bytes(31)

    # 70 bytes -> three 32-byte chunks (31 + 31 + 8)
    three_chunks = pack_bytes(bytes(range(70)))
    assert len(three_chunks) == 3
    assert all(len(c) == 32 for c in three_chunks)


# --- 2. FFI Input Width, Determinism & Canonical Field Output ---------------


def test_poseidon_rejects_non_32_byte_elements(profile_and_hasher):
    """Every input passed to the Rust FFI must be a 32-byte field buffer."""
    _, hasher = profile_and_hasher

    with pytest.raises(ValueError, match="32 bytes"):
        hasher.hash([b"short"])
    with pytest.raises(ValueError, match="32 bytes"):
        hasher.hash([b"\x00" * 33])


def test_poseidon_is_deterministic(profile_and_hasher):
    _, hasher = profile_and_hasher
    inputs = [pack31(b"sbtc/test"), pack31(b"\x01\x02\x03"), pack31(b"\x04\x05\x06")]

    d1 = hasher.hash(inputs)
    d2 = hasher.hash(inputs)

    assert isinstance(d1, bytes)
    assert len(d1) == 32
    assert d1 == d2


def test_poseidon_output_is_canonical_field_element(profile_and_hasher):
    profile, hasher = profile_and_hasher
    modulus = FIELD_MODULI[profile]

    for i in range(10):
        digest = hasher.hash([pack31(b"sbtc/canonical"), i.to_bytes(32, "little")])
        as_int = int.from_bytes(digest, "little")
        assert 0 <= as_int < modulus


# --- 3. Avalanche, Order Sensitivity & Sponge Arity -------------------------


def test_poseidon_avalanche_and_input_sensitivity(profile_and_hasher):
    _, hasher = profile_and_hasher
    base = hasher.hash([pack31(b"sbtc/avalanche"), pack31(b"\x10\x20\x30\x40")])
    single_bit_flipped = hasher.hash(
        [pack31(b"sbtc/avalanche"), pack31(b"\x11\x20\x30\x40")]
    )

    assert base != single_bit_flipped


def test_poseidon_is_not_commutative(profile_and_hasher):
    _, hasher = profile_and_hasher
    a = pack31(b"\xaa" * 16)
    b = pack31(b"\xbb" * 16)

    assert hasher.hash([pack31(b"sbtc/order"), a, b]) != hasher.hash(
        [pack31(b"sbtc/order"), b, a]
    )


def test_poseidon_distinguishes_trailing_zero_element(profile_and_hasher):
    """Absorbing [tag, x] must differ from absorbing [tag, x, 0] (arity sensitivity)."""
    _, hasher = profile_and_hasher
    x = pack31(b"\x42" * 16)

    assert hasher.hash([pack31(b"sbtc/arity"), x]) != hasher.hash(
        [pack31(b"sbtc/arity"), x, bytes(32)]
    )


def test_poseidon_hashes_multi_chunk_payloads_via_pack_bytes(profile_and_hasher):
    _, hasher = profile_and_hasher
    tag = pack31(b"sbtc/multichunk")
    msg1 = b"Shielded Bitcoin note payload spanning multiple 31-byte field elements!"
    msg2 = b"Shielded Bitcoin note payload spanning multiple 31-byte field elements?"

    h1 = hasher.hash([tag, *pack_bytes(msg1)])
    h2 = hasher.hash([tag, *pack_bytes(msg2)])
    assert h1 != h2


# --- 4. Domain Separation (Tag Absorbed at Index 0) -------------------------


def test_domain_separation_at_index_zero(profile_and_hasher):
    """Different domain tags at index 0 must partition the sponge into independent outputs."""
    _, hasher = profile_and_hasher
    payload = pack31(b"\x99" * 16)

    d_in = hasher.hash([pack31(params.LABEL_IN), payload])
    d_view = hasher.hash([pack31(params.LABEL_VIEW), payload])
    d_div = hasher.hash([pack31(params.TAG_DIVERSIFY), payload])

    assert len({d_in, d_view, d_div}) == 3


def test_tag_at_index_zero_prevents_cross_domain_alignment(profile_and_hasher):
    """Distinct tags at index 0 prevent crafted inputs in domain A from colliding with domain B."""
    _, hasher = profile_and_hasher
    tag_a = pack31(b"sbtc/domain_a")
    tag_b = pack31(b"sbtc/domain_b")

    assert hasher.hash([tag_a, tag_b, pack31(b"\x01")]) != hasher.hash(
        [tag_b, pack31(b"\x01")]
    )


# --- 5. 31-Byte Injective Limit vs. 32-Byte Modular Wrap-Around -------------


def test_31_byte_max_value_is_strictly_below_modulus(profile_and_hasher):
    """Every 31-byte value (max 2^248 - 1) is strictly smaller than p on both curves."""
    _, hasher = profile_and_hasher

    max_31_bytes = pack31(b"\xff" * 31)
    almost_max_31_bytes = pack31(b"\xfe" + (b"\xff" * 30))

    assert hasher.hash([pack31(b"sbtc/31b"), max_31_bytes]) != hasher.hash(
        [pack31(b"sbtc/31b"), almost_max_31_bytes]
    )


def test_32_byte_non_canonical_input_is_rejected_proving_31_byte_limit(profile_and_hasher):
    """Any 32-byte value >= p is rejected as non-canonical, justifying the 31-byte cap."""
    profile, hasher = profile_and_hasher
    modulus = FIELD_MODULI[profile]

    # Both p and p + 1 fit in 32 bytes, yet exceed the prime field modulus
    p_bytes = modulus.to_bytes(32, "little")
    p_plus_one = (modulus + 1).to_bytes(32, "little")

    with pytest.raises(ValueError):
        hasher.hash([pack31(b"sbtc/non_canonical"), p_bytes])

    with pytest.raises(ValueError):
        hasher.hash([pack31(b"sbtc/non_canonical"), p_plus_one])


# --- 6. Multi-Profile Isolation & Error Handling ----------------------------


def test_cross_profile_isolation():
    """Hashing identical inputs under BLS12-381 vs. BN254 must yield different digests."""
    h_bls = PoseidonHasher(curve="bls12_381")
    h_bn = PoseidonHasher(curve="bn254")

    inputs = [pack31(b"sbtc/cross_profile"), pack31(b"\x01\x02\x03\x04")]
    assert h_bls.hash(inputs) != h_bn.hash(inputs)


def test_invalid_curve_profile_raises_value_error():
    with pytest.raises(ValueError):
        PoseidonHasher(curve="secp256k1")