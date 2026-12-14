"""Independent reference implementation and known-answer tests.

TEST ONLY: not constant-time, not intended for production.

References:
- arkworks crypto-primitives v0.4.0:
  sponge/poseidon/grain_lfsr.rs
  sponge/poseidon/traits.rs
- dusk-safe v0.4.0:
  sponge.rs
  encryption.rs
- SBTC SAFE and HtAE experimental specification.
"""

from functools import lru_cache

import pytest


# --- Independent protocol constants -----------------------

P = (
    0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
)

D_TAG = 0x5342544300000010
D_AE = 0x5342544300000001
D_NONCE = 0x5342544300000011
D_HTAE = 0x5342544300000020

# --- Grain LFSR parameter generation ----------------------

@lru_cache(maxsize=1)
def parameters():

    bits = [0, 1, 0, 0, 0, 0]

    for value, width in [
        (255, 12),
        (3, 12),
        (8, 10),
        (57, 10),
    ]:
        bits.extend(map(int, f"{value:0{width}b}"))

    bits.extend([1] * 30)

    assert len(bits) == 80

    def step():

        bit = (
            bits[0]
            ^ bits[13]
            ^ bits[23]
            ^ bits[38]
            ^ bits[51]
            ^ bits[62]
        )

        bits.pop(0)
        bits.append(bit)

        return bit

    # Discard the first 160 bits.
    for _ in range(160):
        step()

    def candidate():

        value = 0

        for _ in range(255):

            while not step():
                step()

            value = (value << 1) | step()

        return value

    def sample():

        while True:
            value = candidate()

            if value < P:
                return value

    # Generate 65 round-constant vectors.
    ark = [
        [sample() for _ in range(3)]
        for _ in range(65)
    ]

    # Generate the Cauchy MDS matrix.
    x = [candidate() % P for _ in range(3)]
    y = [candidate() % P for _ in range(3)]

    mds = [
        [
            pow((a + b) % P, -1, P)
            for b in y
        ]
        for a in x
    ]

    return ark, mds


# --- Independent Poseidon permutation ---------------------

def permute(state):

    ark, mds = parameters()

    s = list(state)

    for r in range(65):

        # Add round constants.
        s = [
            (v + c) % P
            for v, c in zip(s, ark[r])
        ]

        # Apply the S-box.
        if r < 4 or r >= 61:

            s = [pow(v, 5, P) for v in s]

        else:

            s[0] = pow(s[0], 5, P)

        # MDS multiplication.
        s = [
            sum(
                a * b
                for a, b in zip(row, s)
            ) % P
            for row in mds
        ]

    return s


# --- Independent Poseidon sponge hash ---------------------

def hash_fields(elements):

    s = [0, 0, 0]

    for i, v in enumerate(elements):

        if i and i % 2 == 0:
            s = permute(s)

        j = 1 + i % 2

        s[j] = (s[j] + v) % P

    return permute(s)[1]


# --- SAFE pattern tag ------------------------------------

def pattern_tag(domain, runs):

    raw = b"".join(
        (
            (0x80000000 if op == "A" else 0)
            | count
        ).to_bytes(4, "big")
        for op, count in runs
    )

    raw += domain.to_bytes(8, "big")

    fields = [
        D_TAG,
        len(raw),
    ]

    fields.extend(
        int.from_bytes(raw[i:i + 31], "little")
        for i in range(0, len(raw), 31)
    )

    return hash_fields(fields)


# --- Independent SAFE encryption -------------------------

def reference_safe_encrypt(key, nonce, message):

    tag = pattern_tag(
        D_AE,
        [
            ("A", 3),
            ("S", 2),
            ("A", 2),
            ("S", 1),
        ],
    )

    # Absorb the two key elements.
    s = permute([tag, *key])

    # Absorb the nonce.
    s[1] = (s[1] + nonce) % P

    # Squeeze the keystream.
    s = permute(s)

    # Encrypt both plaintext blocks.
    c0 = (s[1] + message[0]) % P
    c1 = (s[2] + message[1]) % P

    # Absorb plaintext and squeeze authentication tag.
    ta = permute([s[0], c0, c1])[1]

    return c0, c1, ta


# --- Independent HtAE key schedule ------------------------

def reference_htae_material(key, nonce, ad):

    tag = pattern_tag(
        D_HTAE,
        [
            ("A", 6),
            ("S", 3),
        ],
    )

    s = [tag, 0, 0]

    values = [key, nonce, *ad]

    assert len(values) == 6

    for i in range(0, 6, 2):

        s[1] = (s[1] + values[i]) % P
        s[2] = (s[2] + values[i + 1]) % P

        s = permute(s)

    # First two squeezed elements are the SAFE key.
    ke0 = s[1]
    ke1 = s[2]

    # Squeeze one additional element.
    tc = permute(s)[1]

    return ke0, ke1, tc


# --- Independent HtAE encryption -------------------------

def fe(value):

    return value.to_bytes(32, "little")


def reference_htae_encrypt(key, nonce, ad, plaintext):

    assert len(plaintext) == 51

    message = (
        int.from_bytes(plaintext[:31], "little"),
        int.from_bytes(plaintext[31:], "little"),
    )

    ke0, ke1, tc = reference_htae_material(
        key, nonce, ad
    )

    c0, c1, ta = reference_safe_encrypt(
        (ke0, ke1),
        nonce,
        message,
    )

    return b"".join(
        fe(value)
        for value in (c0, c1, ta, tc)
    )

# --- Verify the independent SAFE reference ----------------

def test_reference_matches_previous_safe_vector():

    plaintext = bytes(range(51))

    message = (
        int.from_bytes(plaintext[:31], "little"),
        int.from_bytes(plaintext[31:], "little"),
    )

    actual = b"".join(
        fe(value)
        for value in reference_safe_encrypt(
            (17, 29), 7, message
        )
    )

    expected = bytes.fromhex(
        "4af6d635bb06d2fdb24d92ba6f3ac461"
        "53545b51534d03943ae5e10f2ce15f2f"
        "f9207952c060b5af705d6570bbc84cd9"
        "5a2c3e7e80076b4a04d9350ef68e404c"
        "c1aa114c261fe34c15f274b591a666bd"
        "1b2f79aeee18181a93920d1a1f17ac68"
    )

    assert actual == expected

    nonce = hash_fields([
        D_NONCE,
        1,
        89,
        233,
        0,
    ])

    assert fe(nonce) == bytes.fromhex(
        "2b8dae052cd8ac853207aec95c8a8865"
        "8336f5b681ef3e334a2cebf6672e7a44"
    )


# --- HtAE known-answer tests ------------------------------

@pytest.mark.parametrize(
    "key, nonce, ad, plaintext, expected_hex",
    [
        (
            17,
            7,
            (1, 89, 233, 0),
            bytes(range(51)),
            (
                "69d3bed009ebdee23c68fd49d88711301792f18e29c2e5d655b3607c7a77760b"
                "95cbc7a78636d13c4f5d75626912a0750ac6cc4ed5b60bf7df839606d4603647"
                "81828d9e63a2eb81fd790eb9720919149e0903ea162913d43a2dba5a20d21167"
                "809594a75d47e2baf88f37b37a89eb16dc45bb6774b06d392910955d83dbae57"
            ),
        ),
        (
            1,
            0,
            (1, 89, 233, 1),
            bytes(51),
            (
                "196cff5fef9d02de85e30a116f74d20930eda7d466673c7e0d137a4d156aaf22"
                "ed78d2a4dfd6bdf2fad223b1c4230b8d9564a400eaf79a876ad00e45adfd4937"
                "2971fe67ac564e656ca7deba3202a29d1a6fec1cd87643e003137a86e154e412"
                "a0bf9f0fe455c172a27b6df91863e1de2bd282561abe1cf7875b480feb0f5a57"
            ),
        ),
        (
            P - 1,
            P - 2,
            (1, P - 1, P - 2, 2**32 - 1),
            b"\xff" * 51,
            (
                "aeb8f89a2c71ee9199e77d81c39f92bb389d4bc95f6cb95210e6872cec37404c"
                "3c94285ce79410c55b52ca12a5a37ad6a97cd27bdc00cb268f9ac89c35a8a128"
                "7506df98ecae20e015d99b2f18900c5152b6d3540124af22f4c7315e042c4018"
                "98ecaf03e467e23cb807d1ae57ba907e7d3c79f75790503129ba181eded58e3e"
            ),
        ),
    ],
)
def test_htae_known_answer(
    key,
    nonce,
    ad,
    plaintext,
    expected_hex,
):

    from sbtc.htae import (
        htae_encrypt_blocks,
        htae_decrypt_blocks,
    )

    expected = bytes.fromhex(expected_hex)

    assert len(expected) == 128

    # Independent Python reference.
    reference = reference_htae_encrypt(
        key,
        nonce,
        ad,
        plaintext,
    )

    assert reference == expected

    # Actual Rust-backed implementation.
    ad_bytes = b"".join(fe(v) for v in ad)

    actual = htae_encrypt_blocks(
        fe(key),
        fe(nonce),
        ad_bytes,
        plaintext,
    )

    assert actual == expected

    # Decrypt the independently generated ciphertext.
    recovered = htae_decrypt_blocks(
        fe(key),
        fe(nonce),
        ad_bytes,
        expected,
    )

    assert recovered == plaintext