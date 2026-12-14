from dataclasses import replace
from serialization.encoder import encode_envelope
from serialization.decoder import decode_envelope
from models.envelope import Envelope
from models.header import HEADER
from models.crypto_profile import DEFAULT_PROFILE
import pytest

def test_envelope_with_bn254_profile():
    bn254_profile = replace(
    DEFAULT_PROFILE,
    name="experimental-bn254",
    note_ciphertext_size=67,
    proof_size=128,
)

    envelope = Envelope(
        header=HEADER,
        hanchor=100,
        nullifiers=(b"n" * 32,),
        ephemeral_public_keys=(b"p" * 32,),
        note_ciphertexts=(b"c" * 67,),
        recovery_ciphertext=b"r" * 80,
        proof=b"z" * 128,
        profile=bn254_profile,
    )

    assert envelope.input_count == 1
    assert envelope.output_count == 1
    assert len(envelope.proof) == 128
    assert envelope.profile == bn254_profile



def test_encoder_with_bn254_profile():
    bn254_profile = replace(
    DEFAULT_PROFILE,
    name="experimental-bn254",
    note_ciphertext_size=67,
    proof_size=128,
)

    envelope = Envelope(
        header=HEADER,
        hanchor=100,
        nullifiers=(b"n" * 32,),
        ephemeral_public_keys=(b"p" * 32,),
        note_ciphertexts=(b"c" * 67,),
        recovery_ciphertext=b"r" * 80,
        proof=b"z" * 128,
        profile=bn254_profile,
    )

    encoded = encode_envelope(
        envelope,
        profile=bn254_profile,
    )

    assert isinstance(encoded, bytes)
    assert encoded.endswith(b"z" * 128)


def test_encoder_rejects_wrong_profile():
    bn254_profile = replace(
    DEFAULT_PROFILE,
    name="experimental-bn254",
    note_ciphertext_size=67,
    proof_size=128,
)

    envelope = Envelope(
        header=HEADER,
        hanchor=100,
        nullifiers=(b"n" * 32,),
        ephemeral_public_keys=(b"p" * 32,),
        note_ciphertexts=(b"c" * 67,),
        recovery_ciphertext=b"r" * 80,
        proof=b"z" * 128,
        profile=bn254_profile,
    )

    with pytest.raises(ValueError):
        encode_envelope(
            envelope,
            profile=DEFAULT_PROFILE,
        )

def test_bn254_profile_round_trip():
    bn254_profile = replace(
    DEFAULT_PROFILE,
    name="experimental-bn254",
    note_ciphertext_size=67,
    proof_size=128,
)

    envelope = Envelope(
        header=HEADER,
        hanchor=100,
        nullifiers=(b"n" * 32,),
        ephemeral_public_keys=(b"p" * 32,),
        note_ciphertexts=(b"c" * 67,),
        recovery_ciphertext=b"r" * 80,
        proof=b"z" * 128,
        profile=bn254_profile,
    )

    encoded = encode_envelope(envelope)

    decoded = decode_envelope(
        encoded,
        profile=bn254_profile,
    )

    assert decoded == envelope
    assert decoded.profile == bn254_profile
    assert encode_envelope(decoded) == encoded

def test_decoder_rejects_wrong_profile():
    bn254_profile = replace(
    DEFAULT_PROFILE,
    name="experimental-bn254",
    note_ciphertext_size=67,
    proof_size=128,
)

    envelope = Envelope(
        header=HEADER,
        hanchor=100,
        nullifiers=(b"n" * 32,),
        ephemeral_public_keys=(b"p" * 32,),
        note_ciphertexts=(b"c" * 67,),
        recovery_ciphertext=b"r" * 80,
        proof=b"z" * 128,
        profile=bn254_profile,
    )

    encoded = encode_envelope(envelope)

    with pytest.raises(ValueError):
        decode_envelope( #here now we are testing the decoder to ensure that it raises a ValueError when we try to decode an envelope that was encoded with a different profile than the one provided for decoding.
            encoded,
            profile=DEFAULT_PROFILE,
        )

def test_default_profile_matches_htae_ciphertext_size():

    from sbtc.htae import HTAE_CIPHERTEXT_BYTES

    assert (
        DEFAULT_PROFILE.note_ciphertext_size
        == HTAE_CIPHERTEXT_BYTES
        == 128
    )