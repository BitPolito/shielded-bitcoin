import pytest

from models.note import Note
from note_encryption.plaintext import (
    PLAINTEXT_LEN,
    encode_note_plaintext,
    decode_note_plaintext,
)
from note_encryption.recipient import RecipientOutput


def test_note_plaintext_round_trip():
    note = Note(
        v=1000,
        d=b"d" * 11,
        rseed=b"r" * 32,
    )

    encoded = encode_note_plaintext(note)
    decoded = decode_note_plaintext(encoded)

    assert len(encoded) == PLAINTEXT_LEN
    assert decoded == note


def test_note_plaintext_value_little_endian():
    note = Note(
        v=258,
        d=b"d" * 11,
        rseed=b"r" * 32,
    )

    encoded = encode_note_plaintext(note)

    assert encoded[:8] == b"\x02\x01" + bytes(6)


def test_note_plaintext_rejects_invalid_rseed():
    note = Note(
        v=1000,
        d=b"d" * 11,
        rseed=b"short",
    )

    with pytest.raises(ValueError):
        encode_note_plaintext(note)


def test_note_plaintext_rejects_uint64_overflow():
    note = Note(
        v=2**64,
        d=b"d" * 11,
        rseed=b"r" * 32,
    )

    with pytest.raises(ValueError):
        encode_note_plaintext(note)


def test_note_plaintext_rejects_invalid_length():
    with pytest.raises(ValueError):
        decode_note_plaintext(b"\x00" * 50)



def test_recipient_output_structure():

    output = RecipientOutput(
        pk_eph=b"p" * 32,
        ct_note=b"c" * 128,
    )

    assert len(output.pk_eph) == 32
    assert len(output.ct_note) == 128


def test_recipient_output_rejects_invalid_point_length():

    with pytest.raises(ValueError):

        RecipientOutput(
            pk_eph=b"p" * 31,
            ct_note=b"c" * 128,
        )


def test_recipient_output_rejects_empty_ciphertext():
    with pytest.raises(ValueError):
        RecipientOutput(
            pk_eph=b"p" * 32,
            ct_note=b"",
        )