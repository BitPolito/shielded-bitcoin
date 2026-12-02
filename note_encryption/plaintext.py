"""
Canonical encoding of Shielded Bitcoin note plaintexts.

Paper references:
    - Section 5: note plaintext pt_note = (v, d, rseed).
    - Section 12.1: recipient note encryption.

Implementation profile:
    - v: unsigned 64-bit little-endian integer.
    - d: 11 bytes.
    - rseed: 32 bytes.

The resulting plaintext is exactly 51 bytes.

These rules define the plaintext representation only.
They do not select an encryption scheme or nonce format.
"""

from models.note import Note


VALUE_LEN = 8
DIVERSIFIER_LEN = 11
RSEED_LEN = 32

PLAINTEXT_LEN = (
    VALUE_LEN
    + DIVERSIFIER_LEN
    + RSEED_LEN
)


def encode_note_plaintext(note: Note) -> bytes:
    """Encode a note into its fixed-width plaintext representation."""

    if not isinstance(note, Note):
        raise TypeError("Expected a Note instance.")

    # Note.__post_init__ already validates v >= 0 and len(d) == 11.
    # Encryption encoding additionally requires uint64 and 32-byte rseed.
    if note.v >= 2**64:
        raise ValueError("Note value must fit in uint64.")

    if len(note.rseed) != RSEED_LEN:
        raise ValueError("Note rseed must be exactly 32 bytes.")

    return (
        note.v.to_bytes(VALUE_LEN, byteorder="little")
        + note.d
        + note.rseed
    ) #summing bytes means concatenating them, not adding their values, so now we are creating a single bytes object that is the concatenation of the three components of the note plaintext.


def decode_note_plaintext(data: bytes) -> Note:
    """Decode a fixed-width note plaintext."""

    if not isinstance(data, bytes):
        raise TypeError("Note plaintext must be bytes.")

    if len(data) != PLAINTEXT_LEN:
        raise ValueError("Invalid note plaintext length.")

    v = int.from_bytes(data[:VALUE_LEN], byteorder="little")

    d_start = VALUE_LEN
    rseed_start = d_start + DIVERSIFIER_LEN

    d = data[d_start:rseed_start]
    rseed = data[rseed_start:]

    return Note(v=v, d=d, rseed=rseed)