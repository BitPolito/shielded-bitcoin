"""Recipient note encryption for Shielded Bitcoin.

Paper references:
    - Section 5: Note Model.
    - Section 12.1: Recipient Channels.
    - Section 16.1: Recipient-side note detection.

Experimental Jubjub/BLS12-381 profile using
Poseidon SAFE and HtAE.
"""

from dataclasses import dataclass
from secrets import token_bytes #used for generating fresh randomness (rseed), it ensures cryptographically secure random bytes from the operating system's randomness source.

from models.note import Note

from key_derivation.address import (
    Address,
    derive_address,
)
from note_encryption.plaintext import (
    RSEED_LEN,
    encode_note_plaintext,
    decode_note_plaintext,
)

from note_encryption.derivation import (
    derive_note_material,
)

from note_encryption.ecdh import (
    derive_ephemeral_public_key,
    ecdh,
)

from note_encryption.kdf import (
    derive_note_key,
)

from note_encryption.associated_data import (
    recipient_ad_fields,
)

from sbtc.safe import (
    nonce_from_public_coordinates,
)

from sbtc.htae import (
    HTAE_CIPHERTEXT_BYTES,
    htae_encrypt_blocks,
    htae_decrypt_blocks,
)
from hmac import compare_digest

from key_derivation.keys import VkIn
from sbtc.curve import get_curve

# --- Public recipient output -----------------------------

@dataclass(frozen=True)
class RecipientOutput:

    """Public data produced by encrypting one note.

    This class validates structural properties only.
    Cryptographic validation belongs to the channel.
    """

    pk_eph: bytes
    ct_note: bytes

    def __post_init__(self):

        if not isinstance(self.pk_eph, bytes):
            raise TypeError("pk_eph must be bytes.")

        if len(self.pk_eph) != 32:
            raise ValueError(
                "pk_eph must be exactly 32 bytes."
            )

        if not isinstance(self.ct_note, bytes):
            raise TypeError("ct_note must be bytes.")

        if len(self.ct_note) != HTAE_CIPHERTEXT_BYTES:
            raise ValueError(
                "ct_note must be exactly 128 bytes."
            )


# --- Public encryption context ---------------------------

def _recipient_context(
    pk_eph: bytes,
    output_index: int,
) -> tuple[bytes, bytes]:

    """Derive the public nonce and associated data."""

    fields = recipient_ad_fields(
        pk_eph,
        output_index,
    )

    _, x, y, _ = fields

    nonce = nonce_from_public_coordinates(
        x,
        y,
        output_index,
    )

    associated_data = b"".join(fields)

    return nonce, associated_data


# --- Recipient encryption -------------------------------

def encrypt_recipient_note(
    note: Note,
    address: Address,
    output_index: int,
) -> RecipientOutput:

    """Encrypt an existing note to a diversified address.

    The caller must ensure that note.rseed is fresh
    and has not been reused for another encryption.
    """

    if not isinstance(note, Note):
        raise TypeError("Expected a Note instance.")

    if not isinstance(address, Address):
        raise TypeError("Expected an Address instance.")

    if not isinstance(address.d, bytes):
        raise TypeError(
            "Address diversifier must be bytes."
        )

    if note.d != address.d:
        raise ValueError(
            "Note and address diversifiers do not match."
        )

    # 1. Canonical note serialization.
    plaintext = encode_note_plaintext(note)

    # 2. Derive the ephemeral secret scalar.
    _, sk_eph = derive_note_material(
        note.rseed
    )

    # 3. Derive the public ephemeral key.
    pk_eph = derive_ephemeral_public_key(
        sk_eph,
        note.d,
    )

    # 4. Derive nonce and associated data.
    nonce, associated_data = _recipient_context(
        pk_eph,
        output_index,
    )

    # 5. Compute the ECDH shared point.
    shared_secret = ecdh(
        sk_eph,
        address.pk_d,
    )

    # 6. Derive the HtAE root key.
    key = derive_note_key(
        shared_secret,
        pk_eph,
    )

    # 7. Authenticated encryption.
    ct_note = htae_encrypt_blocks(
        key,
        nonce,
        associated_data,
        plaintext,
    )

    # 8. Return public output fields only.
    return RecipientOutput(
        pk_eph=pk_eph,
        ct_note=ct_note,
    )


# --- Fresh note creation ---------------------------------

def create_recipient_note(
    value: int,
    address: Address,
    output_index: int,
) -> tuple[Note, RecipientOutput]:

    """Create and encrypt a note using fresh randomness.

    Returns the private note and its public output.
    The private note must never be published.
    """

    if not isinstance(address, Address):
        raise TypeError("Expected an Address instance.")

    note = Note(
        v=value,
        d=address.d,
        rseed=token_bytes(RSEED_LEN),
    )

    output = encrypt_recipient_note(
        note,
        address,
        output_index,
    )

    return note, output

# --- Recipient decryption error --------------------------

class RecipientDecryptionError(ValueError):

    """The output cannot be accepted as a decrypted note."""


# --- Recipient decryption -------------------------------

def decrypt_recipient_note(
    output: RecipientOutput,
    vk_in: VkIn,
    output_index: int,
) -> Note:

    """Decrypt and validate a candidate recipient note.

    Requires only the incoming viewing key.

    This function does not validate the accepted
    envelope or the replay-assigned Merkle leaf.
    """

    if not isinstance(output, RecipientOutput):
        raise TypeError(
            "Expected a RecipientOutput instance."
        )

    if not isinstance(vk_in, VkIn):
        raise TypeError(
            "Expected a VkIn instance."
        )

    try:

        # 1. Reconstruct the public encryption context.
        nonce, associated_data = _recipient_context(
            output.pk_eph,
            output_index,
        )

        # 2. Derive the recipient viewing scalar.
        curve = get_curve("bls12_381")

        viewing_scalar = vk_in.sk_view()

        if viewing_scalar.order != curve.order:
            raise ValueError(
                "Incompatible viewing key profile."
            )

        sk_view = viewing_scalar.to_bytes()

        # 3. Compute the ECDH shared point.
        shared_secret = ecdh(
            sk_view,
            output.pk_eph,
        )

        # 4. Derive the HtAE root key.
        key = derive_note_key(
            shared_secret,
            output.pk_eph,
        )

        # 5. Authenticate and decrypt the ciphertext.
        plaintext = htae_decrypt_blocks(
            key,
            nonce,
            associated_data,
            output.ct_note,
        )

        # 6. Decode the note plaintext.
        note = decode_note_plaintext(
            plaintext
        )

        # 7. Re-derive the ephemeral secret scalar.
        _, sk_eph = derive_note_material(
            note.rseed
        )

        # 8. Verify ephemeral public key consistency.
        expected_pk_eph = (
            derive_ephemeral_public_key(
                sk_eph,
                note.d,
            )
        )

        if not compare_digest(
            expected_pk_eph,
            output.pk_eph,
        ):
            raise ValueError(
                "Inconsistent ephemeral public key."
            )

        # 9. Reconstruct the local diversified address.
        address = derive_address(
            vk_in,
            note.d,
        )

        # 10. Verify the reconstructed sender-side                        (REDUNDANT BECAUSE WE ALREADY CHECKED BEFORE)
        #     shared secret.
        expected_shared_secret = ecdh(
            sk_eph,
            address.pk_d,
        )

        if not compare_digest(
            expected_shared_secret,
            shared_secret,
        ):
            raise ValueError(
                "Inconsistent recipient address."
            )

        return note

    except ValueError:
        raise RecipientDecryptionError(
            "Recipient note decryption failed."
        ) from None