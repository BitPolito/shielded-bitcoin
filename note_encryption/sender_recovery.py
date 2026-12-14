"""Sender recovery channel for Shielded Bitcoin.

Paper references:
    - Section 12.2: Sender Recovery Channel.
    - Section 16.2: Sender-Side Recovery.

Experimental Jubjub/BLS12-381 profile.
"""

from dataclasses import dataclass
from hashlib import sha256
from typing import Final

from note_encryption.recipient import (
    RecipientOutput,
    _recipient_context,
)
from serialization.encoder import encode_compact_size
from sbtc.curve import get_curve

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.exceptions import InvalidTag

from key_derivation.keys import VkOut

from hmac import compare_digest

from models.note import Note
from key_derivation.address import Address

from note_encryption.derivation import (
    derive_note_material,
)

from note_encryption.ecdh import (
    derive_ephemeral_public_key,
    ecdh,
)

from note_encryption.kdf import derive_note_key

from note_encryption.plaintext import (
    decode_note_plaintext,
)

from sbtc.htae import htae_decrypt_blocks

# --- Protocol parameters ---------------------------------

RECOVERY_POINT_BYTES: Final[int] = 32
RECOVERY_SCALAR_BYTES: Final[int] = 32

RECOVERY_RECORD_BYTES: Final[int] = (
    RECOVERY_POINT_BYTES
    + RECOVERY_SCALAR_BYTES
)

BATCH_DIGEST_BYTES: Final[int] = 32

DOMAIN_RECOVERY_BATCH: Final[bytes] = (
    b"sbtc/v1/bls12_381/recovery/batch\x00"
)

# --- Sender recovery encryption parameters ---------------

RECOVERY_KEY_BYTES: Final[int] = 32
RECOVERY_NONCE_BYTES: Final[int] = 12
RECOVERY_TAG_BYTES: Final[int] = 16

RECOVERY_KDF_BYTES: Final[int] = (
    RECOVERY_KEY_BYTES
    + RECOVERY_NONCE_BYTES
)

DOMAIN_RECOVERY_KDF: Final[bytes] = (
    b"sbtc/v1/bls12_381/recovery/kdf\x00"
)

# --- Private recovery record -----------------------------

@dataclass(frozen=True, repr=False)
class RecoveryRecord:

    """Private sender-side recovery material."""

    pk_d: bytes
    sk_eph: bytes

    def __post_init__(self):

        if not isinstance(self.pk_d, bytes):
            raise TypeError("pk_d must be bytes.")

        if not isinstance(self.sk_eph, bytes):
            raise TypeError("sk_eph must be bytes.")

        curve = get_curve("bls12_381")

        validated_point = curve.decode_point(
            self.pk_d
        )

        if validated_point != self.pk_d:
            raise ValueError(
                "Noncanonical recipient public key."
            )

        curve.Scalar.from_canonical_bytes(
            self.sk_eph
        )


# --- Recovery plaintext encoding -------------------------

def encode_recovery_records(
    records: tuple[RecoveryRecord, ...],
) -> bytes:

    """Serialize an ordered batch of recovery records."""

    if not isinstance(records, tuple):
        raise TypeError("Records must be a tuple.")

    if not records:
        raise ValueError(
            "Recovery batch cannot be empty."
        )

    for record in records:

        if not isinstance(record, RecoveryRecord):
            raise TypeError(
                "Expected RecoveryRecord instances."
            )

    return b"".join(
        record.pk_d + record.sk_eph
        for record in records
    )


def decode_recovery_records(
    plaintext: bytes,
    output_count: int,
) -> tuple[RecoveryRecord, ...]:

    """Decode and validate an authenticated batch."""

    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes.")

    if type(output_count) is not int:
        raise TypeError(
            "Output count must be an integer."
        )

    if output_count < 1:
        raise ValueError(
            "Output count must be positive."
        )

    expected_length = (
        RECOVERY_RECORD_BYTES * output_count
    )

    if len(plaintext) != expected_length:
        raise ValueError(
            "Invalid recovery plaintext length."
        )

    records = []

    for offset in range(
        0,
        expected_length,
        RECOVERY_RECORD_BYTES,
    ):

        middle = offset + RECOVERY_POINT_BYTES
        end = offset + RECOVERY_RECORD_BYTES

        records.append(
            RecoveryRecord(
                pk_d=plaintext[offset:middle],
                sk_eph=plaintext[middle:end],
            )
        )

    return tuple(records)


# --- Batch-binding digest --------------------------------

def batch_binding_digest(
    outputs: tuple[RecipientOutput, ...],
) -> bytes:

    """Bind the ordered public recipient output vectors."""

    if not isinstance(outputs, tuple):
        raise TypeError("Outputs must be a tuple.")

    if not outputs:
        raise ValueError(
            "Output batch cannot be empty."
        )

    for output in outputs:

        if not isinstance(output, RecipientOutput):
            raise TypeError(
                "Expected RecipientOutput instances."
            )

    digest = sha256()

    digest.update(DOMAIN_RECOVERY_BATCH)

    digest.update(
        encode_compact_size(len(outputs))
    )

    # Ordered ephemeral public key vector.
    for output in outputs:
        digest.update(output.pk_eph)

    # Ordered recipient ciphertext vector.
    for output in outputs:
        digest.update(output.ct_note)

    return digest.digest()

# --- Sender recovery key schedule ------------------------

def derive_recovery_key_material(
    vk_out: VkOut,
    batch_digest: bytes,
) -> tuple[bytes, bytes]:

    """Derive the AES-256-GCM-SIV key and nonce."""

    if not isinstance(vk_out, VkOut):
        raise TypeError("Expected a VkOut instance.")

    if not isinstance(batch_digest, bytes):
        raise TypeError("Batch digest must be bytes.")

    if len(batch_digest) != BATCH_DIGEST_BYTES:
        raise ValueError(
            "Batch digest must be exactly 32 bytes."
        )

    ikm = vk_out.to_bytes()

    if len(ikm) != RECOVERY_KEY_BYTES:
        raise ValueError(
            "Invalid outgoing viewing key length."
        )

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=RECOVERY_KDF_BYTES,
        salt=batch_digest,
        info=DOMAIN_RECOVERY_KDF,
    ).derive(ikm)

    key = material[:RECOVERY_KEY_BYTES]

    nonce = material[RECOVERY_KEY_BYTES:]

    return key, nonce

# --- Sender recovery encryption -------------------------

def encrypt_sender_recovery(
    vk_out: VkOut,
    records: tuple[RecoveryRecord, ...],
    outputs: tuple[RecipientOutput, ...],
) -> bytes:

    """Encrypt the ordered recovery batch.

    Each recovery record must correspond to the
    recipient output at the same index.
    """

    plaintext = encode_recovery_records(
        records
    )

    digest = batch_binding_digest(
        outputs
    )

    if len(records) != len(outputs):
        raise ValueError(
            "Recovery record count must match output count."
        )

    key, nonce = derive_recovery_key_material(
        vk_out,
        digest,
    )

    cipher = AESGCMSIV(key)

    ciphertext = cipher.encrypt(
        nonce,
        plaintext,
        digest,
    )

    expected_length = (
        RECOVERY_RECORD_BYTES * len(outputs)
        + RECOVERY_TAG_BYTES
    )

    if len(ciphertext) != expected_length:
        raise ValueError(
            "Unexpected recovery ciphertext length."
        )

    return ciphertext

# --- Sender recovery decryption error -------------------

class SenderRecoveryError(ValueError):

    """The recovery batch could not be authenticated
    or decoded.
    """


# --- Sender recovery decryption -------------------------

def decrypt_sender_recovery(
    vk_out: VkOut,
    ciphertext: bytes,
    outputs: tuple[RecipientOutput, ...],
) -> tuple[RecoveryRecord, ...]:

    """Authenticate and decrypt a recovery batch.

    Returns the ordered private recovery records.

    Note reconstruction and replay consistency checks
    are performed separately.
    """

    if not isinstance(ciphertext, bytes):
        raise TypeError(
            "Recovery ciphertext must be bytes."
        )

    digest = batch_binding_digest(
        outputs
    )

    expected_length = (
        RECOVERY_RECORD_BYTES * len(outputs)
        + RECOVERY_TAG_BYTES
    )

    if len(ciphertext) != expected_length:
        raise SenderRecoveryError(
            "Sender recovery failed."
        )

    key, nonce = derive_recovery_key_material(
        vk_out,
        digest,
    )

    cipher = AESGCMSIV(key)

    try:

        plaintext = cipher.decrypt(
            nonce,
            ciphertext,
            digest,
        )

        return decode_recovery_records(
            plaintext,
            len(outputs),
        )

    except (InvalidTag, ValueError):
        raise SenderRecoveryError(
            "Sender recovery failed."
        ) from None


# --- Recovery record construction ------------------------

def create_recovery_record(
    note: Note,
    address: Address,
) -> RecoveryRecord:

    """Construct recovery material for an outgoing note."""

    if not isinstance(note, Note):
        raise TypeError("Expected a Note instance.")

    if not isinstance(address, Address):
        raise TypeError("Expected an Address instance.")

    if note.d != address.d:
        raise ValueError(
            "Note and address diversifiers do not match."
        )

    _, sk_eph = derive_note_material(
        note.rseed
    )

    return RecoveryRecord(
        pk_d=address.pk_d,
        sk_eph=sk_eph,
    )

# --- Recovered outgoing note -----------------------------

@dataclass(frozen=True, repr=False) #repr=False to avoid leaking sensitive data in logs, infact repr is used for debugging and logging, so we don't want to leak sensitive data in logs
class RecoveredSentNote:

    """Recovered outgoing payment information.

    Does not establish spend authority or replay validity.
    """

    note: Note
    address: Address
    output_index: int

# --- Individual outgoing note reconstruction -------------

def recover_sent_note(
    record: RecoveryRecord,
    output: RecipientOutput,
    output_index: int,
) -> RecoveredSentNote:

    """Recover and validate one outgoing note."""

    if not isinstance(record, RecoveryRecord):
        raise TypeError(
            "Expected a RecoveryRecord instance."
        )

    if not isinstance(output, RecipientOutput):
        raise TypeError(
            "Expected a RecipientOutput instance."
        )

    try:

        # 1. Reconstruct the public encryption context.
        nonce, associated_data = _recipient_context(
            output.pk_eph,
            output_index,
        )

        # 2. Reconstruct the sender-side shared point.
        shared_secret = ecdh(
            record.sk_eph,
            record.pk_d,
        )

        # 3. Derive the recipient encryption key.
        key = derive_note_key(
            shared_secret,
            output.pk_eph,
        )

        # 4. Authenticate and decrypt the recipient note.
        plaintext = htae_decrypt_blocks(
            key,
            nonce,
            associated_data,
            output.ct_note,
        )

        # 5. Decode the note.
        note = decode_note_plaintext(
            plaintext
        )

        # 6. Re-derive the ephemeral secret scalar.
        _, expected_sk_eph = derive_note_material(
            note.rseed
        )

        # 7. Check recovery scalar consistency.
        if not compare_digest(
            expected_sk_eph,
            record.sk_eph,
        ):
            raise ValueError(
                "Inconsistent recovery scalar."
            )

        # 8. Reconstruct the ephemeral public key.
        expected_pk_eph = (
            derive_ephemeral_public_key(
                expected_sk_eph,
                note.d,
            )
        )

        # 9. Check ephemeral public key consistency.
        if not compare_digest(
            expected_pk_eph,
            output.pk_eph,
        ):
            raise ValueError(
                "Inconsistent ephemeral public key."
            )

        # 10. Reconstruct the recipient address.
        address = Address(
            d=note.d,
            pk_d=record.pk_d,
        )

        return RecoveredSentNote(
            note=note,
            address=address,
            output_index=output_index,
        )

    except ValueError:
        raise SenderRecoveryError(
            "Sender note reconstruction failed."
        ) from None
    
# --- Complete sender-side recovery -----------------------

def recover_sent_notes(
    vk_out: VkOut,
    ciphertext: bytes,
    outputs: tuple[RecipientOutput, ...],
) -> tuple[RecoveredSentNote, ...]:

    """Recover the outgoing notes of one transfer.

    The batch is authenticated before note reconstruction.

    All notes must pass their cryptographic consistency
    checks before any result is returned.

    Replay and Merkle leaf verification are not included.
    """

    records = decrypt_sender_recovery(
        vk_out,
        ciphertext,
        outputs,
    )

    return tuple(
        recover_sent_note(
            record,
            output,
            index,
        )
        for index, (record, output) in enumerate(
            zip(records, outputs, strict=True)
        )
    )