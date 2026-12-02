"""
Recipient note encryption interface.

Paper references:
    - Section 12.1: recipient encryption channel.
    - Section 16.1: recipient-side note detection.
    - Appendix A.3: public output fields.

The encryption algorithm is not yet implemented.
Its KDF, authenticated encryption construction and ciphertext
size must be finalized before cryptographic integration.
"""

from dataclasses import dataclass #we use dataClass because it is a simple data structure that is immutable and hashable.


@dataclass(frozen=True)
class RecipientOutput:
    """
    Public data produced by encrypting one recipient note.

    pk_eph: canonical encoded ephemeral Jubjub public key.
    ct_note: authenticated recipient ciphertext.
    """

    pk_eph: bytes
    ct_note: bytes

    def __post_init__(self):
        if not isinstance(self.pk_eph, bytes):
            raise TypeError("pk_eph must be bytes.")

        if len(self.pk_eph) != 32:
            raise ValueError("pk_eph must be exactly 32 bytes.")

        if not isinstance(self.ct_note, bytes):
            raise TypeError("ct_note must be bytes.")

        if not self.ct_note:
            raise ValueError("ct_note cannot be empty.")