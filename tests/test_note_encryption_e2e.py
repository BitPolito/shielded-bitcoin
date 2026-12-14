import pytest

from dataclasses import replace

from models.note import Note
from models.envelope import Envelope
from models.header import HEADER
from models.crypto_profile import DEFAULT_PROFILE

from key_derivation.keys import WalletKeys
from key_derivation.address import derive_address

from note_encryption.recipient import (
    RecipientOutput,
    RecipientDecryptionError,
    encrypt_recipient_note,
    decrypt_recipient_note,
)

from note_encryption.sender_recovery import (
    RECOVERY_RECORD_BYTES,
    RECOVERY_TAG_BYTES,
    SenderRecoveryError,
    create_recovery_record,
    encrypt_sender_recovery,
    recover_sent_notes,
)

from serialization.encoder import encode_envelope
from serialization.decoder import decode_envelope


SENDER_SEED = bytes(range(32))


def recipient_seed(index):

    return bytes([index + 1]) * 32

# --- Transfer construction -------------------------------

def build_transfer(
    input_count,
    output_count,
):

    sender = WalletKeys(
        SENDER_SEED,
        profile="bls12_381",
    )

    recipients = tuple(
        WalletKeys(
            recipient_seed(index),
            profile="bls12_381",
        )
        for index in range(output_count)
    )

    notes = tuple(
        Note(
            v=100_000 * (index + 1), #100_000 * (index + 1) means the first note will have a value of 100_000, the second note will have a value of 200_000, and so on.
            d=bytes([index + 1]) * 11,
            rseed=bytes([index + 100]) * 32,
        )
        for index in range(output_count)
    )

    addresses = tuple(
        derive_address(
            wallet.vk_in,
            note.d,
        )
        for wallet, note in zip(
            recipients,
            notes,
            strict=True,
        )
    )

    # Recipient channels.
    outputs = tuple(
        encrypt_recipient_note(
            note,
            address,
            index,
        )
        for index, (note, address) in enumerate(
            zip(notes, addresses, strict=True)
        )
    )

    # Sender recovery records.
    records = tuple(
        create_recovery_record(
            note,
            address,
        )
        for note, address in zip(
            notes,
            addresses,
            strict=True,
        )
    )

    # Sender recovery ciphertext.
    recovery_ciphertext = encrypt_sender_recovery(
        sender.vk_out,
        records,
        outputs,
    )

    # Public transfer envelope.
    envelope = Envelope(
        header=HEADER,
        hanchor=100,

        # Structural nullifier placeholders.
        nullifiers=tuple(
            (index + 1).to_bytes(32, "little")
            for index in range(input_count)
        ),

        ephemeral_public_keys=tuple(
            output.pk_eph
            for output in outputs
        ),

        note_ciphertexts=tuple(
            output.ct_note
            for output in outputs
        ),

        recovery_ciphertext=recovery_ciphertext,

        # Groth16 proof placeholder.
        proof=bytes(DEFAULT_PROFILE.proof_size),
    )

    return envelope, notes, addresses, records

def extract_recipient_outputs(envelope):

    return tuple(
        RecipientOutput(
            pk_eph=pk_eph,
            ct_note=ct_note,
        )
        for pk_eph, ct_note in zip(
            envelope.ephemeral_public_keys,
            envelope.note_ciphertexts,
            strict=True,
        )
    )

# --- Complete wallet restoration -------------------------


@pytest.mark.parametrize(
    "input_count, output_count",
    [
        (1, 1),
        (2, 2),
        (3, 5),
    ],
)
def test_complete_transfer_wallet_restoration(
    input_count,
    output_count,
):

    envelope, original_notes, addresses, _ = (
        build_transfer(
            input_count,
            output_count,
        )
    )

    # Simulate publication.
    serialized = encode_envelope(envelope)

    expected_size = (
        220
        + 32 * input_count
        + 224 * output_count
    )

    assert len(serialized) == expected_size

    # Simulate retrieving the published envelope.
    decoded = decode_envelope(serialized)

    assert decoded == envelope
    assert encode_envelope(decoded) == serialized

    outputs = extract_recipient_outputs(decoded)

    # Restore the sender from the original seed.
    restored_sender = WalletKeys(
        SENDER_SEED,
        profile="bls12_381",
    )

    sent_notes = recover_sent_notes(
        restored_sender.vk_out,
        decoded.recovery_ciphertext,
        outputs,
    )

    assert len(sent_notes) == output_count

    for index in range(output_count):

        # Restore the recipient from its seed.
        restored_recipient = WalletKeys(
            recipient_seed(index),
            profile="bls12_381",
        )

        received_note = decrypt_recipient_note(
            outputs[index],
            restored_recipient.vk_in,
            index,
        )

        assert received_note == original_notes[index]

        assert sent_notes[index].note == received_note

        assert sent_notes[index].address == addresses[index]

        assert sent_notes[index].output_index == index

        # The sender's incoming viewing key cannot
        # decrypt notes sent to external recipients.
        with pytest.raises(RecipientDecryptionError):

            decrypt_recipient_note(
                outputs[index],
                restored_sender.vk_in,
                index,
            )

def test_recovery_profile_consistency():

    assert (
        DEFAULT_PROFILE.recovery_item_size
        == RECOVERY_RECORD_BYTES
        == 64
    )

    assert (
        DEFAULT_PROFILE.recovery_tag_size
        == RECOVERY_TAG_BYTES
        == 16
    )

    for count in [1, 2, 5, 253]:

        assert (
            DEFAULT_PROFILE.recovery_ciphertext_size(
                count
            )
            == 64 * count + 16
        )

# --- Recipient ciphertext tampering ----------------------

def test_envelope_rejects_modified_recipient_ciphertext():

    envelope, notes, _, _ = build_transfer(2, 2)

    modified_ciphertext = bytearray(
        envelope.note_ciphertexts[0]
    )

    modified_ciphertext[0] ^= 1

    modified_envelope = replace(
        envelope,
        note_ciphertexts=(
            bytes(modified_ciphertext),
            envelope.note_ciphertexts[1],
        ),
    )

    decoded = decode_envelope(
        encode_envelope(modified_envelope)
    )

    outputs = extract_recipient_outputs(decoded)

    sender = WalletKeys(SENDER_SEED)

    recipient = WalletKeys(recipient_seed(0))

    # Recipient authentication must fail.
    with pytest.raises(RecipientDecryptionError):

        decrypt_recipient_note(
            outputs[0],
            recipient.vk_in,
            0,
        )

    # Sender recovery must also fail because
    # the batch-binding digest has changed.
    with pytest.raises(SenderRecoveryError):

        recover_sent_notes(
            sender.vk_out,
            decoded.recovery_ciphertext,
            outputs,
        )

    # The unmodified recipient channel remains
    # independently decryptable.
    other_recipient = WalletKeys(
        recipient_seed(1)
    )

    assert decrypt_recipient_note(
        outputs[1],
        other_recipient.vk_in,
        1,
    ) == notes[1]

# --- Sender recovery ciphertext tampering ----------------

def test_envelope_rejects_modified_recovery_ciphertext():

    envelope, notes, _, _ = build_transfer(2, 2)

    modified_recovery = bytearray(
        envelope.recovery_ciphertext
    )

    modified_recovery[-1] ^= 1

    modified_envelope = replace(
        envelope,
        recovery_ciphertext=bytes(modified_recovery),
    )

    decoded = decode_envelope(
        encode_envelope(modified_envelope)
    )

    outputs = extract_recipient_outputs(decoded)

    sender = WalletKeys(SENDER_SEED)

    # Sender recovery authentication must fail.
    with pytest.raises(SenderRecoveryError):

        recover_sent_notes(
            sender.vk_out,
            decoded.recovery_ciphertext,
            outputs,
        )

    # Recipient channels remain independently
    # decryptable.
    for index in range(2):

        recipient = WalletKeys(
            recipient_seed(index)
        )

        assert decrypt_recipient_note(
            outputs[index],
            recipient.vk_in,
            index,
        ) == notes[index]

def test_sender_recovery_rejects_inconsistent_last_record():

    envelope, _, _, records = build_transfer(2, 2)

    outputs = extract_recipient_outputs(envelope)

    sender = WalletKeys(SENDER_SEED)

    # Keep the first record correct and associate
    # the second output with the wrong record.
    inconsistent_records = (
        records[0],
        records[0],
    )

    ciphertext = encrypt_sender_recovery(
        sender.vk_out,
        inconsistent_records,
        outputs,
    )

    modified_envelope = replace(
        envelope,
        recovery_ciphertext=ciphertext,
    )

    decoded = decode_envelope(
        encode_envelope(modified_envelope)
    )

    # Authentication of the recovery batch succeeds,
    # but reconstruction of the second note fails.
    # No partial result may be returned.
    with pytest.raises(SenderRecoveryError):

        recover_sent_notes(
            sender.vk_out,
            decoded.recovery_ciphertext,
            extract_recipient_outputs(decoded),
        )