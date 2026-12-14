import pytest

from dataclasses import replace
from hashlib import sha256

from note_encryption.sender_recovery import (
    RecoveryRecord,
    encode_recovery_records,
    decode_recovery_records,
    batch_binding_digest,
)

from note_encryption.recipient import RecipientOutput

from sbtc.curve import get_curve
from sbtc.safe import BLS12_381_FR_MODULUS

from key_derivation.keys import VkOut

from note_encryption.sender_recovery import (
    derive_recovery_key_material,
    encrypt_sender_recovery,
    decrypt_sender_recovery,
    SenderRecoveryError,
)

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCMSIV,
)

from models.note import Note

from key_derivation.keys import WalletKeys
from key_derivation.address import derive_address

from note_encryption.sender_recovery import (
    RecoveredSentNote,
    create_recovery_record,
    recover_sent_note,
    recover_sent_notes,
)

from note_encryption.recipient import (
    encrypt_recipient_note,
    decrypt_recipient_note,
    _recipient_context,
)

from note_encryption.ecdh import ecdh
from note_encryption.kdf import derive_note_key

from note_encryption.plaintext import (
    encode_note_plaintext,
)

from sbtc.htae import (
    htae_encrypt_blocks,
    htae_decrypt_blocks,
)

CURVE = get_curve("bls12_381")
ORDER = CURVE.order


@pytest.fixture
def record():

    point = CURVE.hash_to_curve(
        b"sbtc/recovery-test",
        bytes(range(11)),
    )

    return RecoveryRecord(
        pk_d=point,
        sk_eph=(17).to_bytes(32, "little"),
    )


@pytest.fixture
def outputs(record):

    return (
        RecipientOutput(
            pk_eph=record.pk_d,
            ct_note=bytes(128),
        ),
        RecipientOutput(
            pk_eph=CURVE.point_mul(
                2, record.pk_d
            ),
            ct_note=b"\x01" * 128,
        ),
    )


# --- Recovery plaintext encoding -------------------------


@pytest.mark.parametrize("count", [1, 2, 5])
def test_recovery_records_roundtrip(
    record,
    count,
):

    records = tuple(
        replace(
            record,
            sk_eph=(i + 1).to_bytes(32, "little"),
        )
        for i in range(count)
    )

    encoded = encode_recovery_records(
        records
    )

    assert len(encoded) == 64 * count

    recovered = decode_recovery_records(
        encoded,
        count,
    )

    assert recovered == records


@pytest.mark.parametrize("length", [0, 63, 65])
def test_recovery_rejects_invalid_plaintext_length(
    length,
):

    with pytest.raises(ValueError):

        decode_recovery_records(
            bytes(length),
            1,
        )


@pytest.mark.parametrize(
    "invalid_scalar",
    [
        bytes(31),
        bytes(32),
        ORDER.to_bytes(32, "little"),
    ],
)
def test_recovery_record_rejects_invalid_scalar(
    record,
    invalid_scalar,
):

    with pytest.raises(ValueError):

        replace(
            record,
            sk_eph=invalid_scalar,
        )


@pytest.mark.parametrize(
    "invalid_point",
    [
        bytes(31),

        # Identity point.
        (1).to_bytes(32, "little"),

        # Order-two point.
        (BLS12_381_FR_MODULUS - 1).to_bytes(
            32, "little"
        ),

        # Noncanonical encoding.
        b"\xff" * 32,
    ],
)
def test_recovery_record_rejects_invalid_point(
    record,
    invalid_point,
):

    with pytest.raises(ValueError):

        replace(
            record,
            pk_d=invalid_point,
        )


# --- Batch-binding digest --------------------------------


def test_batch_digest_matches_specification(
    outputs,
):

    expected = sha256(
        b"sbtc/v1/bls12_381/recovery/batch\x00"
        + b"\x02"
        + outputs[0].pk_eph
        + outputs[1].pk_eph
        + outputs[0].ct_note
        + outputs[1].ct_note
    ).digest()

    actual = batch_binding_digest(outputs)

    assert len(actual) == 32
    assert actual == expected


def test_batch_digest_binds_output_order(outputs):

    assert (
        batch_binding_digest(outputs)
        != batch_binding_digest(outputs[::-1])
    )


def test_batch_digest_binds_output_count(outputs):

    assert (
        batch_binding_digest(outputs)
        != batch_binding_digest(outputs[:1])
    )


def test_batch_digest_binds_ephemeral_key(outputs):

    modified = (
        replace(
            outputs[0],
            pk_eph=CURVE.point_mul(
                3, outputs[0].pk_eph
            ),
        ),
        outputs[1],
    )

    assert (
        batch_binding_digest(outputs)
        != batch_binding_digest(modified)
    )


def test_batch_digest_binds_note_ciphertext(outputs):

    modified = (
        replace(
            outputs[0],
            ct_note=b"\x02" * 128,
        ),
        outputs[1],
    )

    assert (
        batch_binding_digest(outputs)
        != batch_binding_digest(modified)
    )


# --- Empty batch validation ------------------------------


def test_recovery_rejects_empty_records():

    with pytest.raises(ValueError):
        encode_recovery_records(())


def test_batch_digest_rejects_empty_outputs():

    with pytest.raises(ValueError):
        batch_binding_digest(())

# --- Recovery KDF known-answer test ----------------------

def test_recovery_kdf_known_answer():

    vk_out = VkOut(bytes(range(32)))

    digest = bytes(range(32, 64))

    expected_key = bytes.fromhex(
        "1d5f2101825ad73b32bc6f26e6f343a5c"
        "1467dda3ccfaff91d38cf70d6f0735b"
    )

    expected_nonce = bytes.fromhex(
        "6f969dd4bd708332a62ff1bc"
    )

    key, nonce = derive_recovery_key_material(
        vk_out,
        digest,
    )

    assert key == expected_key
    assert nonce == expected_nonce

    assert len(key) == 32
    assert len(nonce) == 12

# --- Recovery KDF validation ----------------------------


@pytest.mark.parametrize(
    "changed_input",
    ["key", "digest"],
)
def test_recovery_kdf_binds_inputs(
    changed_input,
):

    vk_out = VkOut(bytes(range(32)))
    digest = bytes(range(32, 64))

    original = derive_recovery_key_material(
        vk_out,
        digest,
    )

    if changed_input == "key":

        vk_out = VkOut(b"\xff" * 32)

    else:

        digest = b"\xff" * 32

    modified = derive_recovery_key_material(
        vk_out,
        digest,
    )

    assert original[0] != modified[0]
    assert original[1] != modified[1]


@pytest.mark.parametrize(
    "length",
    [0, 31, 33],
)
def test_recovery_kdf_rejects_invalid_digest_length(
    length,
):

    with pytest.raises(ValueError):

        derive_recovery_key_material(
            VkOut(bytes(32)),
            bytes(length),
        )


def test_recovery_kdf_rejects_invalid_digest_type():

    with pytest.raises(TypeError):

        derive_recovery_key_material(
            VkOut(bytes(32)),
            bytearray(32),
        )


def test_recovery_kdf_rejects_invalid_key_type():

    with pytest.raises(TypeError):

        derive_recovery_key_material(
            bytes(32),
            bytes(32),
        )

# --- Batch encryption correctness -----------------------


@pytest.fixture
def vk_out():

    return VkOut(
        bytes(range(32))
    )


@pytest.mark.parametrize(
    "count",
    [1, 2, 5],
)
def test_sender_recovery_roundtrip(
    vk_out,
    record,
    count,
):

    records = tuple(
        replace(
            record,
            sk_eph=(i + 1).to_bytes(
                32, "little"
            ),
        )
        for i in range(count)
    )

    outputs = tuple(
        RecipientOutput(
            pk_eph=CURVE.point_mul(
                i + 1,
                record.pk_d,
            ),
            ct_note=bytes([i]) * 128,
        )
        for i in range(count)
    )

    ciphertext = encrypt_sender_recovery(
        vk_out,
        records,
        outputs,
    )

    assert len(ciphertext) == 64 * count + 16

    recovered = decrypt_sender_recovery(
        vk_out,
        ciphertext,
        outputs,
    )

    assert recovered == records

# --- Authentication tests -------------------------------


def test_sender_recovery_rejects_wrong_key(
    vk_out,
    record,
    outputs,
):

    ciphertext = encrypt_sender_recovery(
        vk_out,
        (record, record),
        outputs,
    )

    wrong_key = VkOut(b"\xff" * 32)

    with pytest.raises(SenderRecoveryError):

        decrypt_sender_recovery(
            wrong_key,
            ciphertext,
            outputs,
        )


@pytest.mark.parametrize(
    "offset",
    [0, -1],
    ids=[
        "ciphertext-tampering",
        "tag-tampering",
    ],
)
def test_sender_recovery_rejects_tampering(
    vk_out,
    record,
    outputs,
    offset,
):

    ciphertext = bytearray(
        encrypt_sender_recovery(
            vk_out,
            (record, record),
            outputs,
        )
    )

    ciphertext[offset] ^= 1

    with pytest.raises(SenderRecoveryError):

        decrypt_sender_recovery(
            vk_out,
            bytes(ciphertext),
            outputs,
        )

# --- Batch context binding -------------------------------


@pytest.mark.parametrize(
    "modification",
    [
        "order",
        "ephemeral-key",
        "note-ciphertext",
    ],
)
def test_sender_recovery_binds_public_outputs(
    vk_out,
    record,
    outputs,
    modification,
):

    ciphertext = encrypt_sender_recovery(
        vk_out,
        (record, record),
        outputs,
    )

    if modification == "order":

        modified = outputs[::-1]

    elif modification == "ephemeral-key":

        modified = (
            replace(
                outputs[0],
                pk_eph=CURVE.point_mul(
                    3,
                    outputs[0].pk_eph,
                ),
            ),
            outputs[1],
        )

    else:

        modified = (
            replace(
                outputs[0],
                ct_note=b"\x03" * 128,
            ),
            outputs[1],
        )

    with pytest.raises(SenderRecoveryError):

        decrypt_sender_recovery(
            vk_out,
            ciphertext,
            modified,
        )

# --- Batch structure validation -------------------------


def test_sender_recovery_rejects_count_mismatch(
    vk_out,
    record,
    outputs,
):

    with pytest.raises(ValueError):

        encrypt_sender_recovery(
            vk_out,
            (record,),
            outputs,
        )


@pytest.mark.parametrize(
    "length",
    [0, 143, 145],
)
def test_sender_recovery_rejects_invalid_length(
    vk_out,
    outputs,
    length,
):

    with pytest.raises(SenderRecoveryError):

        decrypt_sender_recovery(
            vk_out,
            bytes(length),
            outputs,
        )

# --- Authenticated malformed records --------------------


@pytest.mark.parametrize(
    "invalid_component",
    ["point", "scalar"],
)
def test_sender_recovery_rejects_authenticated_invalid_record(
    vk_out,
    record,
    outputs,
    invalid_component,
):

    digest = batch_binding_digest(outputs)

    key, nonce = derive_recovery_key_material(
        vk_out,
        digest,
    )

    if invalid_component == "point":

        # Identity point.
        invalid_record = (
            (1).to_bytes(32, "little")
            + record.sk_eph
        )

    else:

        # Zero scalar.
        invalid_record = (
            record.pk_d
            + bytes(32)
        )

    valid_record = (
        record.pk_d + record.sk_eph
    )

    plaintext = (
        invalid_record
        + valid_record
    )

    cipher = AESGCMSIV(key)

    ciphertext = cipher.encrypt(
        nonce,
        plaintext,
        digest,
    )

    # Authentication succeeds.
    assert cipher.decrypt(
        nonce,
        ciphertext,
        digest,
    ) == plaintext

    # Structural and cryptographic record
    # validation must still fail.
    with pytest.raises(SenderRecoveryError):

        decrypt_sender_recovery(
            vk_out,
            ciphertext,
            outputs,
        )

# --- Real outgoing payment fixtures ---------------------

def make_outgoing_batch(count):

    sender = WalletKeys(
        bytes(range(32)),
        profile="bls12_381",
    )

    wallets = tuple(
        WalletKeys(
            bytes([i + 1]) * 32,
            profile="bls12_381",
        )
        for i in range(count)
    )

    notes = tuple(
        Note(
            v=100_000 * (i + 1),
            d=bytes([i + 1]) * 11,
            rseed=bytes([i + 10]) * 32,
        )
        for i in range(count)
    )

    addresses = tuple(
        derive_address(wallet.vk_in, note.d)
        for wallet, note in zip(
            wallets, notes, strict=True
        )
    )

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

    records = tuple(
        create_recovery_record(
            note,
            address,
        )
        for note, address in zip(
            notes, addresses, strict=True
        )
    )

    ciphertext = encrypt_sender_recovery(
        sender.vk_out,
        records,
        outputs,
    )

    return (
        sender,
        wallets,
        notes,
        addresses,
        records,
        outputs,
        ciphertext,
    )

# --- Complete sender recovery round-trip -----------------


@pytest.mark.parametrize("count", [1, 2, 5])
def test_complete_sender_recovery(count):

    (
        sender,
        wallets,
        notes,
        addresses,
        records,
        outputs,
        ciphertext,
    ) = make_outgoing_batch(count)

    recovered = recover_sent_notes(
        sender.vk_out,
        ciphertext,
        outputs,
    )

    assert len(recovered) == count

    for index in range(count):

        item = recovered[index]

        assert isinstance(
            item,
            RecoveredSentNote,
        )

        assert item.note == notes[index]

        assert item.address == addresses[index]

        assert item.output_index == index

        # Independently recover the same note using
        # the recipient's incoming viewing key.
        incoming_note = decrypt_recipient_note(
            outputs[index],
            wallets[index].vk_in,
            index,
        )

        assert item.note == incoming_note


def test_sender_recovery_rejects_swapped_records():

    (
        sender,
        _,
        _,
        _,
        records,
        outputs,
        _,
    ) = make_outgoing_batch(2)

    # Authenticate a batch containing records in
    # the wrong order.
    ciphertext = encrypt_sender_recovery(
        sender.vk_out,
        records[::-1],
        outputs,
    )

    # Batch authentication succeeds.
    assert decrypt_sender_recovery(
        sender.vk_out,
        ciphertext,
        outputs,
    ) == records[::-1]

    # Note reconstruction must fail.
    with pytest.raises(SenderRecoveryError):

        recover_sent_notes(
            sender.vk_out,
            ciphertext,
            outputs,
        )

def test_complete_recovery_rejects_wrong_wallet():

    (
        sender,
        _,
        _,
        _,
        _,
        outputs,
        ciphertext,
    ) = make_outgoing_batch(2)

    other_wallet = WalletKeys(
        b"\xff" * 32,
        profile="bls12_381",
    )

    with pytest.raises(SenderRecoveryError):

        recover_sent_notes(
            other_wallet.vk_out,
            ciphertext,
            outputs,
        )

def test_recover_sent_note_rejects_wrong_scalar():

    (
        _,
        _,
        _,
        _,
        records,
        outputs,
        _,
    ) = make_outgoing_batch(1)

    record = records[0]

    scalar = int.from_bytes(
        record.sk_eph,
        "little",
    )

    modified_scalar = (2 * scalar) % ORDER

    modified_record = replace(
        record,
        sk_eph=modified_scalar.to_bytes(
            32, "little"
        ),
    )

    with pytest.raises(SenderRecoveryError):

        recover_sent_note(
            modified_record,
            outputs[0],
            0,
        )

def test_recovery_rejects_compensated_record():

    (
        _,
        _,
        _,
        _,
        records,
        outputs,
        _,
    ) = make_outgoing_batch(1)

    record = records[0]

    scalar = int.from_bytes(
        record.sk_eph,
        "little",
    )

    modified_scalar = (
        2 * scalar
    ) % ORDER

    inverse_two = pow(
        2, -1, ORDER
    )

    modified_point = CURVE.point_mul(
        inverse_two,
        record.pk_d,
    )

    modified_record = RecoveryRecord(
        pk_d=modified_point,
        sk_eph=modified_scalar.to_bytes(
            32, "little"
        ),
    )

    original_shared = ecdh(
        record.sk_eph,
        record.pk_d,
    )

    modified_shared = ecdh(
        modified_record.sk_eph,
        modified_record.pk_d,
    )

    # Both records produce the same shared secret.
    assert original_shared == modified_shared

    assert modified_record != record

    # Post-decryption scalar consistency must reject
    # the modified recovery record.
    with pytest.raises(SenderRecoveryError):

        recover_sent_note(
            modified_record,
            outputs[0],
            0,
        )

@pytest.mark.parametrize(
    "changes",
    [
        {"rseed": b"\xff" * 32},
        {"d": b"\xff" * 11},
    ],
    ids=[
        "inconsistent-rseed",
        "inconsistent-diversifier",
    ],
)
def test_sender_rejects_authenticated_inconsistent_note(
    changes,
):

    (
        _,
        _,
        notes,
        _,
        records,
        outputs,
        _,
    ) = make_outgoing_batch(1)

    record = records[0]
    output = outputs[0]

    shared = ecdh(
        record.sk_eph,
        record.pk_d,
    )

    key = derive_note_key(
        shared,
        output.pk_eph,
    )

    nonce, ad = _recipient_context(
        output.pk_eph,
        0,
    )

    malformed_note = replace(
        notes[0],
        **changes,
    )

    plaintext = encode_note_plaintext(
        malformed_note
    )

    ciphertext = htae_encrypt_blocks(
        key,
        nonce,
        ad,
        plaintext,
    )

    # Both HtAE tags are valid.
    assert htae_decrypt_blocks(
        key,
        nonce,
        ad,
        ciphertext,
    ) == plaintext

    modified_output = replace(
        output,
        ct_note=ciphertext,
    )

    # Protocol consistency still fails.
    with pytest.raises(SenderRecoveryError):

        recover_sent_note(
            record,
            modified_output,
            0,
        )

def test_create_recovery_record_rejects_wrong_diversifier():

    (
        _,
        _,
        notes,
        addresses,
        _,
        _,
        _,
    ) = make_outgoing_batch(1)

    modified_note = replace(
        notes[0],
        d=b"\xff" * 11,
    )

    with pytest.raises(ValueError):

        create_recovery_record(
            modified_note,
            addresses[0],
        )


def test_recover_sent_note_rejects_invalid_record_type(
    outputs,
):

    with pytest.raises(TypeError):

        recover_sent_note(
            None,
            outputs[0],
            0,
        )


def test_recover_sent_note_rejects_invalid_output_type(
    record,
):

    with pytest.raises(TypeError):

        recover_sent_note(
            record,
            None,
            0,
        )