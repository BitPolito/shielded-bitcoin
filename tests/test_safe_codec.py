"""Pure-Python tests, runnable even before maturin compiles the Rust extension."""

import pytest
from sbtc.safe import pack_note_51, unpack_note_51, safe_encrypt_blocks, safe_decrypt_blocks


def test_51_byte_roundtrip_and_edge_values():
    for pt in [bytes(51), bytes(range(51)), b'\xff' * 51, b'\x00'*50 + b'\x01']:
        m0,m1 = pack_note_51(pt)
        assert len(m0) == len(m1) == 32
        assert m0[31] == 0
        assert m1[20:] == bytes(12)
        assert unpack_note_51(m0,m1) == pt


def test_rejects_noncanonical_padding():
    m0,m1 = pack_note_51(bytes(range(51)))
    with pytest.raises(ValueError):
        unpack_note_51(m0[:31] + b'\x01',m1)
    with pytest.raises(ValueError):
        unpack_note_51(m0,m1[:20] + b'\x01'+m1[21:])


def test_rejects_wrong_plaintext_width():
    with pytest.raises(ValueError):
        pack_note_51(b'\x00'*50)
    with pytest.raises(ValueError):
        pack_note_51(b'\x00'*52)


def test_safe_rust_roundtrip_if_extension_installed():
    pytest.importorskip('sbtc._core')
    from sbtc._core import safe_encrypt_field_blocks
    key=(bytes([17])+bytes(31), bytes([29])+bytes(31))
    nonce=bytes([7])+bytes(31)
    pt=bytes(range(51))
    ct=safe_encrypt_blocks(key, nonce, pt)
    assert len(ct)==96
    assert safe_decrypt_blocks(key,nonce,ct)==pt

    bad=bytearray(ct)
    bad[64] ^= 0x01
    with pytest.raises(ValueError):
        safe_decrypt_blocks(key,nonce,bytes(bad))
