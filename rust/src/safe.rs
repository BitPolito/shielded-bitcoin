//! Shielded Bitcoin: SAFE authenticated-encryption core (experimental).
//!
//! This module adapts Dusk SAFE 0.4.x to the project's existing arkworks
//! Poseidon permutation over BLS12-381 Fr (width=3, rate=2, capacity=1,
//! 8 full / 57 partial rounds, alpha=5).
//!
//! IMPORTANT SECURITY BOUNDARY:
//! * These functions implement the *underlying SAFE AE*, NOT HtAE.
//! * `key_material` must be derived by the eventual HtAE transform, and
//!   nonce reuse under the same key must be prevented by the caller.
//! * Public-key encryption, ECDH, recipient key privacy, HtAE commitment,
//!   and the Groth16 circuit are NOT implemented in this file.
//! * Cryptographic production use requires native/circuit equivalence vectors,
//!   a reviewed derivation schedule, and integration tests.
//!
//! No existing protocol files are modified by this standalone deliverable.

use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::poseidon::{PoseidonConfig, PoseidonSponge};
use ark_crypto_primitives::sponge::CryptographicSponge;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use dusk_safe::{Encryption, Safe};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::poseidon::default_poseidon_config;

pub const SAFE_WIDTH: usize = 3;
pub const SAFE_RATE: usize = 2;
pub const SAFE_CAPACITY: usize = 1;
pub const SAFE_BLOCKS: usize = 2;
pub const FIELD_BYTES: usize = 32;

// Distinct experimental domain IDs. Freeze them only after approval of the
// complete cryptographic suite and circuit-level implementation.
pub const DOMAIN_SAFE_NOTE_AE_V1: u64 = 0x5342_5443_0000_0001;
pub const DOMAIN_SAFE_TAG_HASH_V1: u64 = 0x5342_5443_0000_0010;
pub const DOMAIN_SAFE_NONCE_V1: u64 = 0x5342_5443_0000_0011;
pub const PROFILE_JUBJUB_BLS_V1: u64 = 1;

/// Adapter implementing the Dusk SAFE permutation interface using the exact
/// arkworks PoseidonConfig already used by the rest of BitPolito.
///
/// Dusk uses capacity in state[0], followed by rate in state[1..3].
/// This is distinct from merely calling PoseidonSponge::hash(inputs).
pub struct ArkPoseidonSafe {
    config: PoseidonConfig<Fr>,
}

impl Default for ArkPoseidonSafe {
    fn default() -> Self {
        Self {
            config: default_poseidon_config::<Fr>(),
        }
    }
}

impl ArkPoseidonSafe {
    /// A single Poseidon permutation. arkworks has a private `permute` method;
    /// we reproduce its full/partial-round sequence for the SAFE adapter.
    fn apply_permutation(&self, state: &mut [Fr; SAFE_WIDTH]) {
        let half = self.config.full_rounds / 2;
        let rounds = self.config.full_rounds + self.config.partial_rounds;
        debug_assert_eq!(self.config.rate, SAFE_RATE);
        debug_assert_eq!(self.config.capacity, SAFE_CAPACITY);

        for round in 0..rounds {
            for (i, element) in state.iter_mut().enumerate() {
                *element += self.config.ark[round][i];
            }

            let full = round < half || round >= half + self.config.partial_rounds;
            if full {
                for element in state.iter_mut() {
                    *element = element.pow([self.config.alpha]);
                }
            } else {
                state[0] = state[0].pow([self.config.alpha]);
            }

            let mut mixed = [Fr::ZERO; SAFE_WIDTH];
            for (i, target) in mixed.iter_mut().enumerate() {
                for (j, element) in state.iter().enumerate() {
                    *target += self.config.mds[i][j] * element;
                }
            }
            *state = mixed;
        }
    }

    /// Deterministic SAFE domain+IO-pattern tag encoded injectively.
    /// This tag is PUBLIC; it is not the AE authentication tag.
    ///
    /// Encode = [personalization, byte_length, 31-byte little-endian chunks].
    /// The length prefix avoids the trailing-zero ambiguity of raw packing.
    fn hash_pattern_tag(&self, input: &[u8]) -> Fr {
        let mut sponge = PoseidonSponge::<Fr>::new(&self.config);
        sponge.absorb(&Fr::from(DOMAIN_SAFE_TAG_HASH_V1));
        sponge.absorb(&Fr::from(input.len() as u64));
        for chunk in input.chunks(31) {
            sponge.absorb(&Fr::from_le_bytes_mod_order(chunk));
        }
        sponge.squeeze_field_elements::<Fr>(1)[0]
    }
}

impl Safe<Fr, SAFE_WIDTH> for ArkPoseidonSafe {
    fn permute(&mut self, state: &mut [Fr; SAFE_WIDTH]) {
        self.apply_permutation(state);
    }

    fn tag(&mut self, input: &[u8]) -> Fr {
        self.hash_pattern_tag(input)
    }

    fn add(&mut self, left: &Fr, right: &Fr) -> Fr {
        *left + *right
    }
}

impl Encryption<Fr, SAFE_WIDTH> for ArkPoseidonSafe {
    fn subtract(&mut self, minuend: &Fr, subtrahend: &Fr) -> Fr {
        *minuend - *subtrahend
    }

    fn is_equal(&mut self, left: &Fr, right: &Fr) -> bool {
        // Compare fixed-width canonical encodings with a constant-time
        // byte comparison, rather than relying on field PartialEq.
        let mut a = left.into_bigint().to_bytes_le();
        let mut b = right.into_bigint().to_bytes_le();
        let result = bool::from(a.as_slice().ct_eq(b.as_slice()));
        a.zeroize();
        b.zeroize();
        result
    }
}

/// Encrypt *exactly* two field elements. Returns (c0, c1, authentication_tag).
///
/// `key_material` is two Fr elements derived upstream by HtAE. Do not feed
/// a raw ECDH point to this function without the HtAE key schedule.
pub fn encrypt_two_blocks(
    key_material: &[Fr; 2],
    nonce: &Fr,
    plaintext: &[Fr; 2],
) -> Result<[Fr; 3], dusk_safe::Error> {
    let mut result = dusk_safe::encrypt(
        ArkPoseidonSafe::default(),
        DOMAIN_SAFE_NOTE_AE_V1,
        plaintext,
        key_material,
        nonce,
    )?;
    if result.len() != 3 {
        result.zeroize();
        return Err(dusk_safe::Error::EncryptionFailed);
    }
    let fixed = [result[0], result[1], result[2]];
    result.zeroize();
    Ok(fixed)
}

/// Authenticate and decrypt exactly two field elements. Rejects any bad tag.
pub fn decrypt_two_blocks(
    key_material: &[Fr; 2],
    nonce: &Fr,
    ciphertext: &[Fr; 3],
) -> Result<[Fr; 2], dusk_safe::Error> {
    let mut result = dusk_safe::decrypt(
        ArkPoseidonSafe::default(),
        DOMAIN_SAFE_NOTE_AE_V1,
        ciphertext,
        key_material,
        nonce,
    )?;
    if result.len() != 2 {
        result.zeroize();
        return Err(dusk_safe::Error::DecryptionFailed);
    }
    let fixed = [result[0], result[1]];
    result.zeroize();
    Ok(fixed)
}

/// Deterministic, public, domain-separated nonce proposed for the first
/// Jubjub/BLS12-381 profile. The (x,y) coordinates must come from a validated
/// non-identity prime-subgroup public ephemeral point. `output_index` is the
/// canonical position within the envelope's output vector.
///
/// Identical `(P, index)` produces identical nonces. Uniqueness under one
/// symmetric key is a *separate* protocol obligation, not established here.
pub fn derive_public_nonce(
    pk_eph_x: &Fr,
    pk_eph_y: &Fr,
    output_index: u32,
) -> Fr {
    let cfg = default_poseidon_config::<Fr>();
    let mut sponge = PoseidonSponge::<Fr>::new(&cfg);
    let elements = [
        Fr::from(DOMAIN_SAFE_NONCE_V1),
        Fr::from(PROFILE_JUBJUB_BLS_V1),
        *pk_eph_x,
        *pk_eph_y,
        Fr::from(output_index),
    ];
    sponge.absorb(&elements.as_slice());
    sponge.squeeze_field_elements::<Fr>(1)[0]
}

pub(crate) fn decode_field(raw: &[u8], label: &str) -> PyResult<Fr> {
    if raw.len() != FIELD_BYTES {
        return Err(PyValueError::new_err(format!(
            "{label}: expected exactly {FIELD_BYTES} canonical bytes"
        )));
    }
    Fr::deserialize_compressed(raw)
        .map_err(|_| PyValueError::new_err(format!("{label}: invalid field encoding")))
}

pub(crate) fn encode_field<'py>(
    py: Python<'py>,
    value: &Fr,
) -> PyResult<Bound<'py, PyBytes>> {
    let mut bytes = Zeroizing::new(
        Vec::with_capacity(FIELD_BYTES)
    );

    value.serialize_compressed(&mut *bytes)
        .map_err(|_| {
            PyValueError::new_err(
                "field serialization failed"
            )
        })?;

    Ok(PyBytes::new(py, bytes.as_slice()))
}

/// Low-level *SAFE-only* Python entry point. Returns (c0, c1, tag).
/// This is NOT a recipient note encryption function and NOT HtAE.
#[pyfunction]
pub fn safe_encrypt_field_blocks<'py>(
    py: Python<'py>,
    key0: &[u8],
    key1: &[u8],
    nonce: &[u8],
    block0: &[u8],
    block1: &[u8],
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {
    let mut key = Zeroizing::new([Fr::ZERO; SAFE_BLOCKS]);

    key[0] = decode_field(key0, "key0")?;
    key[1] = decode_field(key1, "key1")?;

    let mut msg = Zeroizing::new([Fr::ZERO; SAFE_BLOCKS]);

    msg[0] = decode_field(block0, "block0")?;
    msg[1] = decode_field(block1, "block1")?;

    let nonce = decode_field(nonce, "nonce")?;

    let answer = encrypt_two_blocks(&key, &nonce, &msg)
        .map_err(|_| {
            PyValueError::new_err("SAFE encryption failed")
        })?;

    Ok((
        encode_field(py, &answer[0])?,
        encode_field(py, &answer[1])?,
        encode_field(py, &answer[2])?,
    ))
}
#[pyfunction]
pub fn safe_decrypt_field_blocks<'py>(
    py: Python<'py>,
    key0: &[u8],
    key1: &[u8],
    nonce: &[u8],
    block0: &[u8],
    block1: &[u8],
    authentication_tag: &[u8],
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {
    let mut key = Zeroizing::new([Fr::ZERO; SAFE_BLOCKS]);

    key[0] = decode_field(key0, "key0")?;
    key[1] = decode_field(key1, "key1")?;

    let nonce = decode_field(nonce, "nonce")?;

    let ct = [
        decode_field(block0, "block0")?,
        decode_field(block1, "block1")?,
        decode_field(authentication_tag, "authentication_tag")?,
    ];

    let answer = Zeroizing::new(
        decrypt_two_blocks(&key, &nonce, &ct)
            .map_err(|_| {
                PyValueError::new_err(
                    "SAFE authentication failed"
                )
            })?,
    );

    Ok((
        encode_field(py, &answer[0])?,
        encode_field(py, &answer[1])?,
    ))
}

#[pyfunction]
pub fn safe_nonce_from_public<'py>(
    py: Python<'py>,
    pk_eph_x: &[u8], pk_eph_y: &[u8], output_index: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let x = decode_field(pk_eph_x, "pk_eph_x")?;
    let y = decode_field(pk_eph_y, "pk_eph_y")?;
    encode_field(py, &derive_public_nonce(&x, &y, output_index))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(safe_encrypt_field_blocks, m)?)?;
    m.add_function(wrap_pyfunction!(safe_decrypt_field_blocks, m)?)?;
    m.add_function(wrap_pyfunction!(safe_nonce_from_public, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dusk_safe::Safe;

    #[test]
    fn poseidon_permutation_matches_arkworks_sponge_for_arbitrary_states() {
        let cfg = default_poseidon_config::<Fr>();
        let mut adapter = ArkPoseidonSafe::default();
        let states = [
            [Fr::ZERO, Fr::ZERO, Fr::ZERO],
            [Fr::from(7u64), Fr::from(11u64), Fr::from(13u64)],
            [Fr::from(1001u64), Fr::from(2027u64), Fr::from(65537u64)],
        ];
        for state in states {
            let mut ours = state;
            adapter.permute(&mut ours);

            let mut original = PoseidonSponge::<Fr>::new(&cfg);
            original.state = state.to_vec();
            let _ = original.squeeze_field_elements::<Fr>(1);
            assert_eq!(ours.to_vec(), original.state);
        }
    }

    #[test]
    fn safe_ae_two_element_roundtrip() {
        let key = [Fr::from(18u64), Fr::from(19u64)];
        let nonce = Fr::from(23u64);
        let msg = [Fr::from(101u64), Fr::from(203u64)];
        let ct = encrypt_two_blocks(&key, &nonce, &msg).unwrap();
        assert_eq!(decrypt_two_blocks(&key, &nonce, &ct).unwrap(), msg);
    }

    #[test]
    fn rejects_tampered_tag_ciphertext_and_wrong_key() {
        let key = [Fr::from(1u64), Fr::from(2u64)];
        let msg = [Fr::from(3u64), Fr::from(4u64)];
        let nonce = Fr::from(5u64);
        let ct = encrypt_two_blocks(&key, &nonce, &msg).unwrap();

        let mut corrupt_tag = ct;
        corrupt_tag[2] += Fr::ONE;
        assert!(decrypt_two_blocks(&key, &nonce, &corrupt_tag).is_err());

        let mut corrupt_cipher = ct;
        corrupt_cipher[0] += Fr::ONE;
        assert!(decrypt_two_blocks(&key, &nonce, &corrupt_cipher).is_err());

        let other_key = [Fr::from(1u64), Fr::from(6u64)];
        assert!(decrypt_two_blocks(&other_key, &nonce, &ct).is_err());
    }

    #[test]
    fn public_nonce_deterministic_and_context_separated() {
        let x = Fr::from(89u64);
        let y = Fr::from(233u64);
        let n0 = derive_public_nonce(&x, &y, 0);
        let n0_again = derive_public_nonce(&x, &y, 0);
        let n1 = derive_public_nonce(&x, &y, 1);
        assert_eq!(n0, n0_again);
        assert_ne!(n0, n1);
        assert_ne!(n0, derive_public_nonce(&y, &x, 0));
    }

    #[test]
    fn io_pattern_tag_includes_input_length() {
        let adapter = ArkPoseidonSafe::default();
        let a = adapter.hash_pattern_tag(&[0x01]);
        let b = adapter.hash_pattern_tag(&[0x01, 0x00]);
        assert_ne!(a, b);
    }
}
