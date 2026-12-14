//! Experimental Hash-then-AE construction for Shielded Bitcoin.
//!
//! Reference: Chen and Karadzic, EUROCRYPT 2025, Section 3.1.
//!
//! HtAE derives two SAFE key elements and one commitment tag
//! from a root key, nonce and four associated-data elements.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, Field, PrimeField};

use dusk_safe::{Call, Error, Sponge};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::safe::{
    ArkPoseidonSafe,
    encrypt_two_blocks,
    decrypt_two_blocks,
    decode_field,
    encode_field,
    FIELD_BYTES,
};


// --- Protocol parameters ----------------------------------

pub const DOMAIN_HTAE_V1: u64 =
    0x5342_5443_0000_0020;

pub const HTAE_AD_FIELDS: usize = 4;
pub const HTAE_AD_BYTES: usize =
    HTAE_AD_FIELDS * FIELD_BYTES;
pub const HTAE_INPUT_FIELDS: usize = 6;
pub const HTAE_OUTPUT_FIELDS: usize = 3;

pub const HTAE_CIPHERTEXT_FIELDS: usize = 4;


// --- HtAE key schedule ------------------------------------

pub(crate) fn derive_htae_material(
    key: &Fr,
    nonce: &Fr,
    ad: &[Fr; HTAE_AD_FIELDS],
) -> Result<Zeroizing<[Fr; HTAE_OUTPUT_FIELDS]>, Error> {

    // HtAE input:
    // key || nonce || profile_id || pk_eph.x
    //     || pk_eph.y || output_index

    let mut inputs = Zeroizing::new(
        [Fr::ZERO; HTAE_INPUT_FIELDS]
    );

    inputs[0] = *key;
    inputs[1] = *nonce;

    inputs[2..].copy_from_slice(ad);

    let io_pattern = [
        Call::Absorb(HTAE_INPUT_FIELDS),
        Call::Squeeze(HTAE_OUTPUT_FIELDS),
    ];

    let mut sponge = Sponge::start(
        ArkPoseidonSafe::default(),
        io_pattern.to_vec(),
        DOMAIN_HTAE_V1,
    )?;

    sponge.absorb(
        HTAE_INPUT_FIELDS,
        &inputs[..],
    )?;

    sponge.squeeze(HTAE_OUTPUT_FIELDS)?;

    let output = Zeroizing::new(
        sponge.finish()?
    );

    if output.len() != HTAE_OUTPUT_FIELDS {
        return Err(Error::InvalidIOPattern);
    }

    // Output: Ke0 || Ke1 || Tc
    Ok(Zeroizing::new([
        output[0],
        output[1],
        output[2],
    ]))
}


// --- Commitment verification ------------------------------

fn commitment_matches(
    expected: &Fr,
    received: &Fr,
) -> bool {

    let a = Zeroizing::new(
        expected.into_bigint().to_bytes_le()
    );

    let b = Zeroizing::new(
        received.into_bigint().to_bytes_le()
    );

    bool::from(
        a.as_slice().ct_eq(b.as_slice())
    )
}


// --- HtAE encryption -------------------------------------

pub(crate) fn encrypt_htae(
    key: &Fr,
    nonce: &Fr,
    ad: &[Fr; HTAE_AD_FIELDS],
    plaintext: &[Fr; 2],
) -> Result<[Fr; HTAE_CIPHERTEXT_FIELDS], Error> {

    let material = derive_htae_material(
        key,
        nonce,
        ad,
    )?;

    let encryption_key = Zeroizing::new([
        material[0],
        material[1],
    ]);

    let commitment_tag = material[2];

    let ciphertext = encrypt_two_blocks(
        &encryption_key,
        nonce,
        plaintext,
    )?;

    // c0 || c1 || Ta || Tc
    Ok([
        ciphertext[0],
        ciphertext[1],
        ciphertext[2],
        commitment_tag,
    ])
}


// --- HtAE decryption -------------------------------------

pub(crate) fn decrypt_htae(
    key: &Fr,
    nonce: &Fr,
    ad: &[Fr; HTAE_AD_FIELDS],
    ciphertext: &[Fr; HTAE_CIPHERTEXT_FIELDS],
) -> Result<[Fr; 2], Error> {

    let material = derive_htae_material(
        key,
        nonce,
        ad,
    )?;

    // Verify Tc before invoking SAFE decryption.

    if !commitment_matches(
        &material[2],
        &ciphertext[3],
    ) {
        return Err(Error::DecryptionFailed);
    }

    let encryption_key = Zeroizing::new([
        material[0],
        material[1],
    ]);

    let safe_ciphertext = [
        ciphertext[0],
        ciphertext[1],
        ciphertext[2],
    ];

    // SAFE independently verifies Ta.

    decrypt_two_blocks(
        &encryption_key,
        nonce,
        &safe_ciphertext,
    )
}

// --- Associated data decoding ----------------------------

fn decode_associated_data(
    raw: &[u8],
) -> PyResult<[Fr; HTAE_AD_FIELDS]> {

    if raw.len() != HTAE_AD_BYTES {
        return Err(PyValueError::new_err(
            "HtAE associated data must be exactly 128 bytes"
        ));
    }

    let mut ad = [Fr::ZERO; HTAE_AD_FIELDS];

    for (index, chunk) in
        raw.chunks_exact(FIELD_BYTES).enumerate()
    {
        let label = format!("ad[{index}]");

        ad[index] = decode_field(
            chunk,
            &label,
        )?;
    }

    Ok(ad)
}

// --- Python encryption binding ---------------------------

#[pyfunction]
pub fn htae_encrypt_field_blocks<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    block0: &[u8],
    block1: &[u8],
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {

    // Decode and protect the root key.
    let key = Zeroizing::new(
        decode_field(key, "key")?
    );

    let nonce = decode_field(nonce, "nonce")?;

    let ad = decode_associated_data(
        associated_data
    )?;

    // Decode plaintext using automatic zeroization.
    let mut plaintext = Zeroizing::new(
        [Fr::ZERO; 2]
    );

    plaintext[0] = decode_field(
        block0, "block0"
    )?;

    plaintext[1] = decode_field(
        block1, "block1"
    )?;

    let ciphertext = encrypt_htae(
        &key,
        &nonce,
        &ad,
        &plaintext,
    ).map_err(|_| {
        PyValueError::new_err(
            "HtAE encryption failed"
        )
    })?;

    // Return c0 || c1 || Ta || Tc as four Python bytes objects.
    Ok((
        encode_field(py, &ciphertext[0])?,
        encode_field(py, &ciphertext[1])?,
        encode_field(py, &ciphertext[2])?,
        encode_field(py, &ciphertext[3])?,
    ))
}

// --- Python decryption binding ---------------------------

#[pyfunction]
pub fn htae_decrypt_field_blocks<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    block0: &[u8],
    block1: &[u8],
    authentication_tag: &[u8],
    commitment_tag: &[u8],
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {

    let key = Zeroizing::new(
        decode_field(key, "key")?
    );

    let nonce = decode_field(nonce, "nonce")?;

    let ad = decode_associated_data(
        associated_data
    )?;

    let ciphertext = [
        decode_field(block0, "c0")?,
        decode_field(block1, "c1")?,
        decode_field(
            authentication_tag, "Ta"
        )?,
        decode_field(
            commitment_tag, "Tc"
        )?,
    ];

    let plaintext = Zeroizing::new(
        decrypt_htae(
            &key,
            &nonce,
            &ad,
            &ciphertext,
        ).map_err(|_| {
            PyValueError::new_err(
                "HtAE authentication failed"
            )
        })?
    );

    Ok((
        encode_field(py, &plaintext[0])?,
        encode_field(py, &plaintext[1])?,
    ))
}

// --- Python module registration ---------------------------

pub fn register(
    m: &Bound<'_, PyModule>,
) -> PyResult<()> {

    m.add_function(
        wrap_pyfunction!(
            htae_encrypt_field_blocks, m
        )?
    )?;

    m.add_function(
        wrap_pyfunction!(
            htae_decrypt_field_blocks, m
        )?
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    fn test_key() -> Fr {
        Fr::from(17u64)
    }

    fn test_nonce() -> Fr {
        Fr::from(7u64)
    }

    fn test_ad() -> [Fr; HTAE_AD_FIELDS] {
        [
            Fr::from(1u64),
            Fr::from(89u64),
            Fr::from(233u64),
            Fr::from(0u64),
        ]
    }

    fn test_plaintext() -> [Fr; 2] {
        [
            Fr::from(101u64),
            Fr::from(203u64),
        ]
    }


    #[test]
    fn htae_key_schedule_is_deterministic() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();

        let first = derive_htae_material(
            &key, &nonce, &ad,
        ).unwrap();

        let second = derive_htae_material(
            &key, &nonce, &ad,
        ).unwrap();

        assert_eq!(&first[..], &second[..]);
    }


    #[test]
    fn htae_roundtrip() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();
        let plaintext = test_plaintext();

        let ciphertext = encrypt_htae(
            &key,
            &nonce,
            &ad,
            &plaintext,
        ).unwrap();

        assert_eq!(ciphertext.len(), 4);

        let recovered = decrypt_htae(
            &key,
            &nonce,
            &ad,
            &ciphertext,
        ).unwrap();

        assert_eq!(recovered, plaintext);
    }


    #[test]
    fn htae_rejects_wrong_key() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();

        let ciphertext = encrypt_htae(
            &key,
            &nonce,
            &ad,
            &test_plaintext(),
        ).unwrap();

        let wrong_key = key + Fr::ONE;

        assert!(
            decrypt_htae(
                &wrong_key,
                &nonce,
                &ad,
                &ciphertext,
            ).is_err()
        );
    }


    #[test]
    fn htae_rejects_wrong_nonce() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();

        let ciphertext = encrypt_htae(
            &key,
            &nonce,
            &ad,
            &test_plaintext(),
        ).unwrap();

        let wrong_nonce = nonce + Fr::ONE;

        assert!(
            decrypt_htae(
                &key,
                &wrong_nonce,
                &ad,
                &ciphertext,
            ).is_err()
        );
    }


    #[test]
    fn htae_rejects_modified_associated_data() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();

        let ciphertext = encrypt_htae(
            &key,
            &nonce,
            &ad,
            &test_plaintext(),
        ).unwrap();

        // Modify each AD component individually.

        for index in 0..HTAE_AD_FIELDS {

            let mut modified_ad = ad;

            modified_ad[index] += Fr::ONE;

            assert!(
                decrypt_htae(
                    &key,
                    &nonce,
                    &modified_ad,
                    &ciphertext,
                ).is_err(),
                "Modified AD field {} was accepted",
                index
            );
        }
    }


    #[test]
    fn htae_rejects_modified_ciphertext() {

        let key = test_key();
        let nonce = test_nonce();
        let ad = test_ad();

        let ciphertext = encrypt_htae(
            &key,
            &nonce,
            &ad,
            &test_plaintext(),
        ).unwrap();

        // Modify c0, c1, Ta and Tc individually.

        for index in 0..HTAE_CIPHERTEXT_FIELDS {

            let mut modified = ciphertext;

            modified[index] += Fr::ONE;

            assert!(
                decrypt_htae(
                    &key,
                    &nonce,
                    &ad,
                    &modified,
                ).is_err(),
                "Modified ciphertext field {} was accepted",
                index
            );
        }
    }
}