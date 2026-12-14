//! Shielded Bitcoin recipient note KDF.
//!
//! Experimental Jubjub/BLS12-381 profile.
//!
//! Derives one canonical BLS12-381 Fr root key
//! from an ECDH shared point and an ephemeral
//! public point.
//
//! This module does not perform ECDH or encryption.

use std::sync::OnceLock;

use ark_bls12_381::Fr;
use ark_ed_on_bls12_381::{
    EdwardsAffine,
    EdwardsConfig,
};

use dusk_safe::{Call, Sponge};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::edwards::GenericEdwards;

use crate::safe::{
    ArkPoseidonSafe,
    encode_field,
    PROFILE_JUBJUB_BLS_V1,
};


// --- Protocol parameters ---------------------------------

pub const DOMAIN_NOTE_KDF_V1: u64 =
    0x5342_5443_0000_0040;

const NOTE_KDF_INPUT_FIELDS: usize = 5;
const NOTE_KDF_OUTPUT_FIELDS: usize = 1;

// --- Existing Jubjub backend -----------------------------

static KDF_CURVE: OnceLock<
    GenericEdwards<EdwardsConfig>
> = OnceLock::new();


fn jubjub_curve(
) -> &'static GenericEdwards<EdwardsConfig> {

    KDF_CURVE.get_or_init(
        GenericEdwards::<EdwardsConfig>::new
    )
}

// --- Canonical point decoding ----------------------------

fn decode_canonical_point(
    raw: &[u8],
) -> Result<EdwardsAffine, &'static str> {

    let curve = jubjub_curve();

    let point = curve.decode_point(raw)
        .map_err(|_| {
            "Invalid Jubjub point"
        })?;

    let encoded = Zeroizing::new(
        curve.encode_point(&point)
            .map_err(|_| {
                "Point encoding failed"
            })?
    );

    if !bool::from(
        encoded.as_slice().ct_eq(raw)
    ) {
        return Err(
            "Noncanonical Jubjub point"
        );
    }

    Ok(point)
}

// --- Recipient note key derivation -----------------------

pub(crate) fn derive_note_key(
    shared_secret: &[u8],
    pk_eph: &[u8],
) -> Result<Fr, &'static str> {

    // Decode and validate both points.
    let shared = decode_canonical_point(
        shared_secret
    )?;

    let ephemeral = decode_canonical_point(
        pk_eph
    )?;

    // KDF input:
    // profile_id || S.x || S.y || P.x || P.y
    let inputs = Zeroizing::new([
        Fr::from(PROFILE_JUBJUB_BLS_V1),

        shared.x,
        shared.y,

        ephemeral.x,
        ephemeral.y,
    ]);

    let io_pattern = [
        Call::Absorb(NOTE_KDF_INPUT_FIELDS),
        Call::Squeeze(NOTE_KDF_OUTPUT_FIELDS),
    ];

    let mut sponge = Sponge::start(
        ArkPoseidonSafe::default(),
        io_pattern.to_vec(),
        DOMAIN_NOTE_KDF_V1,
    ).map_err(|_| {
        "Note KDF initialization failed"
    })?;

    sponge.absorb(
        NOTE_KDF_INPUT_FIELDS,
        &inputs[..],
    ).map_err(|_| {
        "Note KDF absorption failed"
    })?;

    sponge.squeeze(
        NOTE_KDF_OUTPUT_FIELDS,
    ).map_err(|_| {
        "Note KDF squeeze failed"
    })?;

    let output = Zeroizing::new(
        sponge.finish().map_err(|_| {
            "Note KDF finalization failed"
        })?
    );

    if output.len() != NOTE_KDF_OUTPUT_FIELDS {
        return Err(
            "Unexpected Note KDF output length"
        );
    }

    Ok(output[0])
}

// --- Python binding --------------------------------------

#[pyfunction]
pub fn derive_note_key_bytes<'py>(
    py: Python<'py>,
    shared_secret: &[u8],
    pk_eph: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {

    let key = Zeroizing::new(
        derive_note_key(
            shared_secret,
            pk_eph,
        ).map_err(|_| {
            PyValueError::new_err(
                "Note key derivation failed"
            )
        })?
    );

    encode_field(py, &key)
}


// --- Python module registration --------------------------

pub fn register(
    m: &Bound<'_, PyModule>,
) -> PyResult<()> {

    m.add_function(
        wrap_pyfunction!(
            derive_note_key_bytes, m
        )?
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;


    fn test_point(index: u8) -> [u8; 32] {

        let (point, _) = jubjub_curve()
            .hash_to_curve(
                b"sbtc/note-kdf-test",
                &[index],
            )
            .unwrap();

        point
    }


    #[test]
    fn note_kdf_is_deterministic() {

        let shared = test_point(1);
        let pk_eph = test_point(2);

        let key1 = derive_note_key(
            &shared,
            &pk_eph,
        ).unwrap();

        let key2 = derive_note_key(
            &shared,
            &pk_eph,
        ).unwrap();

        assert_eq!(key1, key2);
    }


    #[test]
    fn note_kdf_binds_shared_secret() {

        let shared1 = test_point(1);
        let shared2 = test_point(3);

        let pk_eph = test_point(2);

        let key1 = derive_note_key(
            &shared1,
            &pk_eph,
        ).unwrap();

        let key2 = derive_note_key(
            &shared2,
            &pk_eph,
        ).unwrap();

        assert_ne!(key1, key2);
    }


    #[test]
    fn note_kdf_binds_ephemeral_public_key() {

        let shared = test_point(1);

        let pk_eph1 = test_point(2);
        let pk_eph2 = test_point(3);

        let key1 = derive_note_key(
            &shared,
            &pk_eph1,
        ).unwrap();

        let key2 = derive_note_key(
            &shared,
            &pk_eph2,
        ).unwrap();

        assert_ne!(key1, key2);
    }


    #[test]
    fn note_kdf_rejects_invalid_lengths() {

        let valid = test_point(1);

        for length in [0, 31, 33] {

            let invalid = vec![0u8; length];

            assert!(
                derive_note_key(
                    &invalid,
                    &valid,
                ).is_err()
            );

            assert!(
                derive_note_key(
                    &valid,
                    &invalid,
                ).is_err()
            );
        }
    }


    #[test]
    fn note_kdf_rejects_invalid_points() {

        let valid = test_point(1);

        // Identity point (0, 1).
        let identity = EdwardsAffine::new_unchecked(
            Fr::from(0u64),
            Fr::from(1u64),
        );

        // Order-two point (0, -1).
        let torsion = EdwardsAffine::new_unchecked(
            Fr::from(0u64),
            -Fr::from(1u64),
        );

        let identity_bytes = jubjub_curve()
            .encode_point(&identity)
            .unwrap();

        let torsion_bytes = jubjub_curve()
            .encode_point(&torsion)
            .unwrap();

        for invalid in [
            identity_bytes,
            torsion_bytes,
            [255u8; 32],
        ] {

            assert!(
                derive_note_key(
                    &invalid,
                    &valid,
                ).is_err()
            );

            assert!(
                derive_note_key(
                    &valid,
                    &invalid,
                ).is_err()
            );
        }
    }
}