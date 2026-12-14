//! Shielded Bitcoin note-seed derivation.
//!
//! Experimental Jubjub/BLS12-381 profile.
//!
//! Derives rho and the ephemeral secret scalar from
//! a 32-byte note seed using domain-separated Poseidon
//! SAFE sponges.

use ark_bls12_381::Fr;
use ark_ed_on_bls12_381::Fr as JubjubScalar;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_serialize::CanonicalSerialize;

use dusk_safe::{Call, Sponge};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use zeroize::Zeroizing;

use crate::safe::{
    ArkPoseidonSafe,
    encode_field,
    FIELD_BYTES,
    PROFILE_JUBJUB_BLS_V1,
};


// --- Protocol parameters ---------------------------------

pub const RSEED_BYTES: usize = 32;
pub const RSEED_LIMB_BYTES: usize = 16;

pub const DOMAIN_NOTE_RHO_V1: u64 =
    0x5342_5443_0000_0030;

pub const DOMAIN_NOTE_EPH_V1: u64 =
    0x5342_5443_0000_0031;

const NOTE_DERIVATION_INPUT_FIELDS: usize = 3;
const NOTE_DERIVATION_OUTPUT_FIELDS: usize = 1;


// --- Derivation errors -----------------------------------

#[derive(Debug)]
pub(crate) enum NoteDerivationError {
    SpongeFailure,
    ZeroScalar,
}

// --- Domain-separated note-seed hash ---------------------

fn hash_note_seed(
    rseed: &[u8; RSEED_BYTES],
    domain: u64,
) -> Result<Fr, NoteDerivationError> {

    // Each 128-bit limb fits into BLS12-381 Fr
    // without modular reduction.
    let inputs = Zeroizing::new([
        Fr::from(PROFILE_JUBJUB_BLS_V1),

        Fr::from_le_bytes_mod_order(
            &rseed[..RSEED_LIMB_BYTES],
        ),

        Fr::from_le_bytes_mod_order(
            &rseed[RSEED_LIMB_BYTES..],
        ),
    ]);

    let io_pattern = [
        Call::Absorb(NOTE_DERIVATION_INPUT_FIELDS),
        Call::Squeeze(NOTE_DERIVATION_OUTPUT_FIELDS),
    ];

    let mut sponge = Sponge::start(
        ArkPoseidonSafe::default(),
        io_pattern.to_vec(),
        domain,
    ).map_err(|_| {
        NoteDerivationError::SpongeFailure
    })?;

    sponge.absorb(
        NOTE_DERIVATION_INPUT_FIELDS,
        &inputs[..],
    ).map_err(|_| {
        NoteDerivationError::SpongeFailure
    })?;

    sponge.squeeze(
        NOTE_DERIVATION_OUTPUT_FIELDS,
    ).map_err(|_| {
        NoteDerivationError::SpongeFailure
    })?;

    let output = Zeroizing::new(
        sponge.finish().map_err(|_| {
            NoteDerivationError::SpongeFailure
        })?
    );

    if output.len() != NOTE_DERIVATION_OUTPUT_FIELDS {
        return Err(
            NoteDerivationError::SpongeFailure
        );
    }

    Ok(output[0])
}

// --- Note-specific nullifier input -----------------------

pub(crate) fn derive_rho(
    rseed: &[u8; RSEED_BYTES],
) -> Result<Fr, NoteDerivationError> {

    hash_note_seed(
        rseed,
        DOMAIN_NOTE_RHO_V1,
    )
}

// --- Conversion to a nonzero Jubjub scalar ---------------

fn scalar_from_hash(
    hash: &Fr,
) -> Result<JubjubScalar, NoteDerivationError> {

    let hash_bytes = Zeroizing::new(
        hash.into_bigint().to_bytes_le()
    );

    let scalar = Zeroizing::new(
        JubjubScalar::from_le_bytes_mod_order(
            hash_bytes.as_slice(),
        )
    );

    if scalar.is_zero() {
        return Err(
            NoteDerivationError::ZeroScalar
        );
    }

    Ok(*scalar)
}


// --- Ephemeral secret scalar derivation ------------------

pub(crate) fn derive_ephemeral_scalar(
    rseed: &[u8; RSEED_BYTES],
) -> Result<JubjubScalar, NoteDerivationError> {

    let hash = Zeroizing::new(
        hash_note_seed(
            rseed,
            DOMAIN_NOTE_EPH_V1,
        )?
    );

    scalar_from_hash(&hash)
}

// --- Canonical Jubjub scalar serialization ----------------

fn encode_jubjub_scalar<'py>(
    py: Python<'py>,
    scalar: &JubjubScalar,
) -> PyResult<Bound<'py, PyBytes>> {

    let mut bytes = Zeroizing::new(
        Vec::with_capacity(FIELD_BYTES)
    );

    scalar.serialize_compressed(
        &mut *bytes
    ).map_err(|_| {
        PyValueError::new_err(
            "Jubjub scalar serialization failed"
        )
    })?;

    if bytes.len() != FIELD_BYTES {
        return Err(PyValueError::new_err(
            "Unexpected Jubjub scalar encoding length"
        ));
    }

    Ok(PyBytes::new(
        py,
        bytes.as_slice(),
    ))
}


// --- Python error conversion -----------------------------

fn derivation_error_to_python(
    error: NoteDerivationError,
) -> PyErr {

    match error {

        NoteDerivationError::SpongeFailure => {
            PyValueError::new_err(
                "Note seed derivation failed"
            )
        }

        NoteDerivationError::ZeroScalar => {
            PyValueError::new_err(
                "Note seed derives a zero ephemeral scalar"
            )
        }
    }
}


// --- Python binding --------------------------------------

#[pyfunction]
pub fn derive_note_material<'py>(
    py: Python<'py>,
    rseed: &[u8],
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {

    let seed: &[u8; RSEED_BYTES] =
        rseed.try_into().map_err(|_| {
            PyValueError::new_err(
                "rseed must be exactly 32 bytes"
            )
        })?;

    let rho = Zeroizing::new(
        derive_rho(seed)
            .map_err(derivation_error_to_python)?
    );

    let sk_eph = Zeroizing::new(
        derive_ephemeral_scalar(seed)
            .map_err(derivation_error_to_python)?
    );

    Ok((
        encode_field(py, &rho)?,
        encode_jubjub_scalar(py, &sk_eph)?,
    ))
}


// --- Python module registration --------------------------

pub fn register(
    m: &Bound<'_, PyModule>,
) -> PyResult<()> {

    m.add_function(
        wrap_pyfunction!(
            derive_note_material, m
        )?
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    fn test_seed() -> [u8; RSEED_BYTES] {
        core::array::from_fn(|i| i as u8)
    }


    #[test]
    fn note_derivation_is_deterministic() {

        let seed = test_seed();

        let rho1 = derive_rho(&seed).unwrap();
        let rho2 = derive_rho(&seed).unwrap();

        let sk1 = derive_ephemeral_scalar(
            &seed
        ).unwrap();

        let sk2 = derive_ephemeral_scalar(
            &seed
        ).unwrap();

        assert_eq!(rho1, rho2);
        assert!(sk1 == sk2);
    }


    #[test]
    fn note_derivation_is_domain_separated() {

        let seed = test_seed();

        let rho = hash_note_seed(
            &seed,
            DOMAIN_NOTE_RHO_V1,
        ).unwrap();

        let eph = hash_note_seed(
            &seed,
            DOMAIN_NOTE_EPH_V1,
        ).unwrap();

        assert_ne!(rho, eph);
    }


    #[test]
    fn note_derivation_binds_both_seed_limbs() {

        let seed = test_seed();

        let rho = derive_rho(&seed).unwrap();

        let sk = derive_ephemeral_scalar(
            &seed
        ).unwrap();

        for index in [0, 15, 16, 31] {

            let mut modified_seed = seed;
            modified_seed[index] ^= 1;

            let modified_rho = derive_rho(
                &modified_seed
            ).unwrap();

            let modified_sk = derive_ephemeral_scalar(
                &modified_seed
            ).unwrap();

            assert_ne!(rho, modified_rho);
            assert!(sk != modified_sk);
        }
    }


    #[test]
    fn note_derivation_accepts_boundary_seeds() {

        for seed in [
            [0u8; RSEED_BYTES],
            [255u8; RSEED_BYTES],
        ] {

            assert!(
                derive_rho(&seed).is_ok()
            );

            let scalar = derive_ephemeral_scalar(
                &seed
            ).unwrap();

            assert!(!scalar.is_zero());
        }
    }


    #[test]
    fn scalar_conversion_rejects_zero() {

        let zero = Fr::from(0u64);

        assert!(matches!(
            scalar_from_hash(&zero),
            Err(NoteDerivationError::ZeroScalar)
        ));

        // The Jubjub subgroup order is smaller than
        // the BLS12-381 scalar field modulus.
        let order = Fr::from_le_bytes_mod_order(
            &JubjubScalar::MODULUS.to_bytes_le()
        );

        assert!(matches!(
            scalar_from_hash(&order),
            Err(NoteDerivationError::ZeroScalar)
        ));
    }


    #[test]
    fn scalar_conversion_reduces_modulo_jubjub_order() {

        let order = Fr::from_le_bytes_mod_order(
            &JubjubScalar::MODULUS.to_bytes_le()
        );

        let hash = order + Fr::from(1u64);

        let scalar = scalar_from_hash(
            &hash
        ).unwrap();

        assert!(
            scalar == JubjubScalar::from(1u64)
        );
    }
}