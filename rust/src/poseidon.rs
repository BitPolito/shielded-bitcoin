use ark_bls12_381::Fr as Bls12381Fr;
use ark_bn254::Fr as Bn254Fr;
use ark_crypto_primitives::sponge::poseidon::{
    find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
};
use ark_crypto_primitives::sponge::{Absorb, CryptographicSponge};
use ark_ff::PrimeField;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

pub const PROTOCOL_POSEIDON_RATE: usize = 2;
pub const PROTOCOL_POSEIDON_FULL_ROUNDS: usize = 8;
pub const PROTOCOL_POSEIDON_PARTIAL_ROUNDS: usize = 57;
pub const PROTOCOL_POSEIDON_ALPHA: u64 = 5;

/// Unica fonte di verità per la costruzione di PoseidonConfig su qualsiasi campo F.
pub fn build_poseidon_config<F: PrimeField + Absorb>(
    rate: usize,
    full_rounds: usize,
    partial_rounds: usize,
    alpha: u64,
) -> PoseidonConfig<F> {
    let (ark, mds) = find_poseidon_ark_and_mds::<F>(
        F::MODULUS_BIT_SIZE as u64,
        rate,
        full_rounds as u64,
        partial_rounds as u64,
        0,
    );
    PoseidonConfig {
        full_rounds,
        partial_rounds,
        alpha,
        ark,
        mds,
        rate,
        capacity: 1,
    }
}

pub fn default_poseidon_config<F: PrimeField + Absorb>() -> PoseidonConfig<F> {
    build_poseidon_config(
        PROTOCOL_POSEIDON_RATE,
        PROTOCOL_POSEIDON_FULL_ROUNDS,
        PROTOCOL_POSEIDON_PARTIAL_ROUNDS,
        PROTOCOL_POSEIDON_ALPHA,
    )
}

// =========================================================================
// 1. defined on generic prime field F: PrimeField
// =========================================================================
pub struct GenericPoseidon<F: PrimeField + Absorb> {
    pub config: PoseidonConfig<F>,
}

impl<F: PrimeField + Absorb> GenericPoseidon<F> {
    pub fn new(rate: usize, full_rounds: usize, partial_rounds: usize, alpha: u64) -> Self {
        let config = build_poseidon_config::<F>(rate, full_rounds, partial_rounds, alpha);
        Self { config }
    }

    pub fn hash_bytes(&self, inputs: &[Vec<u8>]) -> PyResult<Vec<u8>> {
        let mut field_inputs = Vec::with_capacity(inputs.len());
        for bytes in inputs {
            let elem = F::deserialize_compressed(&bytes[..]).map_err(|e| {
                PyValueError::new_err(format!("Elemento di campo non valido: {e}"))
            })?;
            field_inputs.push(elem);
        }

        let mut sponge = PoseidonSponge::<F>::new(&self.config);
        sponge.absorb(&field_inputs);
        let digest = sponge.squeeze_field_elements::<F>(1)[0];

        let mut out = Vec::with_capacity(32);
        digest
            .serialize_compressed(&mut out)
            .map_err(|e| PyValueError::new_err(format!("Errore di serializzazione: {e}")))?;

        Ok(out)
    }

    /// hash in batch
    pub fn hash_many_bytes(&self, batches: &[Vec<Vec<u8>>]) -> PyResult<Vec<Vec<u8>>> {
        batches.iter().map(|b| self.hash_bytes(b)).collect()
    }
}

// =========================================================================
// 2. Macro to generate #[pyclass] wrappers
// =========================================================================
macro_rules! define_poseidon_pyclass {
    ($py_name:ident, $field_type:ty, $modulus_bits:expr) => {
        #[pyclass]
        pub struct $py_name {
            pub inner: GenericPoseidon<$field_type>,
        }

        #[pymethods]
        impl $py_name {
            #[new]
            #[pyo3(signature = (rate = 2, full_rounds = 8, partial_rounds = 57, alpha = 5))]
            fn new(rate: usize, full_rounds: usize, partial_rounds: usize, alpha: u64) -> Self {
                Self {
                    inner: GenericPoseidon::new(rate, full_rounds, partial_rounds, alpha),
                }
            }

            fn hash(&self, inputs: Vec<Vec<u8>>) -> PyResult<Vec<u8>> {
                self.inner.hash_bytes(&inputs)
            }

            fn hash_many(&self, batches: Vec<Vec<Vec<u8>>>) -> PyResult<Vec<Vec<u8>>> {
                self.inner.hash_many_bytes(&batches)
            }

            #[getter]
            fn modulus_bit_size(&self) -> u32 {
                $modulus_bits
            }
        }
    };
}

// Instantiate for both curves
define_poseidon_pyclass!(PoseidonBls12381, Bls12381Fr, Bls12381Fr::MODULUS_BIT_SIZE);
define_poseidon_pyclass!(PoseidonBn254, Bn254Fr, Bn254Fr::MODULUS_BIT_SIZE);


pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PoseidonBls12381>()?;
    m.add_class::<PoseidonBn254>()?;
    Ok(())
}