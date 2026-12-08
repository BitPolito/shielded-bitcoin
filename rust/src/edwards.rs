use std::marker::PhantomData;
use std::sync::OnceLock;

use ark_crypto_primitives::sponge::poseidon::{PoseidonConfig, PoseidonSponge};
use ark_crypto_primitives::sponge::{Absorb, CryptographicSponge};
use ark_ec::twisted_edwards::{Affine, TECurveConfig};
use ark_ec::{AffineRepr, CurveConfig, CurveGroup};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::poseidon::default_poseidon_config;

pub const POINT_BYTES_LEN: usize = 32;
pub const SCALAR_BYTES_LEN: usize = 32;
const MAX_HASH_TO_CURVE_ATTEMPTS: u64 = 1024;

// =========================================================================
// Pure Rust generic core over any Twisted Edwards embedded curve
// =========================================================================

pub struct GenericEdwards<P: TECurveConfig>
where
    P::BaseField: PrimeField + Absorb,
    P::ScalarField: PrimeField,
{
    pub poseidon_config: PoseidonConfig<P::BaseField>,
    _curve: PhantomData<P>,
}

impl<P: TECurveConfig> GenericEdwards<P>
where
    P::BaseField: PrimeField + Absorb,
    P::ScalarField: PrimeField,
{
    pub fn new() -> Self {
        Self {
            poseidon_config: default_poseidon_config::<P::BaseField>(),
            _curve: PhantomData,
        }
    }

    pub fn encode_point(&self, point: &Affine<P>) -> Result<[u8; POINT_BYTES_LEN], String> {
        let mut out = Vec::with_capacity(POINT_BYTES_LEN);
        point
            .serialize_compressed(&mut out)
            .map_err(|e| format!("Point serialization failed: {e}"))?;
        out.try_into()
            .map_err(|_| "Unexpected serialized point length".to_string())
    }

    pub fn decode_point(&self, bytes: &[u8]) -> Result<Affine<P>, String> {
        if bytes.len() != POINT_BYTES_LEN {
            return Err(format!(
                "Invalid point length: expected {POINT_BYTES_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        // Verifies canonical encoding, curve equation, and prime-order subgroup.
        let point = Affine::<P>::deserialize_compressed(bytes)
            .map_err(|e| format!("Invalid or non-canonical curve point: {e}"))?;
        if point.is_zero() {
            return Err("Identity point is not allowed".to_string());
        }
        Ok(point)
    }

    pub fn decode_scalar(&self, bytes: &[u8]) -> Result<P::ScalarField, String> {
        if bytes.len() != SCALAR_BYTES_LEN {
            return Err(format!(
                "Invalid scalar length: expected {SCALAR_BYTES_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        let scalar = P::ScalarField::deserialize_compressed(bytes)
            .map_err(|e| format!("Invalid scalar encoding: {e}"))?;
        if scalar.is_zero() {
            return Err("Zero scalar is not allowed".to_string());
        }
        Ok(scalar)
    }

    pub fn encode_base_fe(&self, fe: &P::BaseField) -> Result<[u8; 32], String> {
        let mut out = Vec::with_capacity(32);
        fe.serialize_compressed(&mut out)
            .map_err(|e| format!("Field serialization failed: {e}"))?;
        out.try_into()
            .map_err(|_| "Unexpected serialized field length".to_string())
    }

    pub fn point_mul(
        &self,
        scalar_bytes: &[u8],
        point_bytes: &[u8],
    ) -> Result<[u8; POINT_BYTES_LEN], String> {
        let k = self.decode_scalar(scalar_bytes)?;
        let pt = self.decode_point(point_bytes)?;
        let res = (pt.into_group() * k).into_affine();
        if res.is_zero() {
            return Err("Resulting point is identity".to_string());
        }
        self.encode_point(&res)
    }

    pub fn hash_to_curve(
        &self,
        tag: &[u8],
        msg: &[u8],
    ) -> Result<([u8; POINT_BYTES_LEN], u64), String> {
        let (a, d) = (P::COEFF_A, P::COEFF_D);

        let mut base_inputs = Vec::new();
        base_inputs.push(P::BaseField::from(tag.len() as u64));
        for chunk in tag.chunks(31) {
            base_inputs.push(P::BaseField::from_le_bytes_mod_order(chunk));
        }
        base_inputs.push(P::BaseField::from(msg.len() as u64));
        for chunk in msg.chunks(31) {
            base_inputs.push(P::BaseField::from_le_bytes_mod_order(chunk));
        }

        for counter in 0..MAX_HASH_TO_CURVE_ATTEMPTS {
            let mut sponge = PoseidonSponge::<P::BaseField>::new(&self.poseidon_config);
            sponge.absorb(&base_inputs);
            sponge.absorb(&P::BaseField::from(counter));
            let y = sponge.squeeze_field_elements::<P::BaseField>(1)[0];

            let y2 = y.square();
            let Some(denom_inv) = (a - d * y2).inverse() else {
                continue;
            };
            let Some(mut x) = ((P::BaseField::one() - y2) * denom_inv).sqrt() else {
                continue;
            };

            if x.into_bigint().is_odd() {
                x = -x;
            }

            let g_d = Affine::<P>::new_unchecked(x, y).mul_by_cofactor();
            if !g_d.is_zero() {
                return Ok((self.encode_point(&g_d)?, counter));
            }
        }

        Err("Failed to map input to prime-order subgroup point".to_string())
    }
}

// =========================================================================
// PyO3 macro generating JubjubBackend & BabyJubjubBackend
// =========================================================================

macro_rules! define_edwards_pyclass {
    ($py_name:ident, $static_name:ident, $config_ty:ty) => {
        static $static_name: OnceLock<GenericEdwards<$config_ty>> = OnceLock::new();

        fn get_instance() -> &'static GenericEdwards<$config_ty> {
            $static_name.get_or_init(GenericEdwards::<$config_ty>::new)
        }

        #[pyclass]
        pub struct $py_name;

        #[pymethods]
        impl $py_name {
            #[new]
            pub fn new() -> Self {
                let _ = get_instance();
                Self
            }

            #[getter]
            pub fn order<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
                let mod_le = <$config_ty as CurveConfig>::ScalarField::MODULUS.to_bytes_le();
                py.import("builtins")?
                    .getattr("int")?
                    .call_method1("from_bytes", (PyBytes::new(py, &mod_le), "little"))
            }

            pub fn point_mul<'py>(
                &self,
                py: Python<'py>,
                scalar: &[u8],
                point: &[u8],
            ) -> PyResult<Bound<'py, PyBytes>> {
                let out = get_instance()
                    .point_mul(scalar, point)
                    .map_err(PyValueError::new_err)?;
                Ok(PyBytes::new(py, &out))
            }

            pub fn validate_point<'py>(
                &self,
                py: Python<'py>,
                data: &[u8],
            ) -> PyResult<Bound<'py, PyBytes>> {
                let inst = get_instance();
                let pt = inst.decode_point(data).map_err(PyValueError::new_err)?;
                let out = inst.encode_point(&pt).map_err(PyValueError::new_err)?;
                Ok(PyBytes::new(py, &out))
            }

            pub fn hash_to_curve<'py>(
                &self,
                py: Python<'py>,
                tag: &[u8],
                msg: &[u8],
            ) -> PyResult<Bound<'py, PyBytes>> {
                let (out, _) = get_instance()
                    .hash_to_curve(tag, msg)
                    .map_err(PyValueError::new_err)?;
                Ok(PyBytes::new(py, &out))
            }

            pub fn point_coords<'py>(
                &self,
                py: Python<'py>,
                point: &[u8],
            ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
                let inst = get_instance();
                let pt = inst.decode_point(point).map_err(PyValueError::new_err)?;
                let x = inst.encode_base_fe(&pt.x).map_err(PyValueError::new_err)?;
                let y = inst.encode_base_fe(&pt.y).map_err(PyValueError::new_err)?;
                Ok((PyBytes::new(py, &x), PyBytes::new(py, &y)))
            }
        }
    };
}

mod jubjub_impl {
    use super::*;
    define_edwards_pyclass!(
        JubjubBackend,
        JUBJUB_INSTANCE,
        ark_ed_on_bls12_381::EdwardsConfig
    );
}

mod baby_jubjub_impl {
    use super::*;
    define_edwards_pyclass!(
        BabyJubjubBackend,
        BABY_JUBJUB_INSTANCE,
        ark_ed_on_bn254::EdwardsConfig
    );
}

pub use baby_jubjub_impl::BabyJubjubBackend;
pub use jubjub_impl::JubjubBackend;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<JubjubBackend>()?;
    m.add_class::<BabyJubjubBackend>()?;
    Ok(())
}