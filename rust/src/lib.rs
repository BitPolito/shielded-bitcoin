use pyo3::prelude::*;

mod poseidon;
mod edwards;
mod safe;
mod htae;
mod note_derivation;
mod note_kdf;

// placeholder code just to test setup
//
#[pyfunction]
fn ping() -> &'static str {
    "pong from Rust"
}

#[pyfunction]
fn add(a: u64, b: u64) -> u64 {
    a + b
}

#[pyfunction]
fn echo_bytes(data: Vec<u8>) -> Vec<u8> {
    data
}
//
// placeholder code just to test setup

// register modules here
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ping, m)?)?;
    m.add_function(wrap_pyfunction!(add, m)?)?;
    m.add_function(wrap_pyfunction!(echo_bytes, m)?)?;
    poseidon::register(m)?;
    edwards::register(m)?;
    safe::register(m)?;
    htae::register(m)?;
    note_derivation::register(m)?;
    note_kdf::register(m)?;
    Ok(())
}