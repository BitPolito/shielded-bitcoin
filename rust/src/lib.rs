// placeholder code just to test setup
use pyo3::prelude::*;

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

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ping, m)?)?;
    m.add_function(wrap_pyfunction!(add, m)?)?;
    m.add_function(wrap_pyfunction!(echo_bytes, m)?)?;
    Ok(())
}