#![no_main]
//! Embedded-CPython fuzzer for pydantic-core's VALIDATION logic (not just jiter parse).
//! Builds a representative core-schema SchemaValidator once, then feeds fuzzed bytes into
//! validate_json. pydantic-core is compiled as a path dep under cargo-fuzz, so its Rust
//! validators ARE instrumented (libFuzzer coverage + ASan). CPython is embedded via pyo3
//! auto-initialize and registered with append_to_inittab!.
use libfuzzer_sys::fuzz_target;
use pyo3::prelude::*;
use pyo3::types::{PyAnyMethods, PyBytes};
use _pydantic_core::_pydantic_core as pdc_mod;
use std::ffi::CString;
use std::sync::Once;

// A realistic schema: nested typed-dict, unions, constrained int/str/float, list, nullable.
const SCHEMA_PY: &str = r#"{
 'type':'typed-dict',
 'fields':{
   'id':{'type':'typed-dict-field','schema':{'type':'int','ge':0,'le':2147483647}},
   'name':{'type':'typed-dict-field','schema':{'type':'str','min_length':1,'max_length':64}},
   'tags':{'type':'typed-dict-field','schema':{'type':'list','items_schema':{'type':'str','max_length':16}}},
   'score':{'type':'typed-dict-field','schema':{'type':'float','allow_inf_nan':False}},
   'kind':{'type':'typed-dict-field','schema':{'type':'union','choices':[{'type':'int'},{'type':'str'},{'type':'bool'}]}},
   'nested':{'type':'typed-dict-field','schema':{'type':'typed-dict','fields':{
       'x':{'type':'typed-dict-field','schema':{'type':'int'}},
       'y':{'type':'typed-dict-field','schema':{'type':'nullable','schema':{'type':'str'}}}
   }}}
 }
}"#;

static INIT: Once = Once::new();

fn get_validator(py: Python) -> PyResult<Py<PyAny>> {
    let pc = py.import("_pydantic_core")?;
    let sv_cls = pc.getattr("SchemaValidator")?;
    let code = CString::new(SCHEMA_PY).unwrap();
    let schema = py.eval(code.as_c_str(), None, None)?;
    let v = sv_cls.call1((schema,))?;
    Ok(v.unbind())
}

fuzz_target!(|data: &[u8]| {
    // append_to_inittab must run before the interpreter initializes.
    INIT.call_once(|| {
        pyo3::append_to_inittab!(pdc_mod);
    });
    Python::with_gil(|py| {
        thread_local! {
            static VALIDATOR: std::cell::OnceCell<Py<PyAny>> = const { std::cell::OnceCell::new() };
        }
        VALIDATOR.with(|cell| {
            let v = cell.get_or_init(|| get_validator(py).expect("build validator"));
            let b = PyBytes::new(py, data);
            // validation errors are expected and fine; we hunt crashes/ASan/panics.
            let _ = v.bind(py).call_method1("validate_json", (b,));
        });
    });
});
