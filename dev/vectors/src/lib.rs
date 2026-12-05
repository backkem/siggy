//! Deterministic test-vector generator for `vectors/v1/` (spec Appendix C,
//! docs/implementation.md "Test vectors").
//!
//! Each module produces one file: an array of self-describing cases, each
//! with a `"name"`, its inputs and its expected outputs. Byte strings are
//! lowercase hex. No OS randomness is used, so every run produces identical
//! files; `tests/up_to_date.rs` checks the committed copies.
//!
//! To add a file, write a module with `pub fn file() -> VectorFile` and list
//! it in [`files`].
#![forbid(unsafe_code)]
// A panic here is a bug in the generator or in a crate under test, caught
// when the vectors are regenerated; the generator is not library code.
#![allow(clippy::unwrap_used)]

pub mod json;

pub mod fixtures;

pub mod binding;
pub mod bundle;
pub mod cbor;
pub mod doorbell;
pub mod e2e;
pub mod guard;
pub mod message_id;
pub mod passkey;
pub mod pow;
pub mod request;
pub mod room_pk;
pub mod schedule;

use json::J;

/// One output file.
#[derive(Debug)]
pub struct VectorFile {
    /// File name under `vectors/v1/`, for example `"e2e.json"`.
    pub name: &'static str,
    /// The cases; each is a JSON object with a `"name"`.
    pub cases: Vec<J>,
}

impl VectorFile {
    /// The file's exact contents.
    pub fn render(&self) -> String {
        J::Arr(self.cases.clone()).render()
    }
}

/// Every vector file this generator owns.
pub fn files() -> Vec<VectorFile> {
    let files = vec![
        cbor::file(),
        request::file(),
        room_pk::file(),
        e2e::file(),
        bundle::file(),
        message_id::file(),
        guard::file(),
        schedule::file(),
        doorbell::file(),
        passkey::file(),
        pow::file(),
        binding::file(),
    ];
    for f in &files {
        let mut names = std::collections::BTreeSet::new();
        for c in &f.cases {
            let J::Obj(pairs) = c else { panic!("{}: case is not an object", f.name) };
            let Some((k, J::Str(name))) = pairs.first() else { panic!("{}: case without a name", f.name) };
            assert_eq!(k, "name", "{}: \"name\" must come first", f.name);
            assert!(names.insert(name.clone()), "{}: duplicate case name {name}", f.name);
        }
    }
    files
}

/// The directory the committed vectors live in: `<workspace>/vectors/v1`.
pub fn default_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1")
}
