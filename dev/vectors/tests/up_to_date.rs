//! The committed `vectors/v1/*.json` must match what the generator produces.
//! Run `cargo run -p siggy-vectors` to update them.
#![allow(clippy::unwrap_used)]

#[test]
fn committed_vectors_are_up_to_date() {
    let dir = siggy_vectors::default_dir();
    let mut stale = Vec::new();
    for file in siggy_vectors::files() {
        let path = dir.join(file.name);
        let expected = file.render();
        match std::fs::read_to_string(&path) {
            Ok(actual) if actual == expected => {}
            Ok(_) => stale.push(format!("{} differs", path.display())),
            Err(e) => stale.push(format!("{}: {e}", path.display())),
        }
    }
    assert!(stale.is_empty(), "stale vectors (run `cargo run -p siggy-vectors`):\n{}", stale.join("\n"));
}

#[test]
fn vectors_are_valid_json_arrays_of_named_cases() {
    for file in siggy_vectors::files() {
        let v: serde_json::Value = serde_json::from_str(&file.render()).unwrap();
        let cases = v.as_array().unwrap();
        assert!(!cases.is_empty(), "{}", file.name);
        for c in cases {
            assert!(c.get("name").and_then(|n| n.as_str()).is_some(), "{}: {c}", file.name);
        }
    }
}

#[test]
fn generation_is_deterministic() {
    let a: Vec<String> = siggy_vectors::files().iter().map(|f| f.render()).collect();
    let b: Vec<String> = siggy_vectors::files().iter().map(|f| f.render()).collect();
    assert_eq!(a, b);
}
