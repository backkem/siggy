//! A minimal ordered JSON value with a deterministic pretty printer.
//!
//! The vectors must render byte-identically whatever features other crates
//! enable on `serde_json`, and keep keys in a readable order ("name" first),
//! so the generator uses its own tiny JSON type.

use std::fmt::Write as _;

/// A JSON value whose object keys keep insertion order.
#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    /// Integers up to 2⁵³ − 1 (JSON-safe); larger values are rendered as strings by callers.
    Num(u64),
    /// A float printed with six decimals.
    Float(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

/// Largest integer every JSON implementation represents exactly.
pub const MAX_SAFE: u64 = (1 << 53) - 1;

impl From<&str> for J {
    fn from(s: &str) -> J {
        J::Str(s.to_owned())
    }
}

impl From<String> for J {
    fn from(s: String) -> J {
        J::Str(s)
    }
}

impl From<u64> for J {
    fn from(n: u64) -> J {
        assert!(n <= MAX_SAFE, "integer {n} is not JSON-safe; use a string");
        J::Num(n)
    }
}

impl From<usize> for J {
    fn from(n: usize) -> J {
        J::from(n as u64)
    }
}

impl From<bool> for J {
    fn from(b: bool) -> J {
        J::Bool(b)
    }
}

impl From<Vec<J>> for J {
    fn from(v: Vec<J>) -> J {
        J::Arr(v)
    }
}

impl<T: Into<J>> From<Option<T>> for J {
    fn from(v: Option<T>) -> J {
        v.map_or(J::Null, Into::into)
    }
}

/// An object from `(key, value)` pairs, in order.
pub fn obj<const N: usize>(pairs: [(&str, J); N]) -> J {
    J::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Lowercase hex of `bytes`.
pub fn h(bytes: impl AsRef<[u8]>) -> J {
    J::Str(hex::encode(bytes))
}

impl J {
    /// Appends `(key, value)` to an object.
    pub fn with(mut self, key: &str, value: impl Into<J>) -> J {
        if let J::Obj(pairs) = &mut self {
            pairs.push((key.to_owned(), value.into()));
        } else {
            panic!("with() on a non-object");
        }
        self
    }

    /// Pretty-prints with two-space indentation and a trailing newline.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, indent: usize) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => write!(out, "{n}").expect("write to String"),
            J::Float(f) => {
                assert!(f.is_finite(), "non-finite float");
                write!(out, "{f:.6}").expect("write to String");
            }
            J::Str(s) => write_str(out, s),
            J::Arr(items) if items.is_empty() => out.push_str("[]"),
            J::Obj(items) if items.is_empty() => out.push_str("{}"),
            J::Arr(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    pad(out, indent + 1);
                    item.write(out, indent + 1);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push(']');
            }
            J::Obj(items) => {
                out.push_str("{\n");
                for (i, (k, v)) in items.iter().enumerate() {
                    pad(out, indent + 1);
                    write_str(out, k);
                    out.push_str(": ");
                    v.write(out, indent + 1);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).expect("write to String"),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_deterministically() {
        let v = J::Arr(vec![obj([("name", "a\"b\r\n\u{1}é".into()), ("n", 3u64.into()), ("f", J::Float(1.5)), ("e", J::Arr(vec![]))])]);
        assert_eq!(
            v.render(),
            "[\n  {\n    \"name\": \"a\\\"b\\r\\n\\u0001é\",\n    \"n\": 3,\n    \"f\": 1.500000,\n    \"e\": []\n  }\n]\n"
        );
    }
}
