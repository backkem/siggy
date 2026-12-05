//! The dependency firewall (docs/implementation.md §3): from `cargo metadata`, the
//! crates the relay is built from never reach a crate that holds client
//! secrets, and relay-core depends on no binding and no concrete scheme.
//! Only normal dependencies count; dev-dependencies (tests) may reach
//! anything.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value;

/// Crates that hold `signaling_secret`, room or peer private keys, or keys
/// derived from them (docs/implementation.md §3; AGENTS.md invariants).
const SECRET_BEARING: [&str; 5] = ["siggy-e2e", "siggy-room-client", "siggy-passkey", "siggy-doorbell", "siggy-client"];

/// The crates a relay is built from.
const RELAY_SIDE: [&str; 10] = [
    "siggy-proto",
    "siggy-guard",
    "siggy-room",
    "siggy-room-pk",
    "siggy-admission",
    "siggy-admission-pow",
    "siggy-binding",
    "siggy-relay-core",
    "siggy-host-standalone",
    "siggy-host-cloudflare",
];

/// What relay-core may not depend on (AGENTS.md: core vs extensions).
const NOT_IN_CORE: [&str; 3] = ["siggy-binding", "siggy-room-pk", "siggy-admission-pow"];

/// Workspace crate name -> its normal dependencies (workspace and third-party),
/// from the manifests (`cargo metadata --no-deps`: no resolution, no network).
fn graph() -> &'static BTreeMap<String, BTreeSet<String>> {
    static G: OnceLock<BTreeMap<String, BTreeSet<String>>> = OnceLock::new();
    G.get_or_init(|| {
        let out = Command::new(env!("CARGO"))
            .args(["metadata", "--format-version", "1", "--no-deps", "--offline"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo metadata runs");
        assert!(out.status.success(), "cargo metadata: {}", String::from_utf8_lossy(&out.stderr));
        let meta: Value = serde_json::from_slice(&out.stdout).unwrap();
        let packages = meta["packages"].as_array().unwrap();
        packages
            .iter()
            .map(|p| {
                let deps = p["dependencies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    // A normal dependency has a null kind.
                    .filter(|d| d["kind"].is_null())
                    .map(|d| d["name"].as_str().unwrap().to_owned())
                    .collect();
                (p["name"].as_str().unwrap().to_owned(), deps)
            })
            .collect()
    })
}

/// Every workspace crate `root` reaches through normal dependencies.
fn closure(g: &BTreeMap<String, BTreeSet<String>>, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![root.to_owned()];
    while let Some(c) = todo.pop() {
        for d in g.get(&c).into_iter().flatten() {
            if seen.insert(d.clone()) {
                todo.push(d.clone());
            }
        }
    }
    seen
}

#[test]
fn the_relay_never_reaches_a_crate_holding_client_secrets() {
    let g = graph();
    for c in RELAY_SIDE {
        assert!(g.contains_key(c), "{c} is not a workspace crate");
        let reach = closure(g, c);
        for s in SECRET_BEARING {
            assert!(!reach.contains(s), "{c} depends on {s}, which holds client secrets");
        }
    }
}

#[test]
fn relay_core_depends_on_no_binding_and_no_concrete_scheme() {
    let g = graph();
    let reach = closure(g, "siggy-relay-core");
    for c in NOT_IN_CORE {
        assert!(!reach.contains(c), "siggy-relay-core depends on {c}");
    }
    // The wire types depend on no other crate of this workspace.
    assert!(!closure(g, "siggy-proto").iter().any(|c| c.starts_with("siggy-")));
}

/// Third-party crates kept out of the relay (docs/implementation.md §3), as direct
/// dependencies of the workspace crates concerned. Transitive third-party
/// crates would need a resolution, which needs the network; not checked.
#[test]
fn direct_third_party_dependencies_stay_where_they_belong() {
    let g = graph();
    for c in RELAY_SIDE {
        for banned in ["aes-gcm", "hkdf", "x25519-dalek"] {
            assert!(!g[c].contains(banned), "{c} depends on {banned}: E2E crypto belongs to the client");
        }
    }
    let mut core = closure(g, "siggy-relay-core");
    core.insert("siggy-relay-core".to_owned());
    for c in core.iter().filter(|c| c.starts_with("siggy-")) {
        for banned in ["tokio", "wtransport", "getrandom", "rand", "serde_json"] {
            assert!(!g[c].contains(banned), "{c}, in relay-core's graph, depends on {banned}");
        }
    }
    // The client's graph holds no relay (rule 3, second point).
    let client = closure(g, "siggy-client");
    assert!(!client.contains("siggy-relay-core") && !client.contains("siggy-host-standalone"));
}

#[test]
fn the_firewall_sees_the_graph() {
    // A check of the check: the client does reach the secret-bearing crates,
    // and the host reaches relay-core.
    let g = graph();
    assert!(closure(g, "siggy-client").contains("siggy-e2e"));
    assert!(closure(g, "siggy-client").contains("siggy-doorbell"));
    assert!(closure(g, "siggy-host-standalone").contains("siggy-relay-core"));
}
