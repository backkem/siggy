//! `cargo run --release -p siggy-rendezvous-model [-- <trials> [<seed>]]`:
//! prints the table of `specs/doorbell.md` §12.
//! `-- calibrate` prints the baseline under other arrival assumptions.
#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("calibrate") {
        print!("{}", siggy_rendezvous_model::calibrate(100_000, 1));
        return;
    }
    let trials = args.first().and_then(|a| a.parse().ok()).unwrap_or(100_000);
    let seed = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(1);
    print!("{}", siggy_rendezvous_model::table(trials, seed));
}
