//! `cargo run -p siggy-vectors [-- <dir>]`: writes every vector file to
//! `<dir>` (default: the workspace's `vectors/v1/`).
#![forbid(unsafe_code)]

use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let dir = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(siggy_vectors::default_dir);
    std::fs::create_dir_all(&dir)?;
    for file in siggy_vectors::files() {
        let path = dir.join(file.name);
        std::fs::write(&path, file.render())?;
        println!("wrote {} ({} cases)", path.display(), file.cases.len());
    }
    Ok(())
}
