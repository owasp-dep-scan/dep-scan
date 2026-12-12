//! The entrypoint of the Rust sources: the nightly export runs the job
//! module's hashes. Nothing here calls dead_hash.rs.

use cryptopg::job::nightly_export;

fn main() {
    let rows: Vec<Vec<u8>> = std::env::args().skip(1).map(|arg| arg.into_bytes()).collect();
    for key in nightly_export(&rows) {
        println!("{key}");
    }
}
