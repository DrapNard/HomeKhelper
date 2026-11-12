#[path = "src/source_digest.rs"]
mod source_digest;

use anyhow::Context;
use std::path::Path;

fn main() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (digest, watched_paths) = source_digest::source_tree_snapshot(&workspace)
        .context("compute HomeKhelper source snapshot for generation provenance")
        .expect("corec must embed a verified workspace source digest");

    for path in watched_paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rustc-env=HOMEKHELPER_SOURCE_DIGEST={digest}");
}
