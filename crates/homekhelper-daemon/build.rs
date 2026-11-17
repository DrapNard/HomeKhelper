#[path = "../../tools/corec/src/source_digest.rs"]
mod source_digest;

use anyhow::Context;
use std::{env, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let workspace = manifest.join("../..");
    let (source_digest, watched_paths) = source_digest::source_tree_snapshot(&workspace)
        .context("compute HomeKhelper source snapshot for daemon builder verification")
        .expect("daemon must embed a verified source snapshot");
    for path in watched_paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rustc-env=HOMEKHELPER_SOURCE_DIGEST={source_digest}");
    println!(
        "cargo:rustc-env=HOMEKHELPER_BUILDER_HOST={}",
        env::var("HOST").expect("Cargo builder host identity")
    );
    println!(
        "cargo:rustc-env=HOMEKHELPER_BUILD_PROFILE={}",
        env::var("PROFILE").expect("Cargo build profile")
    );
}
