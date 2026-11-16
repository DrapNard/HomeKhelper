#[path = "src/source_digest.rs"]
mod source_digest;

use anyhow::Context;
use std::{env, fs, path::PathBuf, process::Command};

fn version(command: &str, args: &[&str]) -> String {
    let output = Command::new(command)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {command} for builder toolchain identity: {error}"));
    if !output.status.success() {
        panic!("{command} failed while recording builder toolchain identity");
    }
    String::from_utf8(output.stdout)
        .unwrap_or_else(|_| panic!("{command} returned non-UTF-8 toolchain identity"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let workspace = manifest.join("../..");
    let (source_digest, watched_paths) = source_digest::source_tree_snapshot(&workspace)
        .context("compute HomeKhelper source snapshot for generation provenance")
        .expect("corec must embed a verified workspace source digest");
    for path in watched_paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let toolchain_path = workspace.join("rust-toolchain.toml");
    println!("cargo:rerun-if-changed={}", toolchain_path.display());
    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed=CARGO");
    let toolchain = fs::read_to_string(&toolchain_path)
        .unwrap_or_else(|error| panic!("read pinned Rust toolchain identity: {error}"));
    let toolchain = toolchain.split_whitespace().collect::<Vec<_>>().join(" ");
    let rustc = version(
        &env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()),
        &["--version", "--verbose"],
    );
    let cargo = version(
        &env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()),
        &["--version"],
    );
    println!("cargo:rustc-env=HOMEKHELPER_RUST_TOOLCHAIN={toolchain}");
    println!("cargo:rustc-env=HOMEKHELPER_RUSTC_VERSION={rustc}");
    println!("cargo:rustc-env=HOMEKHELPER_CARGO_VERSION={cargo}");
    println!("cargo:rustc-env=HOMEKHELPER_SOURCE_DIGEST={source_digest}");
}
