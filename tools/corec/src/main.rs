use anyhow::Result;
use clap::{Parser, Subcommand};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use uuid::Uuid;

#[derive(Parser)]
#[command(name="corec", about="HomeKhelper generation builder")]
struct Cli { #[command(subcommand)] command: Command }
#[derive(Subcommand)]
enum Command { Build { #[arg(long, default_value="dist")] output: PathBuf }, Inspect { generation: PathBuf } }

#[derive(Serialize)]
struct GenerationManifest { id: Uuid, format_version: u32, homekhelper_version: &'static str, target_os: &'static str, target_arch: &'static str, source_digest: String }

fn source_digest() -> Result<String> {
    let cargo = fs::read("Cargo.toml")?;
    Ok(format!("{:x}", Sha256::digest(cargo)))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Build { output } => {
            fs::create_dir_all(&output)?;
            let manifest = GenerationManifest { id: Uuid::new_v4(), format_version: 1, homekhelper_version: env!("CARGO_PKG_VERSION"), target_os: std::env::consts::OS, target_arch: std::env::consts::ARCH, source_digest: source_digest()? };
            fs::write(output.join("generation.json"), serde_json::to_vec_pretty(&manifest)?)?;
            println!("created {}", output.join("generation.json").display());
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
    }
    Ok(())
}
