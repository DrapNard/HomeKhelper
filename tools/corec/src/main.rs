use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "corec", about = "HomeKhelper generation builder")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Build {
        #[arg(long, default_value = "dist")]
        output: PathBuf,
    },
    Inspect {
        generation: PathBuf,
    },
    Install {
        generation: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper/generations")]
        root: PathBuf,
    },
    Activate {
        id: Uuid,
        #[arg(long, default_value = "/var/lib/homekhelper/generations")]
        root: PathBuf,
    },
    Rollback {
        #[arg(long, default_value = "/var/lib/homekhelper/generations")]
        root: PathBuf,
    },
    List {
        #[arg(long, default_value = "/var/lib/homekhelper/generations")]
        root: PathBuf,
    },
}
#[derive(Serialize, Deserialize)]
struct GenerationManifest {
    id: Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
}
fn source_digest() -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read("Cargo.toml")?)))
}
fn manifest(dir: &Path) -> Result<GenerationManifest> {
    Ok(serde_json::from_slice(&fs::read(
        dir.join("generation.json"),
    )?)?)
}
fn pointer(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}
fn read_pointer(root: &Path, name: &str) -> Result<Option<Uuid>> {
    let p = pointer(root, name);
    if !p.exists() {
        return Ok(None);
    };
    Ok(Some(fs::read_to_string(p)?.trim().parse()?))
}
fn write_pointer(root: &Path, name: &str, id: Uuid) -> Result<()> {
    let tmp = root.join(format!(".{name}.tmp"));
    fs::write(&tmp, id.to_string())?;
    fs::rename(tmp, pointer(root, name))?;
    Ok(())
}
fn activate(root: &Path, id: Uuid) -> Result<()> {
    let dir = root.join(id.to_string());
    if !dir.join("generation.json").exists() {
        bail!("generation {id} is not installed")
    };
    if let Some(current) = read_pointer(root, "current")? {
        write_pointer(root, "previous", current)?
    };
    write_pointer(root, "current", id)
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Build { output } => {
            fs::create_dir_all(&output)?;
            let m = GenerationManifest {
                id: Uuid::new_v4(),
                format_version: 1,
                homekhelper_version: env!("CARGO_PKG_VERSION").into(),
                target_os: std::env::consts::OS.into(),
                target_arch: std::env::consts::ARCH.into(),
                source_digest: source_digest()?,
            };
            fs::write(
                output.join("generation.json"),
                serde_json::to_vec_pretty(&m)?,
            )?;
            println!("created generation {}", m.id)
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
        Command::Install { generation, root } => {
            let m = manifest(&generation)?;
            if m.format_version != 1 {
                bail!("unsupported generation format")
            };
            fs::create_dir_all(&root)?;
            let dest = root.join(m.id.to_string());
            if dest.exists() {
                bail!("generation already installed")
            };
            copy_dir(&generation, &dest)?;
            println!("installed {}", m.id)
        }
        Command::Activate { id, root } => {
            fs::create_dir_all(&root)?;
            activate(&root, id)?;
            println!("activated {id}")
        }
        Command::Rollback { root } => {
            let previous = read_pointer(&root, "previous")?.context("no previous generation")?;
            activate(&root, previous)?;
            println!("rolled back to {previous}")
        }
        Command::List { root } => {
            println!("current: {:?}", read_pointer(&root, "current")?);
            println!("previous: {:?}", read_pointer(&root, "previous")?);
            if root.exists() {
                for e in fs::read_dir(root)? {
                    let e = e?;
                    if e.path().is_dir() && e.path().join("generation.json").exists() {
                        println!("{}", e.file_name().to_string_lossy())
                    }
                }
            }
        }
    }
    Ok(())
}
fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &to)?
        } else {
            fs::copy(e.path(), to)?;
        }
    }
    Ok(())
}
