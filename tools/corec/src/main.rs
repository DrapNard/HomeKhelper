use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

const GENERATION_FORMAT_VERSION: u32 = 2;
const TRUSTED_PUBLIC_KEY_FILE: &str = "trusted-generation-public-key";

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
        /// A 32-byte raw or 64-character hexadecimal Ed25519 private key.
        #[arg(long)]
        signing_key: PathBuf,
    },
    Inspect {
        generation: PathBuf,
    },
    Install {
        generation: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper/generations")]
        root: PathBuf,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 public key trusted for generations.
        #[arg(long)]
        trusted_public_key: PathBuf,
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

#[derive(Clone, Serialize, Deserialize)]
struct UnsignedGenerationManifest {
    id: Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
    signing_public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    signature: String,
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
    let path = pointer(root, name);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read_to_string(path)?.trim().parse()?))
}

fn write_atomic(path: &Path, value: &[u8]) -> Result<()> {
    let parent = path.parent().context("output path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .context("output filename")?
            .to_string_lossy()
    ));
    fs::write(&temporary, value)?;
    fs::rename(temporary, path)?;
    Ok(())
}

fn write_pointer(root: &Path, name: &str, id: Uuid) -> Result<()> {
    write_atomic(&pointer(root, name), id.to_string().as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex value has an odd length")
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .context("hex was not UTF-8")
                .and_then(|pair| u8::from_str_radix(pair, 16).context("invalid hexadecimal key"))
        })
        .collect()
}

fn read_key(path: &Path, expected_len: usize) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("read key {}", path.display()))?;
    let trimmed = std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .unwrap_or_default();
    let key = if trimmed.len() == expected_len * 2 {
        decode_hex(trimmed)?
    } else {
        bytes
    };
    if key.len() != expected_len {
        bail!(
            "key {} must be {expected_len} raw bytes or {} hexadecimal characters",
            path.display(),
            expected_len * 2
        )
    }
    Ok(key)
}

fn signing_key(path: &Path) -> Result<SigningKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    Ok(SigningKey::from_bytes(&bytes))
}

fn verifying_key(path: &Path) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
}

fn safe_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("unsafe generation payload path {}", path.display())
    }
    Ok(())
}

fn collect_payloads(
    root: &Path,
    current: &Path,
    entries: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let relative = entry.path().strip_prefix(root)?.to_owned();
        safe_relative(&relative)?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                relative.display()
            )
        }
        if file_type.is_dir() {
            collect_payloads(root, &entry.path(), entries)?;
        } else if file_type.is_file() {
            if relative == Path::new("generation.json") {
                continue;
            }
            entries.insert(
                relative.to_string_lossy().into_owned(),
                hex(&Sha256::digest(fs::read(entry.path())?)),
            );
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                relative.display()
            )
        }
    }
    Ok(())
}

fn payload_hashes(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    collect_payloads(root, root, &mut entries)?;
    Ok(entries)
}

fn signed_bytes(unsigned: &UnsignedGenerationManifest) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(unsigned)?)
}

fn verify_generation(dir: &Path, trusted: &VerifyingKey) -> Result<GenerationManifest> {
    let manifest = manifest(dir)?;
    if manifest.unsigned.format_version != GENERATION_FORMAT_VERSION {
        bail!("unsupported generation format")
    }
    let declared_key = decode_hex(&manifest.unsigned.signing_public_key)?;
    if declared_key.as_slice() != trusted.as_bytes() {
        bail!("generation signer is not the trusted public key")
    }
    let signature = Signature::from_slice(&decode_hex(&manifest.signature)?)
        .context("invalid generation signature")?;
    trusted
        .verify(&signed_bytes(&manifest.unsigned)?, &signature)
        .context("generation signature verification failed")?;
    let actual = payload_hashes(dir)?;
    if actual != manifest.unsigned.payload_sha256 {
        bail!("generation payload hashes do not match the signed manifest")
    }
    Ok(manifest)
}

fn trusted_key_path(root: &Path) -> PathBuf {
    root.join(TRUSTED_PUBLIC_KEY_FILE)
}

fn stored_trusted_key(root: &Path) -> Result<VerifyingKey> {
    verifying_key(&trusted_key_path(root))
}

fn persist_trusted_key(root: &Path, key: &VerifyingKey) -> Result<()> {
    write_atomic(&trusted_key_path(root), hex(key.as_bytes()).as_bytes())
}

fn activate(root: &Path, id: Uuid) -> Result<()> {
    let dir = root.join(id.to_string());
    if !dir.is_dir() {
        bail!("generation {id} is not installed")
    }
    verify_generation(&dir, &stored_trusted_key(root)?)?;
    if let Some(current) = read_pointer(root, "current")? {
        write_pointer(root, "previous", current)?;
    }
    write_pointer(root, "current", id)
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = dst.join(entry.file_name());
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                entry.path().display()
            )
        }
        if file_type.is_dir() {
            copy_dir(&entry.path(), &destination)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), destination)?;
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                entry.path().display()
            )
        }
    }
    Ok(())
}

fn build(output: &Path, key: &SigningKey) -> Result<Uuid> {
    fs::create_dir_all(output)?;
    let unsigned = UnsignedGenerationManifest {
        id: Uuid::new_v4(),
        format_version: GENERATION_FORMAT_VERSION,
        homekhelper_version: env!("CARGO_PKG_VERSION").into(),
        target_os: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
        source_digest: source_digest()?,
        payload_sha256: payload_hashes(output)?,
        signing_public_key: hex(key.verifying_key().as_bytes()),
    };
    let signature = key.sign(&signed_bytes(&unsigned)?);
    let manifest = GenerationManifest {
        unsigned,
        signature: hex(&signature.to_bytes()),
    };
    write_atomic(
        &output.join("generation.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest.unsigned.id)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Build {
            output,
            signing_key: key_path,
        } => {
            let id = build(&output, &signing_key(&key_path)?)?;
            println!("created signed generation {id}")
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
        Command::Install {
            generation,
            root,
            trusted_public_key,
        } => {
            let trusted = verifying_key(&trusted_public_key)?;
            let manifest = verify_generation(&generation, &trusted)?;
            fs::create_dir_all(&root)?;
            let trust_path = trusted_key_path(&root);
            if trust_path.exists() && stored_trusted_key(&root)?.as_bytes() != trusted.as_bytes() {
                bail!("generation root already has a different trusted public key")
            }
            let destination = root.join(manifest.unsigned.id.to_string());
            if destination.exists() {
                bail!("generation already installed")
            }
            copy_dir(&generation, &destination)?;
            persist_trusted_key(&root, &trusted)?;
            verify_generation(&destination, &trusted)?;
            println!("installed {}", manifest.unsigned.id)
        }
        Command::Activate { id, root } => {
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
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    if entry.path().is_dir() && entry.path().join("generation.json").exists() {
                        println!("{}", entry.file_name().to_string_lossy())
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-corec-{label}-{nonce}"))
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    #[test]
    fn signed_generation_verifies_and_detects_payload_tampering() {
        let root = temp_dir("signature");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("daemon"), b"first payload").unwrap();
        build(&root, &key()).unwrap();
        verify_generation(&root, &key().verifying_key()).unwrap();
        fs::write(root.join("daemon"), b"tampered payload").unwrap();
        assert!(verify_generation(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signed_generation_rejects_an_untrusted_signer() {
        let root = temp_dir("untrusted");
        fs::create_dir_all(&root).unwrap();
        build(&root, &key()).unwrap();
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(verify_generation(&root, &other.verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn payload_collection_rejects_symlinks_when_supported() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let root = temp_dir("symlink");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("payload"), b"payload").unwrap();
            symlink(root.join("payload"), root.join("link")).unwrap();
            assert!(payload_hashes(&root).is_err());
            fs::remove_dir_all(root).unwrap();
        }
    }
}
