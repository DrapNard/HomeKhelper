//! Packages.

use super::*;

// TPM-backed boot unlock is supported on Linux after the disposable-VM lifecycle gate passed.
pub(crate) const LUKS_BOOT_UNLOCK_SUPPORTED: bool = cfg!(target_os = "linux");

pub(crate) const fn default_socket_path() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/run/homekhelper/privileged.sock"
    } else {
        "/run/homekhelper/privileged.sock"
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn prepare_macos_socket_directory(socket: &Path) -> Result<()> {
    if socket != Path::new(default_socket_path()) {
        bail!("macOS helper requires the fixed privileged socket path")
    }
    let parent = socket.parent().context("privileged socket parent")?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
            {
                bail!("macOS privileged socket directory must be root-owned and non-writable")
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // /var/run is recreated on boot. The fixed parent is created by the root helper,
            // never from an API-provided path, before accepting any daemon requests.
            std::fs::DirBuilder::new().mode(0o755).create(parent)?;
        }
        Err(error) => return Err(error).context("inspect macOS socket directory"),
    }
    Ok(())
}

/// Named provider commands must not inherit a caller-controlled execution environment. The
/// helper intentionally has no generic command API, and its fixed PATH prevents binary shadowing
/// when it is launched by a service manager or a future local transport.
pub(crate) fn system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C");
    command
}

#[cfg(target_os = "linux")]
pub(crate) fn require_debian_package_backend() -> Result<()> {
    let release =
        fs::read_to_string("/etc/os-release").context("read Linux distribution identity")?;
    let id = release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|value| value.trim().trim_matches('"').trim_matches('\''));
    if id != Some("debian") {
        bail!("system package operations are enabled only on Debian")
    }
    if !Path::new("/usr/bin/apt-get").is_file() || !Path::new("/usr/bin/dpkg-query").is_file() {
        bail!("Debian APT or dpkg-query is unavailable at the reviewed system path")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn inspect_debian_system_packages(
    requested: &[SystemPackageSet],
) -> Result<Vec<SystemPackageSetStatus>> {
    require_debian_package_backend()?;
    requested
        .iter()
        .copied()
        .map(|id| {
            let mut installed = Vec::new();
            let mut missing = Vec::new();
            for package in id.debian_packages() {
                let output = system_command("/usr/bin/dpkg-query")
                    .args(["-W", "-f=${db:Status-Status}", "--", package])
                    .output()
                    .context("run Debian package status query")?;
                if output.status.success() {
                    if String::from_utf8_lossy(&output.stdout).trim() == "installed" {
                        installed.push((*package).to_owned());
                    } else {
                        // dpkg-query exits successfully and prints `not-installed` for a
                        // package known to the package database but not present on disk.
                        missing.push((*package).to_owned());
                    }
                } else if output.status.code() == Some(1) && output.stdout.is_empty() {
                    // A package can be absent from the dpkg database entirely.
                    missing.push((*package).to_owned());
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    bail!(
                        "Debian package status query failed for {package}: {}",
                        detail.trim()
                    )
                }
            }
            Ok(SystemPackageSetStatus {
                id,
                installed,
                missing,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn list_debian_system_packages(
    query: &str,
    offset: u32,
    limit: u16,
) -> Result<Vec<SystemPackageInfo>> {
    use homekhelper_privileged::validate_system_package_query;

    require_debian_package_backend()?;
    validate_system_package_query(query, offset, limit)?;
    let output = system_command("/usr/bin/dpkg-query")
        .args([
            "-W",
            "-f=${binary:Package}\t${Version}\t${db:Status-Status}\n",
        ])
        .output()
        .context("run Debian installed package inventory")?;
    if !output.status.success() {
        bail!("dpkg-query could not list installed packages")
    }
    let mut installed = BTreeMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut fields = line.splitn(3, '\t');
        let Some(name) = fields.next() else { continue };
        let Some(version) = fields.next() else {
            continue;
        };
        let Some(status) = fields.next() else {
            continue;
        };
        if status.trim() == "installed" {
            let base_name = name.split(':').next().unwrap_or(name).to_owned();
            installed.insert(base_name, version.to_owned());
        }
    }

    if query.trim().is_empty() {
        return Ok(installed
            .into_iter()
            .skip(offset as usize)
            .take(usize::from(limit))
            .map(|(name, version)| SystemPackageInfo {
                name,
                version: Some(version),
                description: String::new(),
                installed: true,
            })
            .collect());
    }

    let output = system_command("/usr/bin/apt-cache")
        .args(["search", "--", query])
        .output()
        .context("search Debian package indexes")?;
    if !output.status.success() {
        bail!("apt-cache could not search the current package indexes")
    }
    let mut packages = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(offset as usize)
    {
        let Some((name, description)) = line.split_once(" - ") else {
            continue;
        };
        if !is_debian_package_name(name) {
            continue;
        }
        packages.push(SystemPackageInfo {
            name: name.to_owned(),
            version: installed.get(name).cloned(),
            description: description.chars().take(256).collect(),
            installed: installed.contains_key(name),
        });
        if packages.len() >= usize::from(limit) {
            break;
        }
    }
    Ok(packages)
}

#[cfg(target_os = "linux")]
pub(crate) fn is_debian_package_name(value: &str) -> bool {
    let (name, architecture) = value
        .split_once(':')
        .map_or((value, None), |parts| (parts.0, Some(parts.1)));
    !name.is_empty()
        && name.len() <= 128
        && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        })
        && architecture.is_none_or(|architecture| {
            !architecture.is_empty()
                && architecture.len() <= 32
                && architecture
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_debian_system_package_names(
    action: SystemPackageAction,
    operation_id: uuid::Uuid,
    requested: &[String],
) -> Result<()> {
    let log_path = create_system_package_log(operation_id)?;
    append_system_package_log(&log_path, b"APT package operation started.\n")?;
    let result = apply_debian_system_package_names_inner(action, operation_id, requested);
    let footer = if result.is_ok() {
        b"\n[HomeKhelper operation complete: success]\n".as_slice()
    } else {
        b"\n[HomeKhelper operation complete: failure]\n".as_slice()
    };
    let _ = append_system_package_log(&log_path, footer);
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_debian_system_package_names_inner(
    action: SystemPackageAction,
    operation_id: uuid::Uuid,
    requested: &[String],
) -> Result<()> {
    use homekhelper_privileged::validate_system_package_names;

    require_debian_package_backend()?;
    validate_system_package_names(requested)?;
    let requested = requested
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if requested.contains("tailscale") || requested.contains("headscale") {
        bail!(
            "Tailscale and Headscale are managed as container applications, not host APT packages"
        )
    }
    if action == SystemPackageAction::Install {
        let packages = requested
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>();
        run_apt_package_operation_logged(
            "install",
            &packages.into_iter().collect::<Vec<_>>(),
            operation_id,
        )
    } else {
        run_apt_package_operation_logged(
            "remove",
            &requested.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            operation_id,
        )
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_debian_system_packages(
    action: SystemPackageAction,
    requested: &[SystemPackageSet],
) -> Result<()> {
    require_debian_package_backend()?;
    if requested.iter().any(|package_set| {
        matches!(
            package_set,
            SystemPackageSet::Tailscale | SystemPackageSet::Headscale
        )
    }) {
        bail!(
            "Tailscale and Headscale are managed as container applications, not host APT packages"
        )
    }
    let package_sets = requested.iter().copied().collect::<BTreeSet<_>>();
    let mut packages = package_sets
        .iter()
        .flat_map(|set| set.debian_packages().iter().map(|name| (*name).to_owned()))
        .collect::<BTreeSet<_>>();

    if action == SystemPackageAction::Install {
        let uses_vendor_packages = package_sets.contains(&SystemPackageSet::Tailscale)
            || package_sets.contains(&SystemPackageSet::Headscale);
        if uses_vendor_packages {
            run_apt_package_operation(
                "install",
                &["curl".to_owned(), "ca-certificates".to_owned()],
            )
            .context("install the HTTPS tools needed for official VPN packages")?;
        }
        if package_sets.contains(&SystemPackageSet::Tailscale) {
            prepare_tailscale_apt_source(None)?;
        }

        let temporary_directory = if package_sets.contains(&SystemPackageSet::Headscale) {
            let directory = create_private_package_directory()?;
            let package_path = match download_headscale_deb(&directory) {
                Ok(path) => path,
                Err(error) => {
                    let _ = fs::remove_dir_all(&directory);
                    return Err(error);
                }
            };
            packages.remove("headscale");
            packages.insert(package_path.to_string_lossy().into_owned());
            Some(directory)
        } else {
            None
        };

        let result =
            run_apt_package_operation("install", &packages.iter().cloned().collect::<Vec<_>>());
        if let Some(directory) = temporary_directory {
            let _ = fs::remove_dir_all(directory);
        }
        result?;
    } else {
        run_apt_package_operation("remove", &packages.iter().cloned().collect::<Vec<_>>())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn run_apt_package_operation(action: &str, packages: &[String]) -> Result<()> {
    let mut command = system_command("/usr/bin/apt-get");
    command
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_LISTCHANGES_FRONTEND", "none")
        // Avoid failing immediately when another package manager is finishing an update.
        .args(["-o", "DPkg::Lock::Timeout=300"]);
    match action {
        "install" => command.args(["install", "--yes", "--no-install-recommends", "--"]),
        "remove" => command.args(["remove", "--yes", "--"]),
        "update" => command.arg("update"),
        _ => bail!("unsupported fixed APT package action"),
    };
    let output = command
        .args(packages)
        .output()
        .context("start the Debian APT package operation")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!(
                "APT exited with {} and returned no error details; inspect /var/log/apt/term.log",
                output.status
            );
        }
        let detail = detail.chars().take(1800).collect::<String>();
        bail!("APT exited with {}: {detail}", output.status);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn run_apt_package_operation_logged(
    action: &str,
    packages: &[String],
    operation_id: uuid::Uuid,
) -> Result<()> {
    use std::{sync::Mutex, thread};

    let path = system_package_log_path(operation_id);
    let log = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .context("open the active system package log")?;
    let metadata = log.metadata()?;
    let expected_gid = gid_for_user("homekhelper")?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != expected_gid
        || metadata.mode() & 0o777 != 0o640
    {
        bail!("system package log permissions are unsafe")
    }
    let mut command = system_command("/usr/bin/apt-get");
    command
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_LISTCHANGES_FRONTEND", "none")
        .args(["-o", "DPkg::Lock::Timeout=300"]);
    match action {
        "install" => command.args(["install", "--yes", "--no-install-recommends", "--"]),
        "remove" => command.args(["remove", "--yes", "--"]),
        "update" => command.arg("update"),
        _ => bail!("unsupported fixed APT package action"),
    };
    let mut child = command
        .args(packages)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start the Debian APT package operation")?;
    let stdout = child.stdout.take().context("capture APT stdout")?;
    let stderr = child.stderr.take().context("capture APT stderr")?;
    let log = Mutex::new(log);
    let status = thread::scope(|scope| {
        let stdout_reader = scope.spawn(|| copy_apt_stream(stdout, &log));
        let stderr_reader = scope.spawn(|| copy_apt_stream(stderr, &log));
        let status = child.wait().context("wait for APT package operation")?;
        stdout_reader
            .join()
            .map_err(|_| anyhow!("APT stdout reader panicked"))??;
        stderr_reader
            .join()
            .map_err(|_| anyhow!("APT stderr reader panicked"))??;
        Ok::<_, anyhow::Error>(status)
    })?;
    log.lock()
        .map_err(|_| anyhow!("system package log lock is unavailable"))?
        .flush()?;
    if !status.success() {
        bail!("APT exited with {status}; see the live operation log")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn copy_apt_stream(mut reader: impl Read, log: &Mutex<File>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        let mut log = log
            .lock()
            .map_err(|_| anyhow!("system package log lock is unavailable"))?;
        let current = log.metadata()?.size();
        if current < SYSTEM_PACKAGE_LOG_MAX_BYTES {
            let remaining = (SYSTEM_PACKAGE_LOG_MAX_BYTES - current) as usize;
            log.write_all(&buffer[..count.min(remaining)])?;
            log.flush()?;
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn system_package_log_path(operation_id: uuid::Uuid) -> PathBuf {
    Path::new(SYSTEM_PACKAGE_LOG_ROOT).join(format!("{operation_id}.log"))
}

#[cfg(target_os = "linux")]
pub(crate) fn create_system_package_log(operation_id: uuid::Uuid) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if operation_id.is_nil() {
        bail!("system package operation id is invalid")
    }
    let parent = Path::new("/run/homekhelper");
    let parent_metadata = fs::symlink_metadata(parent)?;
    let daemon_gid = gid_for_user("homekhelper")?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.gid() != daemon_gid
        || parent_metadata.mode() & 0o077 != 0o050
    {
        bail!("system package log parent is not safely restricted to the daemon")
    }
    let root = Path::new(SYSTEM_PACKAGE_LOG_ROOT);
    match fs::create_dir(root) {
        Ok(()) => {
            fs::set_permissions(root, fs::Permissions::from_mode(0o750))?;
            let c_root = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())?;
            // SAFETY: `c_root` is NUL-terminated, points inside the fixed /run/homekhelper
            // directory, and remains alive for this single ownership update.
            if unsafe { libc::chown(c_root.as_ptr(), 0, daemon_gid) } != 0 {
                let _ = fs::remove_dir(root);
                bail!(
                    "set system package log directory group: {}",
                    std::io::Error::last_os_error()
                )
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("create system package log directory"),
    }
    let directory_metadata = fs::symlink_metadata(root)?;
    if !directory_metadata.is_dir()
        || directory_metadata.file_type().is_symlink()
        || directory_metadata.uid() != 0
        || directory_metadata.gid() != daemon_gid
        || directory_metadata.mode() & 0o027 != 0
    {
        bail!("system package log directory permissions are unsafe")
    }
    let path = system_package_log_path(operation_id);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .context("create system package log")?;
    // SAFETY: `file` owns a live descriptor for the just-created, no-follow log file.
    if unsafe { libc::fchown(file.as_raw_fd(), 0, daemon_gid) } != 0 {
        let _ = fs::remove_file(&path);
        bail!(
            "set system package log group: {}",
            std::io::Error::last_os_error()
        )
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
pub(crate) fn append_system_package_log(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_data()?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn prepare_tailscale_apt_source(operation_id: Option<uuid::Uuid>) -> Result<()> {
    let release = fs::read_to_string("/etc/os-release").context("read Debian release")?;
    let codename = release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .map(|value| value.trim().trim_matches(['\"', '\'']))
        .context("Debian release has no VERSION_CODENAME")?;
    if !matches!(codename, "bookworm" | "trixie") {
        bail!("official Tailscale packages are currently enabled only for Debian 12 and 13")
    }

    let keyring_url = format!("https://pkgs.tailscale.com/stable/debian/{codename}.noarmor.gpg");
    let source_url =
        format!("https://pkgs.tailscale.com/stable/debian/{codename}.tailscale-keyring.list");
    let keyring_path = Path::new("/usr/share/keyrings/tailscale-archive-keyring.gpg");
    let source_path = Path::new("/etc/apt/sources.list.d/tailscale.list");
    let keyring = curl_https_bytes(&keyring_url, 1024 * 1024)?;
    if keyring.is_empty() {
        bail!("Tailscale returned an empty APT signing key")
    }
    let source = curl_https_bytes(&source_url, 16 * 1024)?;
    let source = String::from_utf8(source).context("Tailscale APT source is not UTF-8")?;
    let expected = format!(
        "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian {codename} main"
    );
    let entries = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    if entries.as_slice() != [expected.as_str()] {
        bail!("Tailscale returned an unexpected APT source definition")
    }
    write_root_owned_config_atomic(keyring_path, &keyring, 0o644)?;
    write_root_owned_config_atomic(source_path, format!("{expected}\n").as_bytes(), 0o644)?;
    let update = if let Some(operation_id) = operation_id {
        run_apt_package_operation_logged("update", &[], operation_id)
    } else {
        run_apt_package_operation("update", &[])
    };
    update.context("refresh APT indexes for the official Tailscale repository")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn create_private_package_directory() -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let parent = Path::new("/var/tmp");
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        bail!("temporary package directory parent is unsafe")
    }
    for _ in 0..4 {
        let directory = parent.join(format!("homekhelper-package-{}", uuid::Uuid::new_v4()));
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                let metadata = fs::symlink_metadata(&directory)?;
                if metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
                    let _ = fs::remove_dir(&directory);
                    bail!("temporary package directory permissions are unsafe")
                }
                return Ok(directory);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary package directory"),
        }
    }
    bail!("could not create a unique temporary package directory")
}

#[cfg(target_os = "linux")]
pub(crate) fn download_headscale_deb(directory: &Path) -> Result<PathBuf> {
    let metadata = curl_https_bytes(
        "https://api.github.com/repos/juanfont/headscale/releases/latest",
        1024 * 1024,
    )?;
    let release: serde_json::Value =
        serde_json::from_slice(&metadata).context("parse official Headscale release metadata")?;
    let tag = release
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .context("GitHub release has no tag name")?;
    let version = tag
        .strip_prefix('v')
        .context("invalid Headscale release tag")?;
    semver::Version::parse(version).context("invalid Headscale release version")?;
    let architecture = system_command("/usr/bin/dpkg")
        .args(["--print-architecture"])
        .output()
        .context("read Debian package architecture")?;
    if !architecture.status.success() {
        bail!("dpkg could not report the machine architecture")
    }
    let architecture = String::from_utf8_lossy(&architecture.stdout)
        .trim()
        .to_owned();
    if !matches!(architecture.as_str(), "amd64" | "arm64") {
        bail!("official Headscale Debian packages are available only for amd64 and arm64")
    }
    let asset_name = format!("headscale_{version}_linux_{architecture}.deb");
    let asset = release
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .and_then(|assets| {
            assets.iter().find(|asset| {
                asset.get("name").and_then(serde_json::Value::as_str) == Some(&asset_name)
            })
        })
        .context("official Headscale release has no Debian package for this architecture")?;
    let expected_digest = asset
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("GitHub release does not provide a SHA-256 digest for the Headscale package")?;
    if expected_digest.len() != 64 || !expected_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("GitHub provided an invalid Headscale package digest")
    }
    let url = asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .context("GitHub release asset has no download URL")?;
    let expected_url =
        format!("https://github.com/juanfont/headscale/releases/download/{tag}/{asset_name}");
    if url != expected_url {
        bail!("GitHub release returned an unexpected Headscale package URL")
    }
    let package_path = directory.join(&asset_name);
    curl_https_to_file(url, &package_path, 256 * 1024 * 1024)?;
    let digest = system_command("/usr/bin/sha256sum")
        .arg(&package_path)
        .output()
        .context("verify the downloaded Headscale package digest")?;
    if !digest.status.success()
        || String::from_utf8_lossy(&digest.stdout)
            .split_whitespace()
            .next()
            != Some(expected_digest)
    {
        let _ = fs::remove_file(&package_path);
        bail!("downloaded Headscale package does not match GitHub's SHA-256 digest")
    }
    Ok(package_path)
}

#[cfg(target_os = "linux")]
pub(crate) fn curl_https_bytes(url: &str, maximum_bytes: usize) -> Result<Vec<u8>> {
    let output = system_command("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            "--max-filesize",
            &maximum_bytes.to_string(),
            "--user-agent",
            "HomeKhelper system package manager",
            url,
        ])
        .output()
        .context("start fixed HTTPS download")?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        bail!(
            "HTTPS download failed: {}",
            message.trim().chars().take(600).collect::<String>()
        )
    }
    if output.stdout.len() > maximum_bytes {
        bail!("HTTPS response exceeds the allowed size")
    }
    Ok(output.stdout)
}

#[cfg(target_os = "linux")]
pub(crate) fn curl_https_to_file(url: &str, path: &Path, maximum_bytes: usize) -> Result<()> {
    let output = system_command("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "300",
            "--max-filesize",
            &maximum_bytes.to_string(),
            "--user-agent",
            "HomeKhelper system package manager",
            "--output",
        ])
        .arg(path)
        .arg(url)
        .output()
        .context("start fixed HTTPS package download")?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        bail!(
            "package download failed: {}",
            message.trim().chars().take(600).collect::<String>()
        )
    }
    let metadata = fs::symlink_metadata(path).context("inspect downloaded package")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum_bytes as u64
    {
        bail!("downloaded package is not a regular file within the size limit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn write_root_owned_config_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().context("configuration path has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("configuration directory is not safely root-owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            bail!("existing configuration file is not safely root-owned")
        }
        if fs::read(path)? == bytes {
            return Ok(());
        }
        bail!(
            "existing configuration differs; refusing to replace administrator-managed APT configuration"
        )
    }
    let temporary = parent.join(format!(".homekhelper-package-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
