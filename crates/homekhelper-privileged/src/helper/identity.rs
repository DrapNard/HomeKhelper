//! Identity.

use super::*;

pub(crate) fn samba_account_exists_in_listing(
    command_succeeded: bool,
    output: &BoundedCapture,
    username: &str,
) -> Result<bool> {
    if !command_succeeded {
        bail!("Samba passdb listing failed")
    }
    if output.exceeded {
        bail!("Samba passdb listing exceeds its output limit")
    }
    Ok(output.bytes.split(|byte| *byte == b'\n').any(|line| {
        line.iter()
            .position(|byte| *byte == b':')
            .is_some_and(|separator| &line[..separator] == username.as_bytes())
    }))
}

/// Check every backing Unix identity before changing any Samba passdb entry. The privileged
/// protocol accepts bounded batches, so discovering a missing later user must not leave earlier
/// accounts half-provisioned.
/// Apply a privileged Samba account batch as one recoverable passdb operation. Unix identities
/// and existing passdb state are read before the first mutation; if a later account fails, every
/// already-applied account is compensated in reverse order. The current account's callback is
/// responsible for compensating its own partial apply.
pub(crate) fn apply_samba_accounts_transactionally(
    accounts: &[SambaAccountApply],
    mut unix_user_exists: impl FnMut(&str) -> Result<bool>,
    mut account_exists: impl FnMut(&str) -> Result<bool>,
    mut apply_account: impl FnMut(&SambaAccountApply, bool) -> Result<()>,
    mut rollback_account: impl FnMut(&SambaAccountApply, bool) -> Result<()>,
) -> Result<()> {
    for account in accounts {
        if !unix_user_exists(&account.username)? {
            bail!("local account {} does not exist", account.username)
        }
    }
    let existed = accounts
        .iter()
        .map(|account| account_exists(&account.username))
        .collect::<Result<Vec<_>>>()?;

    let mut applied = Vec::with_capacity(accounts.len());
    for (account, existed) in accounts.iter().zip(existed) {
        if let Err(apply_error) = apply_account(account, existed) {
            let mut rollback_errors = Vec::new();
            for (previous, previous_existed) in applied.into_iter().rev() {
                if let Err(error) = rollback_account(previous, previous_existed) {
                    rollback_errors.push(format!("{}: {error:#}", previous.username));
                }
            }
            if rollback_errors.is_empty() {
                return Err(apply_error)
                    .context("Samba account batch failed; prior passdb changes were restored");
            }
            bail!(
                "Samba account batch failed ({apply_error:#}); rollback also failed: {}",
                rollback_errors.join("; ")
            )
        }
        applied.push((account, existed));
    }
    Ok(())
}

pub(crate) fn set_samba_password(username: &str, password: &str, is_new: bool) -> Result<()> {
    let mut command = system_command("/usr/bin/smbpasswd");
    if is_new {
        command.args(["-a", "-s", username]);
    } else {
        command.args(["-s", username]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba account password update")?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "clean up Samba password update without input",
        );
        bail!("open Samba password input")
    };
    let password_write = stdin
        .write_all(password.as_bytes())
        .and_then(|()| stdin.write_all(b"\n"))
        .and_then(|()| stdin.write_all(password.as_bytes()))
        .and_then(|()| stdin.write_all(b"\n"));
    drop(stdin);
    if let Err(error) = password_write {
        let _ = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "clean up Samba password update after input failure",
        );
        return Err(error).context("write Samba password input");
    }
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba account password update",
    )?;
    if !status.success() {
        bail!("Samba account password update failed")
    }
    Ok(())
}

pub(crate) fn set_samba_enabled_state(username: &str, enabled: bool) -> Result<()> {
    let action = if enabled { "-e" } else { "-d" };
    let mut child = system_command("/usr/bin/smbpasswd")
        .args([action, username])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba account state update")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba account state update",
    )?;
    if !status.success() {
        bail!("Samba account enabled state update failed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn unix_identity_marker(kind: &str, identity: &str) -> PathBuf {
    Path::new(UNIX_IDENTITY_ROOT).join(kind).join(identity)
}

#[cfg(target_os = "linux")]
pub(crate) fn unix_identity_is_managed(kind: &str, identity: &str) -> Result<bool> {
    let path = unix_identity_marker(kind, identity);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => bail!("HomeKhelper Unix identity marker is unsafe"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("inspect HomeKhelper Unix identity marker"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn mark_unix_identity_managed(kind: &str, identity: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory = Path::new(UNIX_IDENTITY_ROOT).join(kind);
    fs::create_dir_all(&directory).context("create HomeKhelper Unix identity registry")?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .context("secure HomeKhelper Unix identity registry")?;
    let marker = directory.join(identity);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&marker)
        .context("record managed Unix identity")?;
    file.write_all(identity.as_bytes())
        .context("write managed Unix identity marker")?;
    file.sync_all().context("sync Unix identity marker")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn local_unix_identity_exists(database: &str, name: &str) -> Result<bool> {
    let mut child = system_command("/usr/bin/getent")
        .args([database, name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start local Unix identity lookup")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "local Unix identity lookup",
    )?;
    if status.success() {
        Ok(true)
    } else if status.code() == Some(2) {
        Ok(false)
    } else {
        bail!("local Unix identity lookup failed")
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run_unix_identity_command(
    program: &str,
    arguments: &[&str],
    input: Option<&[u8]>,
    operation: &str,
) -> Result<()> {
    let mut command = system_command(program);
    command
        .args(arguments)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .with_context(|| format!("start {operation}"))?;
    if let Some(input) = input {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = wait_for_child_with_timeout(&mut child, Duration::ZERO, operation);
            bail!("open {operation} input")
        };
        if let Err(error) = stdin.write_all(input) {
            drop(stdin);
            let _ = wait_for_child_with_timeout(&mut child, Duration::ZERO, operation);
            return Err(error).with_context(|| format!("write {operation} input"));
        }
    }
    let status = wait_for_child_with_timeout(&mut child, SAMBA_ACCOUNT_COMMAND_TIMEOUT, operation)?;
    if !status.success() {
        bail!("{operation} failed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn provision_homekhelper_unix_user(account: &UnixUserApply) -> Result<()> {
    let username = account.username.as_str();
    let managed = unix_identity_is_managed("users", username)?;
    let exists = local_unix_identity_exists("passwd", username)?;
    if exists && !managed {
        validate_existing_unix_user_for_adoption(username)?;
        mark_unix_identity_managed("users", username)?;
    }
    if !exists {
        run_unix_identity_command(
            "/usr/sbin/useradd",
            &[
                "--create-home",
                "--home-dir",
                &format!("/home/{username}"),
                "--user-group",
                "--shell",
                "/bin/bash",
                "--comment",
                &account.display_name,
                "--",
                username,
            ],
            None,
            "HomeKhelper Unix account creation",
        )?;
        mark_unix_identity_managed("users", username)?;
    }
    let mut password_input = zeroize::Zeroizing::new(format!("{username}:{}\n", account.password));
    run_unix_identity_command(
        "/usr/sbin/chpasswd",
        &[],
        Some(password_input.as_bytes()),
        "HomeKhelper Unix password synchronization",
    )?;
    use zeroize::Zeroize;
    password_input.zeroize();
    run_unix_identity_command(
        "/usr/bin/usermod",
        &["--comment", &account.display_name, "--", username],
        None,
        "HomeKhelper Unix display-name synchronization",
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_homekhelper_unix_user_identity(
    username: &str,
    display_name: &str,
) -> Result<()> {
    let managed = unix_identity_is_managed("users", username)?;
    let exists = local_unix_identity_exists("passwd", username)?;
    if exists && !managed {
        validate_existing_unix_user_for_adoption(username)?;
        mark_unix_identity_managed("users", username)?;
    }
    if !exists {
        run_unix_identity_command(
            "/usr/sbin/useradd",
            &[
                "--create-home",
                "--home-dir",
                &format!("/home/{username}"),
                "--user-group",
                "--shell",
                "/bin/bash",
                "--password",
                "!",
                "--comment",
                display_name,
                "--",
                username,
            ],
            None,
            "HomeKhelper external Unix account creation",
        )?;
        mark_unix_identity_managed("users", username)?;
    }
    run_unix_identity_command(
        "/usr/bin/usermod",
        &["--comment", display_name, "--", username],
        None,
        "HomeKhelper Unix display-name synchronization",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_existing_unix_user_for_adoption(username: &str) -> Result<()> {
    let mut child = system_command("/usr/bin/getent")
        .args(["passwd", username])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("inspect existing Unix account before adoption")?;
    let mut stdout = child
        .stdout
        .take()
        .context("read existing Unix account identity")?;
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout
            .by_ref()
            .take(4097)
            .read_to_end(&mut output)
            .map(|_| output)
    });
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "existing Unix account inspection",
    );
    let output = reader
        .join()
        .map_err(|_| anyhow!("existing Unix account reader stopped"))?
        .context("read existing Unix account identity")?;
    if !status?.success() || output.len() > 4096 {
        bail!("could not safely inspect the existing Unix account")
    }
    let entry = std::str::from_utf8(&output)
        .context("existing Unix account entry is not valid UTF-8")?
        .trim_end_matches('\n');
    let fields = entry.split(':').collect::<Vec<_>>();
    if fields.len() != 7 || fields[0] != username {
        bail!("existing Unix account entry is malformed")
    }
    let uid = fields[2]
        .parse::<u32>()
        .context("existing Unix account UID is invalid")?;
    if uid < 1000 || uid == 65_534 {
        bail!("system Unix accounts cannot be adopted")
    }
    if !fields[5].starts_with('/') || fields[5] == "/" || !fields[6].starts_with('/') {
        bail!("Unix accounts without a regular home and login shell cannot be adopted")
    }
    let shell = fields[6];
    if [
        "/usr/sbin/nologin",
        "/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
    ]
    .contains(&shell)
    {
        bail!("non-interactive Unix accounts cannot be adopted")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_homekhelper_unix_group(name: &str) -> Result<String> {
    let group = resolve_homekhelper_unix_group_name(name)?;
    let managed = unix_identity_is_managed("groups", &group)?;
    let exists = local_unix_identity_exists("group", &group)?;
    if exists && !managed {
        mark_unix_identity_managed("groups", &group)?;
    }
    if !exists {
        run_unix_identity_command(
            "/usr/sbin/groupadd",
            &["--", &group],
            None,
            "HomeKhelper Unix group creation",
        )?;
        mark_unix_identity_managed("groups", &group)?;
    }
    Ok(group)
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_homekhelper_unix_group_name(name: &str) -> Result<String> {
    let current = homekhelper_unix_group_name(name)?;
    let legacy_digest = Sha256::digest(name.as_bytes());
    let legacy = format!("hk-{}", hex::encode(&legacy_digest[..12]));
    if current != legacy
        && unix_identity_is_managed("groups", &legacy)?
        && local_unix_identity_exists("group", &legacy)?
    {
        return Ok(legacy);
    }
    Ok(current)
}

#[cfg(target_os = "linux")]
pub(crate) fn remove_homekhelper_unix_group(name: &str) -> Result<()> {
    let group = resolve_homekhelper_unix_group_name(name)?;
    if !unix_identity_is_managed("groups", &group)? {
        if local_unix_identity_exists("group", &group)? {
            bail!("the derived Unix group exists outside HomeKhelper")
        }
        return Ok(());
    }
    if local_unix_identity_exists("group", &group)? {
        run_unix_identity_command(
            "/usr/sbin/groupdel",
            &["--", &group],
            None,
            "HomeKhelper Unix group removal",
        )?;
    }
    fs::remove_file(unix_identity_marker("groups", &group))
        .context("remove HomeKhelper Unix group registry marker")
}

#[cfg(target_os = "linux")]
pub(crate) fn set_homekhelper_unix_membership(
    username: &str,
    name: &str,
    member: bool,
) -> Result<()> {
    if !unix_identity_is_managed("users", username)? {
        bail!("Unix account is not managed by HomeKhelper")
    }
    let group = ensure_homekhelper_unix_group(name)?;
    let child = system_command("/usr/bin/getent")
        .args(["group", &group])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("read HomeKhelper Unix group membership")?;
    let output = child
        .wait_with_output()
        .context("finish Unix group membership lookup")?;
    if !output.status.success() || output.stdout.len() > 8192 {
        bail!("could not inspect HomeKhelper Unix group membership")
    }
    let text = std::str::from_utf8(&output.stdout).context("Unix group lookup is not UTF-8")?;
    let members = text
        .trim_end()
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .split(',')
        .filter(|value| !value.is_empty());
    let exists = members.into_iter().any(|value| value == username);
    if exists == member {
        return Ok(());
    }
    let action = if member { "-a" } else { "-d" };
    run_unix_identity_command(
        "/usr/sbin/gpasswd",
        &[action, username, &group],
        None,
        "HomeKhelper Unix group membership update",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn open_unix_directory(path: &Path) -> Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: path is a NUL-terminated validated absolute path. open returns a new descriptor
    // which is immediately wrapped in OwnedFd and opened without following a final symlink.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open Unix account directory");
    }
    // SAFETY: open returned a new descriptor owned by this function.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
pub(crate) fn open_unix_directory_at(parent: std::os::fd::RawFd, name: &str) -> Result<OwnedFd> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: parent is an open directory descriptor, name is one validated component, and the
    // flags require a directory and reject symlinks. The returned descriptor is uniquely owned.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open Unix account subdirectory");
    }
    // SAFETY: openat returned a new descriptor owned by this function.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
pub(crate) fn install_homekhelper_ssh_key(username: &str, public_key: &str) -> Result<()> {
    use std::io::{Read, Write};

    if !unix_identity_is_managed("users", username)? {
        bail!("Unix account is not managed by HomeKhelper")
    }
    let lookup = system_command("/usr/bin/getent")
        .args(["passwd", username])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("look up HomeKhelper Unix account ownership")?;
    let output = lookup
        .wait_with_output()
        .context("read HomeKhelper Unix account ownership")?;
    if !output.status.success() || output.stdout.len() > 4096 {
        bail!("could not resolve HomeKhelper Unix account ownership")
    }
    let entry = std::str::from_utf8(&output.stdout)
        .context("Unix account record is not UTF-8")?
        .trim_end();
    let fields = entry.split(':').collect::<Vec<_>>();
    if fields.len() != 7 || fields[0] != username || fields[5] != format!("/home/{username}") {
        bail!("HomeKhelper Unix account home directory does not match its managed path")
    }
    let uid = fields[2].parse::<libc::uid_t>()?;
    let gid = fields[3].parse::<libc::gid_t>()?;
    let home = open_unix_directory(Path::new("/home"))?;
    let user_home = open_unix_directory_at(home.as_raw_fd(), username)?;
    // SAFETY: user_home is an open directory descriptor owned by this function.
    let mkdir_result = unsafe { libc::mkdirat(user_home.as_raw_fd(), c".ssh".as_ptr(), 0o700) };
    if mkdir_result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error).context("create account SSH configuration directory");
        }
    }
    let ssh_directory = open_unix_directory_at(user_home.as_raw_fd(), ".ssh")?;
    // SAFETY: ssh_directory is an open directory descriptor; ownership is assigned to the
    // resolved managed account, and the directory mode is fixed to owner-only access.
    if unsafe { libc::fchown(ssh_directory.as_raw_fd(), uid, gid) } != 0
        // SAFETY: ssh_directory is an open directory descriptor; mode is fixed to owner-only access.
        || unsafe { libc::fchmod(ssh_directory.as_raw_fd(), 0o700) } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("secure account SSH configuration directory");
    }

    let mut contents = String::new();
    let authorized_name = std::ffi::CString::new("authorized_keys")?;
    // SAFETY: ssh_directory is an open directory and the fixed filename cannot escape it. The
    // O_NOFOLLOW flag prevents reading a user-created symlink as root.
    let existing_fd = unsafe {
        libc::openat(
            ssh_directory.as_raw_fd(),
            authorized_name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if existing_fd >= 0 {
        // SAFETY: openat returned a new descriptor owned by this function.
        let mut existing = unsafe { File::from_raw_fd(existing_fd) };
        let metadata = existing.metadata()?;
        if !metadata.is_file() || metadata.len() > 256 * 1024 {
            bail!("account authorized_keys is not a bounded regular file")
        }
        existing
            .read_to_string(&mut contents)
            .context("read account SSH authorization file")?;
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).context("open account SSH authorization file");
        }
    }
    let managed_comment = format!("homekhelper:{username}");
    let mut retained = contents
        .lines()
        .filter(|line| line.split_ascii_whitespace().last() != Some(managed_comment.as_str()))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut key_fields = public_key.split_ascii_whitespace();
    let (Some(key_type), Some(encoded_key)) = (key_fields.next(), key_fields.next()) else {
        bail!("HomeKhelper SSH public key is malformed")
    };
    retained.push(format!("{key_type} {encoded_key} {managed_comment}"));
    let mut data = retained.join("\n");
    data.push('\n');

    let temp_name = format!(".authorized_keys.{}.tmp", uuid::Uuid::new_v4());
    let temp_c = std::ffi::CString::new(temp_name.as_str())?;
    // SAFETY: ssh_directory is a pinned directory descriptor, temp_name is a single random
    // component, and O_EXCL|O_NOFOLLOW prevents replacing an attacker-created path.
    let temp_fd = unsafe {
        libc::openat(
            ssh_directory.as_raw_fd(),
            temp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if temp_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("stage managed SSH key");
    }
    // SAFETY: openat returned a new descriptor owned by this function.
    let mut temp = unsafe { File::from_raw_fd(temp_fd) };
    // SAFETY: the open file descriptor refers to the freshly created private temporary file.
    if unsafe { libc::fchown(temp.as_raw_fd(), uid, gid) } != 0
        // SAFETY: temp is an open descriptor to the freshly created private temporary file.
        || unsafe { libc::fchmod(temp.as_raw_fd(), 0o600) } != 0
    {
        return Err(std::io::Error::last_os_error()).context("secure managed SSH key file");
    }
    temp.write_all(data.as_bytes())?;
    temp.sync_all()?;
    drop(temp);
    // SAFETY: both names are fixed/single components relative to the same pinned directory.
    if unsafe {
        libc::renameat(
            ssh_directory.as_raw_fd(),
            temp_c.as_ptr(),
            ssh_directory.as_raw_fd(),
            authorized_name.as_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("activate managed SSH key");
    }
    // SAFETY: ssh_directory is an open directory descriptor, so this persists the rename.
    if unsafe { libc::fsync(ssh_directory.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("sync managed SSH key directory");
    }
    Ok(())
}

pub(crate) fn run_samba_command(command: &mut Command, operation: &str) -> Result<()> {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("start {operation}"))?;
    let status = wait_for_child_with_timeout(&mut child, SAMBA_ACCOUNT_COMMAND_TIMEOUT, operation)?;
    if !status.success() {
        bail!("{operation} failed")
    }
    Ok(())
}

pub(crate) fn remove_samba_passdb_entry(username: &str) -> Result<()> {
    let mut child = system_command("/usr/bin/pdbedit")
        .args(["-x", username])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba passdb account removal")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba passdb account removal",
    )?;
    if !status.success() {
        bail!("remove Samba passdb account failed")
    }
    Ok(())
}

/// Remove a newly created passdb entry only if it exists. `smbpasswd -a` can fail before it
/// creates anything, so asking `pdbedit -x` to remove a nonexistent account is not a successful
/// compensation. A listing error still fails closed instead of assuming the account is absent.
pub(crate) fn remove_new_samba_account_if_present(
    username: &str,
    mut account_exists: impl FnMut(&str) -> Result<bool>,
    mut remove_account: impl FnMut(&str) -> Result<()>,
) -> Result<bool> {
    if !account_exists(username)? {
        return Ok(false);
    }
    remove_account(username)?;
    Ok(true)
}

/// Apply one account's passdb state as a small transaction. Creating accounts is compensated by
/// removing a partial passdb entry. Rotations require the prior SecretStore password so a failed
/// service reload can restore the old credential without ever serializing it to disk.
pub(crate) fn apply_samba_account_with_compensation(
    account: &SambaAccountApply,
    existed: bool,
    mut set_password: impl FnMut(&str, bool) -> Result<()>,
    mut set_enabled: impl FnMut(bool) -> Result<()>,
    mut reload: impl FnMut() -> Result<()>,
    mut remove_new: impl FnMut() -> Result<bool>,
) -> Result<()> {
    if existed && account.previous_password.is_none() {
        bail!("rotating an existing Samba account requires its prior SecretStore credential")
    }
    if existed && account.previous_enabled.is_none() {
        bail!("rotating an existing Samba account requires its prior enabled state")
    }

    let apply = set_password(&account.password, !existed)
        .and_then(|()| set_enabled(account.enabled))
        .and_then(|()| reload());
    let Err(apply_error) = apply else {
        return Ok(());
    };

    let rollback = if existed {
        let old_password = account.previous_password.as_deref().unwrap_or_default();
        let old_enabled = account.previous_enabled.unwrap_or(true);
        set_password(old_password, false)
            .and_then(|()| set_enabled(old_enabled))
            .and_then(|()| reload())
    } else {
        remove_new().and_then(|removed| if removed { reload() } else { Ok(()) })
    };
    match rollback {
        Ok(()) => Err(apply_error).context("Samba account apply failed; previous passdb state restored"),
        Err(rollback_error) => Err(apply_error).context(format!(
            "Samba account apply failed and passdb/service compensation also failed: {rollback_error:#}"
        )),
    }
}

pub(crate) fn set_samba_account_enabled_with_compensation(
    previous_enabled: bool,
    enabled: bool,
    mut set_enabled: impl FnMut(bool) -> Result<()>,
    mut reload: impl FnMut() -> Result<()>,
) -> Result<()> {
    let apply = set_enabled(enabled).and_then(|()| reload());
    let Err(apply_error) = apply else {
        return Ok(());
    };
    match set_enabled(previous_enabled).and_then(|()| reload()) {
        Ok(()) => Err(apply_error).context("Samba service reload failed; previous account state restored"),
        Err(rollback_error) => Err(apply_error).context(format!(
            "Samba account state apply failed and service compensation also failed: {rollback_error:#}"
        )),
    }
}
