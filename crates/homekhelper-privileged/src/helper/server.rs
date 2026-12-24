//! Server.

use super::*;

/// The privileged helper, not the daemon, decides whether the optional service should run. This
/// revalidates the typed file written by the helper and makes an empty configuration a stop
/// request, so a removed final share cannot leave a stale listener behind.
pub(crate) fn webdav_sidecar_should_run(configuration: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(configuration)
        .with_context(|| format!("inspect WebDAV configuration {}", configuration.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("WebDAV configuration must be a regular file")
    }
    let shares: Vec<ShareDefinition> = serde_json::from_slice(&fs::read(configuration)?)
        .context("WebDAV configuration is not typed share JSON")?;
    if shares
        .iter()
        .any(|share| share.provider != ShareProvider::Webdav)
    {
        bail!("WebDAV configuration contains a non-WebDAV share")
    }
    Ok(!shares.is_empty())
}

pub(crate) fn bind_socket(path: &Path, allowed_gid: libc::gid_t) -> Result<UnixListener> {
    let socket_path = path.to_path_buf();
    let parent = socket_path
        .parent()
        .context("privileged socket must have a parent directory")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged socket directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("privileged socket parent must be a real directory")
    }
    match fs::symlink_metadata(&socket_path) {
        Ok(existing) if existing.file_type().is_socket() => fs::remove_file(&socket_path)?,
        Ok(_) => bail!("refusing to replace a non-socket privileged socket path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket_path).context("bind privileged Unix socket")?;
    // The helper remains root-owned; only the daemon account's primary group receives connect
    // permission. Peer credentials are independently verified for every request.
    let path = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: `path` is NUL-terminated and remains alive for the complete libc call.
    if unsafe { libc::chown(path.as_ptr(), 0, allowed_gid) } != 0 {
        bail!(
            "set privileged socket ownership: {}",
            std::io::Error::last_os_error()
        )
    }
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
        .context("restrict privileged Unix socket permissions")?;
    Ok(listener)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn uid_for_user(name: &str) -> Result<libc::uid_t> {
    if name.is_empty() || name.len() > 256 || name.as_bytes().contains(&0) {
        bail!("allowed daemon account name is invalid")
    }
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // Safety: `name` is a NUL-terminated CString; getpwnam reads it during this call. The helper
    // resolves the account once at startup and never retains the returned libc-owned pointer.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // Safety: getpwnam returned a non-null passwd structure valid until the next libc lookup.
    Ok(unsafe { (*entry).pw_uid })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn gid_for_user(name: &str) -> Result<libc::gid_t> {
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // SAFETY: `name` is a NUL-terminated CString used only for this libc lookup.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // SAFETY: the passwd result is valid until the next libc account lookup.
    Ok(unsafe { (*entry).pw_gid })
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_identity(stream: &UnixStream) -> Result<(libc::uid_t, libc::gid_t)> {
    // SAFETY: `libc::ucred` is a plain C credentials struct; zero is a valid initial buffer for
    // `getsockopt`, which fills every field before this value is observed.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // Safety: all pointers refer to writable local values of the supplied sizes; `stream` owns a
    // valid Unix socket file descriptor for the duration of this call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if status != 0 || length != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
        let error = std::io::Error::last_os_error();
        bail!(
            "could not read Unix socket peer credentials (status {status}, length {length}, error {error})"
        )
    }
    Ok((credentials.uid, credentials.gid))
}

#[cfg(target_os = "macos")]
pub(crate) fn peer_identity(stream: &UnixStream) -> Result<(libc::uid_t, libc::gid_t)> {
    let mut uid = 0;
    let mut gid = 0;
    // Safety: `stream` owns a valid Unix socket descriptor and both output pointers are valid
    // for the duration of `getpeereid`. macOS fills the effective credentials atomically.
    let status = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if status != 0 {
        bail!(
            "could not read Unix socket peer credentials: {}",
            std::io::Error::last_os_error()
        )
    }
    Ok((uid, gid))
}

pub(crate) fn authorize_peer_identity(
    peer_uid: libc::uid_t,
    peer_gid: libc::gid_t,
    allowed_uid: libc::uid_t,
    allowed_gid: libc::gid_t,
) -> Result<()> {
    if peer_uid != allowed_uid || peer_gid != allowed_gid {
        bail!("privileged helper caller is not the configured daemon identity")
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn uid_for_user(_: &str) -> Result<u32> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn peer_identity(_: &UnixStream) -> Result<(u32, u32)> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(target_os = "linux")]
pub(crate) fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(LinuxActions::default())
}

#[cfg(target_os = "macos")]
pub(crate) fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(MacosActions)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(UnsupportedActions)
}

pub(crate) fn serve_connection(
    stream: &mut UnixStream,
    allowed_uid: libc::uid_t,
    allowed_gid: libc::gid_t,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) {
    let request_started_at = Instant::now();
    let mut is_openvscode = false;
    let mut podman_runtime_change_prepared = false;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match peer_identity(stream) {
        Ok((uid, gid)) => match authorize_peer_identity(uid, gid, allowed_uid, allowed_gid) {
            Ok(()) => match request_from_reader(stream) {
                Ok(request) => {
                    is_openvscode = matches!(request, PrivilegedRequest::OpenVsCode { .. });
                    podman_runtime_change_prepared =
                        matches!(&request, PrivilegedRequest::SetPodmanRuntimeEnabled { .. });
                    let response = handle_request(&request, paths, actions);
                    if is_openvscode {
                        eprintln!(
                            "OpenVSCode helper response prepared outcome={} elapsed_ms={}",
                            if matches!(&response, PrivilegedResponse::Rejected { .. }) {
                                "rejected"
                            } else {
                                "ready"
                            },
                            request_started_at.elapsed().as_millis()
                        );
                        if let PrivilegedResponse::Rejected { message } = &response {
                            let detail = redact_openvscode_diagnostic(message);
                            eprintln!("OpenVSCode helper request rejected: {detail}");
                        }
                    }
                    response
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: error.to_string(),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: error.to_string(),
            },
        },
        Err(_) => PrivilegedResponse::Rejected {
            message: "could not verify privileged helper caller".into(),
        },
    };
    let should_restart_after_reply =
        podman_runtime_change_prepared && matches!(&response, PrivilegedResponse::Applied);
    if should_restart_after_reply {
        let restart_result = write_reply_then_or_restart(stream, &response, || {
            // Let the daemon return from the helper RPC and flush its browser response before
            // systemd stops it. The browser still confirms the new state with a fresh query.
            std::thread::sleep(Duration::from_secs(2));
            if let Err(error) = actions.restart_homekhelper_after_podman_runtime_change() {
                eprintln!(
                    "HomeKhelper Podman runtime restart failed and was rolled back: {error:#}"
                );
            }
        });
        if let Err(error) = restart_result {
            eprintln!("Could not send Podman runtime helper response: {error:#}");
        }
        return;
    }
    if let Ok(response) = serde_json::to_vec(&response) {
        let write_started_at = Instant::now();
        let write_result = stream.write_all(&response);
        if is_openvscode {
            eprintln!(
                "OpenVSCode helper response write outcome={} bytes={} elapsed_ms={}",
                if write_result.is_ok() {
                    "success"
                } else {
                    "error"
                },
                response.len(),
                write_started_at.elapsed().as_millis()
            );
        }
        if write_result.is_ok() && is_openvscode {
            let shutdown_result = stream.shutdown(std::net::Shutdown::Write);
            eprintln!(
                "OpenVSCode helper response EOF outcome={}",
                if shutdown_result.is_ok() {
                    "success"
                } else {
                    "error"
                }
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn write_reply_then(
    stream: &mut UnixStream,
    response: &PrivilegedResponse,
    after_reply: impl FnOnce(),
) -> Result<()> {
    let response = serde_json::to_vec(response).context("serialize privileged helper response")?;
    stream
        .write_all(&response)
        .context("write privileged helper response")?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .context("close privileged helper response")?;
    after_reply();
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn write_reply_then_or_restart(
    stream: &mut UnixStream,
    response: &PrivilegedResponse,
    after_reply: impl FnOnce(),
) -> Result<()> {
    let mut after_reply = Some(after_reply);
    let result = write_reply_then(stream, response, || {
        after_reply
            .take()
            .expect("restart callback runs at most once")();
    });
    if result.is_err()
        && let Some(restart) = after_reply.take()
    {
        // A caller disconnect after the helper accepted the request must not strand a changed
        // drop-in in an uncommitted state. Complete the transaction; the UI reconciles by status.
        restart();
    }
    result
}

pub(crate) fn serve(socket: &Path, allowed_user: &str) -> Result<()> {
    let allowed_uid = uid_for_user(allowed_user)?;
    let allowed_gid = gid_for_user(allowed_user)?;
    #[cfg(target_os = "linux")]
    if let Err(error) = recover_pending_container_snapshot_quiescence() {
        eprintln!(
            "HomeKhelper container snapshot recovery remains pending; exact workload operations will fail closed: {error:#}"
        );
    }
    #[cfg(target_os = "macos")]
    prepare_macos_socket_directory(socket)?;
    let listener = bind_socket(socket, allowed_gid)?;
    let paths = HelperPaths {
        openvscode_uid: allowed_uid,
        openvscode_gid: allowed_gid,
        ..HelperPaths::default()
    };
    let actions = platform_actions();
    loop {
        let (mut stream, _) = listener
            .accept()
            .context("accept privileged socket request")?;
        serve_connection(
            &mut stream,
            allowed_uid,
            allowed_gid,
            &paths,
            actions.as_ref(),
        );
    }
}

/// Restore mounts registered by the storage provider during helper startup. A missing or
/// replaced device must not prevent the daemon/helper from starting; recovery itself verifies
/// the root-owned record and live block identity before asking systemd to mount anything.
#[cfg(target_os = "linux")]
pub(crate) fn reconcile_registered_storage_mounts(
    mounts: &BTreeMap<String, StorageMountRecord>,
    mount_root: &Path,
    mut recover: impl FnMut(
        &homekhelper_privileged::StorageMountRecoveryCommand,
    ) -> Result<(PathBuf, bool)>,
) -> Vec<(String, Result<(PathBuf, bool)>)> {
    mounts
        .iter()
        .map(|(id, record)| {
            let result = validate_storage_mount_record(id, record, mount_root).and_then(|()| {
                let command =
                    homekhelper_privileged::StorageMountRecoveryCommand { id: id.clone() };
                recover(&command)
            });
            (id.clone(), result)
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_registered_storage_mounts() {
    let mounts = match read_storage_mount_registry() {
        Ok(mounts) => mounts,
        Err(error) => {
            eprintln!("HomeKhelper storage auto-restore skipped: {error:#}");
            return;
        }
    };
    for (id, result) in reconcile_registered_storage_mounts(
        &mounts,
        Path::new(STORAGE_MOUNT_ROOT),
        recover_managed_storage_mount,
    ) {
        if let Err(error) = result {
            eprintln!("HomeKhelper storage auto-restore failed for {id}: {error:#}");
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_registered_external_firewall() {
    let result = read_persisted_firewall_bindings(Path::new(EXTERNAL_FIREWALL_STATE_FILE), true)
        .and_then(|bindings| apply_external_firewall_live(&bindings));
    if let Err(error) = result {
        eprintln!("HomeKhelper external firewall restore skipped: {error:#}");
    }
    let nft_state = Path::new(EXTERNAL_NFTABLES_STATE_FILE);
    if nft_state.exists() {
        let result = read_persisted_firewall_bindings(nft_state, true)
            .and_then(|bindings| apply_external_nftables_live(&bindings));
        if let Err(error) = result {
            eprintln!("HomeKhelper nftables external firewall restore skipped: {error:#}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn restore_registered_storage_mounts() {}

#[cfg(not(target_os = "linux"))]
pub(crate) fn restore_registered_external_firewall() {}
