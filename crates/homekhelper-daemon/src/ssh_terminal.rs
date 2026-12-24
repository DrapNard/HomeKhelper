//! Browser SSH terminal provider. It stores host metadata in SQLite and private keys only in the
//! platform SecretStore. Every session uses a fresh strict known_hosts file and a local PTY.
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_api::{SshTerminalConnection, SshTerminalController, SshTerminalTarget};
use homekhelper_auth::Subject;
use homekhelper_plugin_api::{InvocationAuthorizer, TrustedPolicyContext};
use homekhelper_privileged::{
    MAX_REQUEST_BYTES, PrivilegedRequest, PrivilegedResponse, UnixUserApply,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write as _},
    net::{IpAddr, SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    fs::File as TokioFile,
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
};
use zeroize::Zeroizing;

const TARGET_NAMESPACE: &str = "ssh.terminal";
const TARGET_KEY: &str = "targets.v1";
const SECRET_NAMESPACE: &str = "ssh.terminal.keys";
const MAX_TARGETS: usize = 64;
const MAX_PRIVATE_KEY_BYTES: usize = 64 * 1024;
const MAX_SSH_SCAN_BYTES: usize = 64 * 1024;
const MAX_TERMINAL_COLUMNS: u16 = 240;
const MAX_TERMINAL_ROWS: u16 = 120;
const MAX_ACTIVE_TERMINALS: usize = 4;

#[derive(Clone)]
pub struct SshTerminalService {
    state: StateStore,
    secrets: Arc<dyn SecretStore>,
    helper_socket: PathBuf,
    ssh: PathBuf,
    keyscan: PathBuf,
    keygen: PathBuf,
    mutation: Arc<Mutex<()>>,
    sessions: Arc<Semaphore>,
}

impl SshTerminalService {
    pub fn new(state: StateStore, secrets: Arc<dyn SecretStore>, helper_socket: PathBuf) -> Self {
        let ssh = PathBuf::from("/usr/bin/ssh");
        let keyscan = PathBuf::from("/usr/bin/ssh-keyscan");
        let keygen = PathBuf::from("/usr/bin/ssh-keygen");
        Self {
            state,
            secrets,
            helper_socket,
            ssh,
            keyscan,
            keygen,
            mutation: Arc::new(Mutex::new(())),
            sessions: Arc::new(Semaphore::new(MAX_ACTIVE_TERMINALS)),
        }
    }

    fn targets(&self) -> Result<Vec<SshTerminalTarget>> {
        let Some(raw) = self.state.get(TARGET_NAMESPACE, TARGET_KEY)? else {
            return Ok(Vec::new());
        };
        let targets: Vec<SshTerminalTarget> =
            serde_json::from_str(&raw).context("stored SSH target registry is invalid")?;
        if targets.len() > MAX_TARGETS
            || targets
                .iter()
                .any(|target| validate_target(target).is_err())
        {
            bail!("stored SSH target registry failed validation")
        }
        Ok(targets)
    }

    async fn scan_host(&self, target: &SshTerminalTarget) -> Result<String> {
        validate_target(target)?;
        let output = tokio::time::timeout(
            Duration::from_secs(12),
            Command::new(&self.keyscan)
                .arg("-T")
                .arg("8")
                .arg("-p")
                .arg(target.port.to_string())
                .arg("-t")
                .arg("ed25519,ecdsa,rsa")
                .arg(&target.host)
                .output(),
        )
        .await
        .context("SSH host-key scan timed out")??;
        if !output.status.success() && output.stdout.is_empty() {
            bail!("SSH host-key scan failed")
        }
        if output.stdout.len() > MAX_SSH_SCAN_BYTES {
            bail!("SSH host-key scan exceeded its output limit")
        }
        let text = std::str::from_utf8(&output.stdout).context("SSH host key is not UTF-8")?;
        for line in text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        {
            let mut fields = line.split_ascii_whitespace();
            let (Some(_host), Some(key_type), Some(encoded_key), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if !matches!(key_type, "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa")
                || encoded_key.len() > 16 * 1024
                || !encoded_key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            {
                continue;
            }
            let fingerprint = self.fingerprint(key_type, encoded_key).await?;
            if fingerprint == target.host_fingerprint {
                let known_host = if target.port == 22 {
                    target.host.clone()
                } else {
                    format!("[{}]:{}", target.host, target.port)
                };
                return Ok(format!("{known_host} {key_type} {encoded_key}\n"));
            }
        }
        bail!("the SSH host key does not match the fingerprint saved for this target")
    }

    async fn fingerprint(&self, key_type: &str, encoded_key: &str) -> Result<String> {
        let mut child = Command::new(&self.keygen)
            .args(["-lf", "-", "-E", "sha256"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("start SSH host-key fingerprint verifier")?;
        let mut stdin = child
            .stdin
            .take()
            .context("SSH verifier stdin unavailable")?;
        stdin
            .write_all(format!("{key_type} {encoded_key}\n").as_bytes())
            .await?;
        drop(stdin);
        let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .context("SSH host-key fingerprint verifier timed out")??;
        if !output.status.success() || output.stdout.len() > 4096 {
            bail!("SSH host-key fingerprint could not be verified")
        }
        let output = std::str::from_utf8(&output.stdout)?;
        output
            .split_ascii_whitespace()
            .find(|part| part.starts_with("SHA256:"))
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("SSH fingerprint verifier returned no SHA-256 fingerprint"))
    }

    async fn local_host_key(&self) -> Result<(String, String)> {
        let output = tokio::time::timeout(
            Duration::from_secs(12),
            Command::new(&self.keyscan)
                .args(["-T", "8", "-p", "22", "-t", "ed25519", "127.0.0.1"])
                .output(),
        )
        .await
        .context("local SSH host-key scan timed out")??;
        if output.stdout.len() > MAX_SSH_SCAN_BYTES {
            bail!("local SSH host-key scan exceeded its size limit")
        }
        let text =
            std::str::from_utf8(&output.stdout).context("local SSH host key is not UTF-8")?;
        for line in text.lines() {
            let mut fields = line.split_ascii_whitespace();
            let (Some(_), Some("ssh-ed25519"), Some(encoded), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let fingerprint = self.fingerprint("ssh-ed25519", encoded).await?;
            let pinned = self.state.get(TARGET_NAMESPACE, "local-host-key.v1")?;
            if pinned.as_deref().is_some_and(|saved| saved != fingerprint) {
                bail!(
                    "the local SSH host key changed; an administrator must review and reset the pin"
                )
            }
            if pinned.is_none() {
                self.state
                    .put(TARGET_NAMESPACE, "local-host-key.v1", &fingerprint)?;
            }
            return Ok((fingerprint, format!("127.0.0.1 ssh-ed25519 {encoded}\n")));
        }
        bail!("no local SSH server with an Ed25519 host key is available on port 22")
    }

    async fn local_ssh_identity(&self, username: &str) -> Result<Zeroizing<Vec<u8>>> {
        let secret_name = format!("local:{username}");
        if let Some(private_key) = self
            .secrets
            .get(SECRET_NAMESPACE, &secret_name)
            .await?
            .map(Zeroizing::new)
        {
            let public_key = derive_public_key(&self.keygen, &private_key).await?;
            self.install_local_public_key(username, public_key).await?;
            return Ok(private_key);
        }

        let directory = create_private_temp_dir()?;
        let key_path = directory.join("identity");
        let result = async {
            let output = tokio::time::timeout(
                Duration::from_secs(12),
                Command::new(&self.keygen)
                    .args(["-q", "-t", "ed25519", "-N", "", "-C"])
                    .arg(format!("homekhelper:{username}"))
                    .arg("-f")
                    .arg(&key_path)
                    .output(),
            )
            .await
            .context("SSH key generation timed out")??;
            if !output.status.success() {
                bail!("could not create the HomeKhelper SSH key")
            }
            let private_key = Zeroizing::new(fs::read(&key_path)?);
            let public_key = fs::read_to_string(key_path.with_extension("pub"))?;
            let public_key = validate_local_generated_public_key(&public_key, username)?;
            self.secrets
                .put(SECRET_NAMESPACE, &secret_name, &private_key)
                .await
                .context("store HomeKhelper SSH private key in SecretStore")?;
            self.install_local_public_key(username, public_key).await?;
            Ok(private_key)
        }
        .await;
        let _ = fs::remove_dir_all(directory);
        result
    }

    async fn install_local_public_key(&self, username: &str, public_key: String) -> Result<()> {
        let socket = self.helper_socket.clone();
        let username = username.to_owned();
        tokio::task::spawn_blocking(move || {
            helper_apply(
                &socket,
                PrivilegedRequest::SetUnixSshPublicKey {
                    username,
                    public_key,
                },
            )
        })
        .await
        .context("SSH public-key helper task stopped")??;
        Ok(())
    }
}

#[async_trait]
impl SshTerminalController for SshTerminalService {
    async fn sync_local_user(
        &self,
        username: &str,
        display_name: &str,
        password: Zeroizing<String>,
    ) -> Result<()> {
        let socket = self.helper_socket.clone();
        let account = UnixUserApply {
            username: username.to_owned(),
            display_name: display_name.to_owned(),
            password: password.to_string(),
        };
        tokio::task::spawn_blocking(move || {
            helper_apply(&socket, PrivilegedRequest::SyncUnixUser { account })
        })
        .await
        .context("Unix account helper task stopped")??;
        Ok(())
    }

    async fn ensure_local_user_identity(&self, username: &str, display_name: &str) -> Result<()> {
        let socket = self.helper_socket.clone();
        let username = username.to_owned();
        let display_name = display_name.to_owned();
        tokio::task::spawn_blocking(move || {
            helper_apply(
                &socket,
                PrivilegedRequest::EnsureUnixUserIdentity {
                    username,
                    display_name,
                },
            )
        })
        .await
        .context("Unix account helper task stopped")??;
        Ok(())
    }

    async fn ensure_local_group(&self, name: &str) -> Result<()> {
        let socket = self.helper_socket.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            helper_apply(&socket, PrivilegedRequest::EnsureUnixGroup { name })
        })
        .await
        .context("Unix group helper task stopped")??;
        Ok(())
    }

    async fn remove_local_group(&self, name: &str) -> Result<()> {
        let socket = self.helper_socket.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            helper_apply(&socket, PrivilegedRequest::RemoveUnixGroup { name })
        })
        .await
        .context("Unix group helper task stopped")??;
        Ok(())
    }

    async fn set_local_group_membership(
        &self,
        username: &str,
        group: &str,
        member: bool,
    ) -> Result<()> {
        let socket = self.helper_socket.clone();
        let username = username.to_owned();
        let group = group.to_owned();
        tokio::task::spawn_blocking(move || {
            helper_apply(
                &socket,
                PrivilegedRequest::SetUnixGroupMembership {
                    username,
                    group,
                    member,
                },
            )
        })
        .await
        .context("Unix group membership helper task stopped")??;
        Ok(())
    }

    fn validate_local_account(&self, username: &str) -> Result<()> {
        if !self.ssh.is_file() || !self.keyscan.is_file() || !self.keygen.is_file() {
            bail!("OpenSSH client tools are unavailable")
        }
        lookup_interactive_unix_account(username)?;
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], 22)),
            Duration::from_secs(2),
        )
        .context("local SSH server is not listening on port 22")?;
        Ok(())
    }

    async fn connect_local(
        &self,
        username: &str,
        subject: Subject,
        authorizer: Arc<dyn InvocationAuthorizer>,
    ) -> Result<Box<dyn SshTerminalConnection>> {
        if username != subject.username || !authorizer.can("ssh.local", "ssh.connect").await? {
            bail!("not authorized to connect to the matching local Unix account")
        }
        let account = lookup_interactive_unix_account(username)?;
        let session_permit = Arc::clone(&self.sessions)
            .try_acquire_owned()
            .context("all terminal sessions are currently in use")?;
        let private_key = self.local_ssh_identity(&account.username).await?;
        let (host_fingerprint, known_hosts_line) = self.local_host_key().await?;
        let target = SshTerminalTarget {
            id: format!("local-{}", account.username),
            name: format!("Local account {}", account.username),
            host: "127.0.0.1".into(),
            port: 22,
            username: account.username.clone(),
            host_fingerprint,
        };
        let session = create_ssh_session(
            &self.ssh,
            &target,
            &known_hosts_line,
            &private_key,
            session_permit,
        )
        .await?;
        tracing::info!(username = %account.username, "local Unix shell session started");
        Ok(Box::new(session))
    }

    fn list_targets(&self) -> Result<Vec<SshTerminalTarget>> {
        self.targets()
    }

    async fn save_target(
        &self,
        target: SshTerminalTarget,
        private_key: Zeroizing<Vec<u8>>,
    ) -> Result<()> {
        let _guard = self.mutation.lock().await;
        validate_target(&target)?;
        if private_key.is_empty()
            || private_key.len() > MAX_PRIVATE_KEY_BYTES
            || private_key.contains(&0)
        {
            bail!("SSH private key is empty or exceeds its size limit")
        }
        let target_id = target.id.clone();
        // Scan only public host-key material, then compare it with the operator-pinned fingerprint
        // before any private key enters SecretStore or the child process.
        self.scan_host(&target).await?;
        verify_private_key(&self.keygen, &private_key).await?;
        let mut targets = self.targets()?;
        if !targets.iter().any(|existing| existing.id == target.id) && targets.len() >= MAX_TARGETS
        {
            bail!("SSH target limit has been reached")
        }
        let previous_key = self
            .secrets
            .get(SECRET_NAMESPACE, &target_id)
            .await?
            .map(Zeroizing::new);
        self.secrets
            .put(SECRET_NAMESPACE, &target_id, &private_key)
            .await
            .context("store SSH private key in SecretStore")?;
        if let Some(existing) = targets.iter_mut().find(|existing| existing.id == target_id) {
            *existing = target;
        } else {
            targets.push(target);
        }
        if let Err(error) = self.state.put(
            TARGET_NAMESPACE,
            TARGET_KEY,
            &serde_json::to_string(&targets)?,
        ) {
            match previous_key {
                Some(previous) => {
                    let _ = self
                        .secrets
                        .put(SECRET_NAMESPACE, &target_id, &previous)
                        .await;
                }
                None => {
                    let _ = self.secrets.delete(SECRET_NAMESPACE, &target_id).await;
                }
            }
            return Err(error).context("persist SSH target registry");
        }
        Ok(())
    }

    async fn remove_target(&self, target_id: &str) -> Result<()> {
        let _guard = self.mutation.lock().await;
        if !valid_id(target_id) {
            bail!("SSH target identifier is invalid")
        }
        let mut targets = self.targets()?;
        let original_len = targets.len();
        targets.retain(|target| target.id != target_id);
        if targets.len() == original_len {
            bail!("SSH target does not exist")
        }
        let previous_key = self
            .secrets
            .get(SECRET_NAMESPACE, target_id)
            .await?
            .map(Zeroizing::new);
        self.secrets.delete(SECRET_NAMESPACE, target_id).await?;
        if let Err(error) = self.state.put(
            TARGET_NAMESPACE,
            TARGET_KEY,
            &serde_json::to_string(&targets)?,
        ) {
            if let Some(previous) = previous_key {
                let _ = self
                    .secrets
                    .put(SECRET_NAMESPACE, target_id, &previous)
                    .await;
            }
            return Err(error).context("persist SSH target removal");
        }
        Ok(())
    }

    async fn connect(
        &self,
        target_id: &str,
        subject: Subject,
        authorizer: Arc<dyn InvocationAuthorizer>,
        _context: TrustedPolicyContext,
    ) -> Result<Box<dyn SshTerminalConnection>> {
        if !valid_id(target_id)
            || !authorizer
                .can(&format!("ssh-target:{target_id}"), "ssh.connect")
                .await?
        {
            bail!("not authorized to connect to this SSH target")
        }
        let session_permit = Arc::clone(&self.sessions)
            .try_acquire_owned()
            .context("all SSH terminal sessions are currently in use")?;
        let target = self
            .targets()?
            .into_iter()
            .find(|target| target.id == target_id)
            .ok_or_else(|| anyhow!("SSH target was not found"))?;
        // Network probing is complete before reading the private key. A spoofed server therefore
        // cannot cause a stored credential to be handed to OpenSSH.
        let known_hosts_line = self.scan_host(&target).await?;
        let private_key = self
            .secrets
            .get(SECRET_NAMESPACE, target_id)
            .await?
            .ok_or_else(|| anyhow!("SSH private key is missing from SecretStore"))?;
        let private_key = Zeroizing::new(private_key);
        let session = create_ssh_session(
            &self.ssh,
            &target,
            &known_hosts_line,
            &private_key,
            session_permit,
        )
        .await?;
        let _ = subject;
        Ok(Box::new(session))
    }
}

struct OpenSshTerminalConnection {
    child: Mutex<Option<Child>>,
    input: Mutex<TokioFile>,
    output: Mutex<TokioFile>,
    master_control: File,
    temp_dir: Option<PathBuf>,
    _session_permit: OwnedSemaphorePermit,
}

#[async_trait]
impl SshTerminalConnection for OpenSshTerminalConnection {
    async fn read(&self, buffer: &mut [u8]) -> Result<usize> {
        self.output
            .lock()
            .await
            .read(buffer)
            .await
            .context("read SSH terminal output")
    }

    async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.input
            .lock()
            .await
            .write_all(bytes)
            .await
            .context("write SSH terminal input")
    }

    async fn resize(&self, columns: u16, rows: u16) -> Result<()> {
        if !(1..=MAX_TERMINAL_COLUMNS).contains(&columns)
            || !(1..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            bail!("SSH terminal dimensions are outside the allowed range")
        }
        let size = libc::winsize {
            ws_row: rows,
            ws_col: columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: master_fd is the live master descriptor returned by openpty and remains owned
        // by the Tokio file for the duration of this connection; size is a valid winsize pointer.
        let result =
            unsafe { libc::ioctl(self.master_control.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        if result == -1 {
            bail!(
                "resize SSH terminal PTY: {}",
                std::io::Error::last_os_error()
            )
        }
        Ok(())
    }

    async fn close(&self) {
        if let Some(mut child) = self.child.lock().await.take() {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        if let Some(temp_dir) = &self.temp_dir {
            let _ = fs::remove_dir_all(temp_dir);
        }
    }
}

async fn create_ssh_session(
    ssh: &Path,
    target: &SshTerminalTarget,
    known_hosts_line: &str,
    private_key: &[u8],
    session_permit: OwnedSemaphorePermit,
) -> Result<OpenSshTerminalConnection> {
    let temp_dir = create_private_temp_dir()?;
    let key_path = temp_dir.join("identity");
    let known_hosts_path = temp_dir.join("known_hosts");
    if let Err(error) = write_private_file(&key_path, private_key)
        .and_then(|()| write_private_file(&known_hosts_path, known_hosts_line.as_bytes()))
    {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(error).context("stage short-lived SSH session files");
    }
    let (master_fd, slave_fd) = match open_pty(120, 40) {
        Ok(descriptors) => descriptors,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error);
        }
    };
    let master = File::from(master_fd);
    let slave = File::from(slave_fd);
    let output_file = match master.try_clone() {
        Ok(file) => file,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error).context("duplicate SSH PTY output handle");
        }
    };
    let input_file = match master.try_clone() {
        Ok(file) => file,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error).context("duplicate SSH PTY input handle");
        }
    };
    let stdin = match slave.try_clone() {
        Ok(file) => file,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error).context("duplicate SSH PTY stdin handle");
        }
    };
    let stdout = match slave.try_clone() {
        Ok(file) => file,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error).context("duplicate SSH PTY stdout handle");
        }
    };
    let mut command = Command::new(ssh);
    let remote_host = match target.host.parse::<std::net::Ipv6Addr>() {
        Ok(address) => format!("{}@[{}]", target.username, address),
        Err(_) => format!("{}@{}", target.username, target.host),
    };
    command
        .arg("-F")
        .arg("/dev/null")
        .arg("-tt")
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-i")
        .arg(&key_path)
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=no")
        .arg("-o")
        .arg("PreferredAuthentications=publickey")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts_path.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=8")
        .arg("-o")
        .arg("ServerAliveInterval=30")
        .arg("-o")
        .arg("ServerAliveCountMax=3")
        .arg("-o")
        .arg("RequestTTY=force")
        .arg("--")
        .arg(remote_host)
        .env_clear()
        .env("TERM", "xterm-256color")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(slave))
        .kill_on_drop(true);
    // SAFETY: this pre-exec hook performs only async-signal-safe session/TTY syscalls. The
    // already-configured child stdin is the slave descriptor created by openpty, so it is safe to
    // make the child a session leader and assign that PTY as its controlling terminal.
    unsafe {
        command.as_std_mut().pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child_result = command.spawn();
    let mut child = match child_result {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error).context("start strict OpenSSH terminal session");
        }
    };
    if child.id().is_none() {
        let _ = child.start_kill();
        let _ = fs::remove_dir_all(&temp_dir);
        bail!("SSH process has no child process id")
    }
    let output = TokioFile::from_std(output_file);
    // master is also used for window-size ioctl while duplicated descriptors serve input/output.
    let input = TokioFile::from_std(input_file);
    Ok(OpenSshTerminalConnection {
        child: Mutex::new(Some(child)),
        input: Mutex::new(input),
        output: Mutex::new(output),
        master_control: master,
        temp_dir: Some(temp_dir),
        _session_permit: session_permit,
    })
}

impl Drop for OpenSshTerminalConnection {
    fn drop(&mut self) {
        // The child is configured with kill_on_drop. This synchronous cleanup also covers a
        // cancelled WebSocket task that cannot call the async close hook.
        if let Some(temp_dir) = &self.temp_dir {
            let _ = fs::remove_dir_all(temp_dir);
        }
    }
}

fn helper_apply(socket: &Path, request: PrivilegedRequest) -> Result<()> {
    let mut request_bytes = Zeroizing::new(serde_json::to_vec(&request)?);
    if request_bytes.len() as u64 > MAX_REQUEST_BYTES {
        bail!("Unix identity helper request exceeds its size limit")
    }
    let mut stream = UnixStream::connect(socket)
        .context("connect to the HomeKhelper privileged identity helper")?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(8)))?;
    stream.write_all(&request_bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    request_bytes.fill(0);
    let mut response_bytes = Zeroizing::new(Vec::new());
    stream
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut response_bytes)?;
    if response_bytes.len() as u64 > MAX_REQUEST_BYTES {
        bail!("Unix identity helper response exceeds its size limit")
    }
    match serde_json::from_slice::<PrivilegedResponse>(&response_bytes)
        .context("decode HomeKhelper Unix identity helper response")?
    {
        PrivilegedResponse::Applied => Ok(()),
        PrivilegedResponse::Rejected { message } => {
            bail!("HomeKhelper Unix identity helper rejected the operation: {message}")
        }
        _ => bail!("HomeKhelper Unix identity helper returned an unexpected response"),
    }
}

async fn derive_public_key(keygen: &Path, private_key: &[u8]) -> Result<String> {
    let directory = create_private_temp_dir()?;
    let key_path = directory.join("identity");
    let result = async {
        write_private_file(&key_path, private_key)?;
        let output = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new(keygen)
                .arg("-y")
                .arg("-f")
                .arg(&key_path)
                .output(),
        )
        .await
        .context("derive SSH public key timed out")??;
        if !output.status.success() || output.stdout.len() > 4096 {
            bail!("could not derive the SSH public key from SecretStore")
        }
        validate_local_generated_public_key(
            std::str::from_utf8(&output.stdout).context("derived SSH key is not UTF-8")?,
            "",
        )
    }
    .await;
    let _ = fs::remove_dir_all(directory);
    result
}

fn validate_local_generated_public_key(value: &str, username: &str) -> Result<String> {
    let fields = value.split_ascii_whitespace().collect::<Vec<_>>();
    if !(2..=3).contains(&fields.len()) || fields[0] != "ssh-ed25519" || value.len() > 4096 {
        bail!("HomeKhelper generated an invalid Ed25519 public key")
    }
    let comment = format!("homekhelper:{username}");
    if !username.is_empty() && fields.get(2).copied() != Some(comment.as_str()) {
        bail!("HomeKhelper public-key comment does not match the account")
    }
    let encoded = fields[1];
    if !encoded
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        bail!("HomeKhelper generated an invalid Ed25519 key encoding")
    }
    Ok(format!("ssh-ed25519 {encoded} {comment}"))
}

#[derive(Debug)]
struct InteractiveUnixAccount {
    username: String,
}

fn lookup_interactive_unix_account(username: &str) -> Result<InteractiveUnixAccount> {
    if username.is_empty()
        || username.len() > 32
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        bail!("HomeKhelper username is not a valid Unix account name")
    }
    let username_c = std::ffi::CString::new(username)?;
    // SAFETY: sysconf only reads the process's platform configuration and accepts this constant.
    let suggested = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let buffer_size = if suggested <= 0 {
        16 * 1024
    } else {
        usize::try_from(suggested)
            .unwrap_or(16 * 1024)
            .clamp(1024, 1024 * 1024)
    };
    let mut buffer = vec![0_u8; buffer_size];
    let mut account = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: username_c is NUL terminated, account and result are valid output pointers, and
    // buffer remains allocated for the duration of getpwnam_r and all borrowed field reads.
    let status = unsafe {
        libc::getpwnam_r(
            username_c.as_ptr(),
            account.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status)).context("look up Unix account");
    }
    if result.is_null() {
        bail!("no Unix account matches this HomeKhelper username")
    }
    // SAFETY: getpwnam_r returned a non-null result pointing to the initialized passwd value.
    let account = unsafe { account.assume_init() };
    if account.pw_shell.is_null() {
        bail!("Unix account has no interactive login shell")
    }
    // SAFETY: pw_shell points into the live getpwnam_r buffer and is NUL terminated by libc.
    let shell = unsafe { std::ffi::CStr::from_ptr(account.pw_shell) }.to_string_lossy();
    if !shell.starts_with('/')
        || ["/bin/false", "/usr/sbin/nologin", "/sbin/nologin"].contains(&shell.as_ref())
    {
        bail!("Unix account does not allow an interactive login shell")
    }
    Ok(InteractiveUnixAccount {
        username: username.to_owned(),
    })
}

fn open_pty(columns: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty receives valid output pointers and a pointer to a live winsize value. Null
    // name and termios select the operating-system defaults and cause no memory writes elsewhere.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    };
    if result == -1 {
        bail!(
            "create SSH session PTY: {}",
            std::io::Error::last_os_error()
        )
    }
    // SAFETY: openpty returned two new, valid file descriptors, uniquely owned by this function.
    Ok(unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) })
}

fn create_private_temp_dir() -> Result<PathBuf> {
    let path = std::env::temp_dir().join(format!(
        "homekhelper-ssh-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&path)
        .context("create private SSH session directory")?;
    Ok(path)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

async fn verify_private_key(keygen: &Path, private_key: &[u8]) -> Result<()> {
    let temp_dir = create_private_temp_dir()?;
    let key_path = temp_dir.join("identity");
    let result = async {
        write_private_file(&key_path, private_key)?;
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new(keygen)
                .arg("-y")
                .arg("-P")
                .arg("")
                .arg("-f")
                .arg(&key_path)
                .output(),
        )
        .await
        .context("SSH private-key validation timed out")??;
        if !output.status.success() {
            let key_length = private_key.len();
            let detail = String::from_utf8_lossy(&output.stderr)
                .chars()
                .filter(|character| !character.is_control())
                .take(240)
                .collect::<String>();
            if detail.is_empty() {
                bail!("private key must be a valid, unencrypted OpenSSH identity ({key_length} bytes)")
            }
            bail!("private key must be a valid, unencrypted OpenSSH identity ({key_length} bytes): {detail}")
        }
        Ok(())
    }
    .await;
    let _ = fs::remove_dir_all(temp_dir);
    result
}

fn validate_target(target: &SshTerminalTarget) -> Result<()> {
    if !valid_id(&target.id)
        || target.name.trim().is_empty()
        || target.name.len() > 96
        || target.name.chars().any(char::is_control)
        || !valid_host(&target.host)
        || target.port == 0
        || target.username.is_empty()
        || target.username.len() > 64
        || !target
            .username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !valid_fingerprint(&target.host_fingerprint)
    {
        bail!("SSH target metadata or pinned host fingerprint is invalid")
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
    })
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("SHA256:") else {
        return false;
    };
    encoded.len() == 43
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> SshTerminalTarget {
        SshTerminalTarget {
            id: "test-host".into(),
            name: "Test host".into(),
            host: "192.0.2.15".into(),
            port: 2222,
            username: "remote-user".into(),
            host_fingerprint: format!("SHA256:{}", "A".repeat(43)),
        }
    }

    #[test]
    fn target_validation_rejects_argument_and_path_injection() {
        assert!(validate_target(&target()).is_ok());
        let mut invalid = target();
        invalid.host = "host.example;touch /tmp/pwned".into();
        assert!(validate_target(&invalid).is_err());
        let mut invalid = target();
        invalid.username = "remote-user -oProxyCommand=bad".into();
        assert!(validate_target(&invalid).is_err());
        let mut invalid = target();
        invalid.id = "../identity".into();
        assert!(validate_target(&invalid).is_err());
    }

    #[test]
    fn target_fingerprint_must_be_sha256_base64() {
        let mut invalid = target();
        invalid.host_fingerprint = "SHA1:001122".into();
        assert!(validate_target(&invalid).is_err());
        let mut invalid = target();
        invalid.host_fingerprint = format!("SHA256:{}!", "A".repeat(42));
        assert!(validate_target(&invalid).is_err());
    }

    #[test]
    fn local_terminal_requires_a_valid_existing_interactive_account_name() {
        assert!(lookup_interactive_unix_account("bad;account").is_err());
        assert!(lookup_interactive_unix_account("homekhelper-no-such-local-user").is_err());
    }
}
