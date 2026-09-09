use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use homekhelper_privileged::{
    HelperPaths, PrivilegedResponse, SystemActions, handle_request, plan, request_from_reader,
};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[derive(Parser)]
#[command(
    name = "homekhelper-privileged",
    about = "HomeKhelper restricted privileged helper"
)]
struct Cli {
    #[command(subcommand)]
    command: CommandName,
}

#[derive(Subcommand)]
enum CommandName {
    /// Read exactly one typed JSON request from stdin and apply it.
    Apply,
    /// Read a typed JSON request and print its safe rendered plan without changing the system.
    Plan,
    /// Serve one typed request per connection on a restricted local Unix socket.
    Serve {
        #[arg(long, default_value = "/run/homekhelper/privileged.sock")]
        socket: PathBuf,
    },
}

struct LinuxActions;

/// Named provider commands must not inherit a caller-controlled execution environment. The
/// helper intentionally has no generic command API, and its fixed PATH prevents binary shadowing
/// when it is launched by a service manager or a future local transport.
fn system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C");
    command
}

impl SystemActions for LinuxActions {
    fn validate_samba(&self, configuration: &Path) -> Result<()> {
        let status = system_command("testparm")
            .args([
                "--suppress-prompt",
                configuration.to_str().context("Samba path")?,
            ])
            .status()?;
        if !status.success() {
            bail!("Samba configuration validation failed")
        }
        Ok(())
    }

    fn reload_samba(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "smb"])
            .status()?;
        if !status.success() {
            bail!("Samba reload failed")
        }
        Ok(())
    }

    fn reload_nfs(&self) -> Result<()> {
        let status = system_command("exportfs").arg("-ra").status()?;
        if !status.success() {
            bail!("NFS export reload failed")
        }
        Ok(())
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        bail!("WebDAV sidecar management is not installed")
    }
}

fn bind_socket(path: &Path) -> Result<UnixListener> {
    let parent = path
        .parent()
        .context("privileged socket must have a parent directory")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged socket directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("privileged socket parent must be a real directory")
    }
    match fs::symlink_metadata(path) {
        Ok(existing) if existing.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => bail!("refusing to replace a non-socket privileged socket path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(path).context("bind privileged Unix socket")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .context("restrict privileged Unix socket permissions")?;
    Ok(listener)
}

fn serve_connection(stream: &mut UnixStream, paths: &HelperPaths, actions: &dyn SystemActions) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match request_from_reader(stream) {
        Ok(request) => handle_request(&request, paths, actions),
        Err(error) => PrivilegedResponse::Rejected {
            message: error.to_string(),
        },
    };
    if let Ok(response) = serde_json::to_vec(&response) {
        let _ = stream.write_all(&response);
    }
}

fn serve(socket: &Path) -> Result<()> {
    let listener = bind_socket(socket)?;
    let paths = HelperPaths::default();
    let actions = LinuxActions;
    loop {
        let (mut stream, _) = listener
            .accept()
            .context("accept privileged socket request")?;
        serve_connection(&mut stream, &paths, &actions);
    }
}

fn main() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("the share privileged helper is currently supported only on Linux")
    }
    let command = Cli::parse().command;
    match command {
        CommandName::Plan => {
            let request = request_from_reader(&mut std::io::stdin())?;
            let plan = plan(&request, &HelperPaths::default())?;
            for file in plan.files {
                println!("{}", file.target.display());
            }
        }
        CommandName::Apply => {
            let request = request_from_reader(&mut std::io::stdin())?;
            match handle_request(&request, &HelperPaths::default(), &LinuxActions) {
                PrivilegedResponse::Applied => {}
                PrivilegedResponse::Rejected { message } => bail!(message),
            }
        }
        CommandName::Serve { socket } => serve(&socket)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn system_commands_use_a_fixed_minimal_environment() {
        let command = system_command("testparm");
        let environment: Vec<_> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            environment,
            vec![
                ("LANG".into(), Some("C".into())),
                ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
            ]
        );
    }

    #[test]
    fn binding_refuses_to_replace_a_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "homekhelper-privileged-socket-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, "not a socket").unwrap();
        assert!(bind_socket(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
