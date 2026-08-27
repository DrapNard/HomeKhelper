use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use homekhelper_privileged::{HelperPaths, PrivilegedRequest, SystemActions, apply, plan};
use std::{io::Read, path::Path, process::Command};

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
}

struct LinuxActions;

impl SystemActions for LinuxActions {
    fn validate_samba(&self, configuration: &Path) -> Result<()> {
        let status = Command::new("testparm")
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
        let status = Command::new("systemctl").args(["reload", "smb"]).status()?;
        if !status.success() {
            bail!("Samba reload failed")
        }
        Ok(())
    }

    fn reload_nfs(&self) -> Result<()> {
        let status = Command::new("exportfs").arg("-ra").status()?;
        if !status.success() {
            bail!("NFS export reload failed")
        }
        Ok(())
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        bail!("WebDAV sidecar management is not installed")
    }
}

fn request_from_stdin() -> Result<PrivilegedRequest> {
    let mut input = String::new();
    const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
    std::io::stdin()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_string(&mut input)?;
    if input.len() as u64 > MAX_REQUEST_BYTES {
        bail!("privileged helper request exceeds 1 MiB")
    }
    serde_json::from_str(&input).context("invalid privileged helper request")
}

fn main() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("the share privileged helper is currently supported only on Linux")
    }
    let request = request_from_stdin()?;
    match Cli::parse().command {
        CommandName::Plan => {
            let plan = plan(&request, &HelperPaths::default())?;
            for file in plan.files {
                println!("{}", file.target.display());
            }
        }
        CommandName::Apply => apply(&request, &HelperPaths::default(), &LinuxActions)?,
    }
    Ok(())
}
