//! Cli.

use super::*;

#[derive(Parser)]
#[command(
    name = "homekhelper-privileged",
    about = "HomeKhelper restricted privileged helper"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: CommandName,
}

#[derive(Subcommand)]
pub(crate) enum CommandName {
    /// Read exactly one typed JSON request from stdin and apply it.
    Apply,
    /// Read a typed JSON request and print its safe rendered plan without changing the system.
    Plan,
    /// Serve one typed request per connection on a restricted local Unix socket.
    Serve {
        #[arg(long, default_value = default_socket_path())]
        socket: PathBuf,
        /// Only this unprivileged daemon account may submit typed requests over the socket.
        #[arg(long, default_value = "homekhelper")]
        allowed_user: String,
    },
    /// Best-effort restore of registered storage mounts after boot. Every volume is rechecked
    /// against its recorded UUID, filesystem and major:minor identity before mounting.
    RestoreStorageMounts,
    /// One-shot entry point used only by a future, explicitly installed systemd credential unit.
    LuksBootUnlock { id: String },
    /// Restore root-owned firewall rules and registered storage mounts after service startup.
    RestoreStartupState,
}
