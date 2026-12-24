//! Limits.

use super::*;

/// One helper request is intentionally small: it contains typed share definitions, never file
/// contents or arbitrary commands.
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_RESPONSE_MESSAGE_BYTES: usize = 4 * 1024;
/// Maximum plaintext accepted by the narrow TPM credential bridge. Base64 encoding keeps the
/// request and response comfortably within the existing 1 MiB socket framing limit.
pub const MAX_TPM_CREDENTIAL_BYTES: usize = 128 * 1024;
pub const MAX_TPM_CIPHERTEXT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_ENVIRONMENT_VARIABLES: usize = 32;
pub const MAX_CONTAINER_ENVIRONMENT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_COMMAND_ARGUMENTS: usize = 64;
pub const MAX_CONTAINER_COMMAND_ARGUMENT_BYTES: usize = 4096;
pub const MAX_CONTAINER_COMMAND_BYTES: usize = 16 * 1024;
/// Bounded runtime for explicit recursive Btrfs recompression of one managed app volume.
pub const MANAGED_VOLUME_RECOMPRESS_TIMEOUT_SECS: u64 = 6 * 60 * 60;
/// Host directory listings are deliberately bounded so a privileged request cannot turn into an
/// unbounded memory transfer through the daemon.
pub const MAX_HOST_DIRECTORY_ENTRIES: usize = 512;
pub const MAX_HOST_TEXT_WRITE_BYTES: usize = 512 * 1024;
/// Maximum UTF-8 file returned by the privileged host filesystem reader. The 128 KiB content
/// limit leaves room for worst-case JSON escaping inside the helper's 1 MiB response frame.
pub const MAX_HOST_TEXT_READ_BYTES: usize = 128 * 1024;
/// Maximum time the privileged helper waits for one reviewed OpenVSCode runtime command.
pub const OPENVSCODE_HELPER_ACTION_TIMEOUT: Duration = Duration::from_secs(120);
/// The daemon's typed socket deadline exceeds the helper command deadline so it can receive a
/// bounded failure response and perform workspace cleanup after a slow runtime operation.
pub const OPENVSCODE_HELPER_RPC_TIMEOUT: Duration = Duration::from_secs(10 * 60);
