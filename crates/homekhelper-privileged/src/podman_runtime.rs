use anyhow::{Context, Result, bail};

const ENABLED_CONFIGURATION: &[u8] =
    b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n";
const DISABLED_CONFIGURATION: &[u8] =
    b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n";

/// Narrow backend for the fixed HomeKhelper Podman service switch. Implementations must accept
/// only the exact configuration bytes produced here and fixed systemd actions.
pub trait PodmanRuntimeConfigBackend {
    fn read_override(&mut self) -> Result<Option<Vec<u8>>>;
    fn write_override(&mut self, contents: &[u8]) -> Result<()>;
    fn remove_override(&mut self) -> Result<()>;
    fn reload_and_restart_homekhelper(&mut self) -> Result<()>;
}

pub struct PendingPodmanRuntimeChange {
    previous_override: Option<Vec<u8>>,
    pub changed: bool,
}

/// Persist the explicit Podman opt-in but defer the restart until the helper has sent its reply.
/// This lets the unprivileged API release the browser request before systemd stops it.
pub fn prepare_change(
    backend: &mut impl PodmanRuntimeConfigBackend,
    enabled: bool,
) -> Result<PendingPodmanRuntimeChange> {
    let previous = backend
        .read_override()
        .context("read HomeKhelper Podman runtime override")?;
    if let Some(contents) = previous.as_deref()
        && contents != ENABLED_CONFIGURATION
        && contents != DISABLED_CONFIGURATION
    {
        bail!("Podman runtime override contains unrecognized administrator configuration")
    }
    let desired = if enabled {
        ENABLED_CONFIGURATION
    } else {
        DISABLED_CONFIGURATION
    };
    if previous.as_deref() == Some(desired) || (previous.is_none() && !enabled) {
        return Ok(PendingPodmanRuntimeChange {
            previous_override: previous,
            changed: false,
        });
    }

    if let Err(write_error) = backend.write_override(desired) {
        let restore_result = match previous.as_deref() {
            Some(contents) => backend.write_override(contents),
            None => backend.remove_override(),
        };
        return match restore_result {
            Ok(()) => Err(write_error).context("Podman runtime override write failed; previous file state restored"),
            Err(restore_error) => Err(write_error).context(format!(
                "Podman runtime override write failed and file rollback also failed: {restore_error:#}"
            )),
        };
    }
    Ok(PendingPodmanRuntimeChange {
        previous_override: previous,
        changed: true,
    })
}

/// Restart HomeKhelper after the caller has returned the new configuration to its client. If
/// service activation fails, restore the exact prior drop-in and restart the previous state.
pub fn finish_change(
    backend: &mut impl PodmanRuntimeConfigBackend,
    change: PendingPodmanRuntimeChange,
) -> Result<()> {
    if !change.changed {
        return Ok(());
    }
    if let Err(apply_error) = backend.reload_and_restart_homekhelper() {
        let restore_result = match change.previous_override.as_deref() {
            Some(contents) => backend.write_override(contents),
            None => backend.remove_override(),
        }
        .context("restore previous HomeKhelper Podman runtime override")
        .and_then(|()| {
            backend
                .reload_and_restart_homekhelper()
                .context("restart HomeKhelper after restoring Podman runtime override")
        });
        return match restore_result {
            Ok(()) => {
                Err(apply_error).context("Podman runtime change failed; previous state restored")
            }
            Err(restore_error) => Err(apply_error).context(format!(
                "Podman runtime change failed and rollback also failed: {restore_error:#}"
            )),
        };
    }
    Ok(())
}

/// Convenience transaction for direct callers and tests that do not need to return an IPC reply
/// between the file update and service restart.
pub fn set_enabled(backend: &mut impl PodmanRuntimeConfigBackend, enabled: bool) -> Result<bool> {
    let change = prepare_change(backend, enabled)?;
    let changed = change.changed;
    finish_change(backend, change)?;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::{
        DISABLED_CONFIGURATION, ENABLED_CONFIGURATION, PodmanRuntimeConfigBackend, set_enabled,
    };
    use anyhow::{Result, anyhow};

    #[derive(Default)]
    struct FakeBackend {
        override_contents: Option<Vec<u8>>,
        writes: usize,
        restarts: usize,
        fail_write_at: Option<usize>,
        fail_after_write_at: Option<usize>,
        fail_restart_at: Option<usize>,
    }

    impl PodmanRuntimeConfigBackend for FakeBackend {
        fn read_override(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(self.override_contents.clone())
        }

        fn write_override(&mut self, contents: &[u8]) -> Result<()> {
            self.writes += 1;
            if self.fail_write_at == Some(self.writes) {
                return Err(anyhow!("injected write failure"));
            }
            self.override_contents = Some(contents.to_vec());
            if self.fail_after_write_at == Some(self.writes) {
                return Err(anyhow!("injected post-write failure"));
            }
            Ok(())
        }

        fn remove_override(&mut self) -> Result<()> {
            self.override_contents = None;
            Ok(())
        }

        fn reload_and_restart_homekhelper(&mut self) -> Result<()> {
            self.restarts += 1;
            if self.fail_restart_at == Some(self.restarts) {
                return Err(anyhow!("injected restart failure"));
            }
            Ok(())
        }
    }

    #[test]
    fn explicit_enable_and_disable_are_idempotent() {
        let mut backend = FakeBackend::default();
        assert!(!set_enabled(&mut backend, false).unwrap());
        assert_eq!(backend.restarts, 0);
        assert!(set_enabled(&mut backend, true).unwrap());
        assert_eq!(
            backend.override_contents.as_deref(),
            Some(ENABLED_CONFIGURATION)
        );
        assert!(!set_enabled(&mut backend, true).unwrap());
        assert!(set_enabled(&mut backend, false).unwrap());
        assert_eq!(
            backend.override_contents.as_deref(),
            Some(DISABLED_CONFIGURATION)
        );
        assert_eq!(backend.restarts, 2);
    }

    #[test]
    fn failed_write_does_not_restart_or_change_prior_configuration() {
        let mut backend = FakeBackend {
            override_contents: Some(ENABLED_CONFIGURATION.to_vec()),
            fail_write_at: Some(1),
            ..FakeBackend::default()
        };
        assert!(set_enabled(&mut backend, false).is_err());
        assert_eq!(
            backend.override_contents.as_deref(),
            Some(ENABLED_CONFIGURATION)
        );
        assert_eq!(backend.restarts, 0);
    }

    #[test]
    fn failed_write_after_publish_restores_the_previous_file_state() {
        let mut backend = FakeBackend {
            override_contents: Some(ENABLED_CONFIGURATION.to_vec()),
            fail_after_write_at: Some(1),
            ..FakeBackend::default()
        };
        assert!(set_enabled(&mut backend, false).is_err());
        assert_eq!(
            backend.override_contents.as_deref(),
            Some(ENABLED_CONFIGURATION)
        );
        assert_eq!(backend.restarts, 0);
    }

    #[test]
    fn failed_restart_restores_absent_override_and_restarts_previous_state() {
        let mut backend = FakeBackend {
            fail_restart_at: Some(1),
            ..FakeBackend::default()
        };
        assert!(set_enabled(&mut backend, true).is_err());
        assert_eq!(backend.override_contents, None);
        assert_eq!(backend.restarts, 2);
    }

    #[test]
    fn refuses_to_replace_unrecognized_dropin_content() {
        let mut backend = FakeBackend {
            override_contents: Some(b"[Service]\nExecStart=/custom\n".to_vec()),
            ..FakeBackend::default()
        };
        assert!(set_enabled(&mut backend, true).is_err());
        assert_eq!(backend.restarts, 0);
        assert_eq!(backend.writes, 0);
    }
}
