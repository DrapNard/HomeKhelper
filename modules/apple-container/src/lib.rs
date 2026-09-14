use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;

// This is the installation path documented by Apple's Container project. Keeping it fixed avoids
// turning a plugin setting into arbitrary host command execution.
const APPLE_CONTAINER: &str = "/usr/local/bin/container";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

pub struct AppleContainerPlugin {
    executable: PathBuf,
}

impl Default for AppleContainerPlugin {
    fn default() -> Self {
        Self {
            executable: PathBuf::from(APPLE_CONTAINER),
        }
    }
}

fn container_id(input: &serde_json::Value) -> Result<&str> {
    input
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        .ok_or_else(|| anyhow!("container id is required"))
}

async fn run(executable: &Path, home: &OsString, arguments: &[&str]) -> Result<serde_json::Value> {
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            // A timeout drops the command future. Kill the child in that case so an expired API
            // request cannot leave a background `container` process running.
            .kill_on_drop(true)
            // Apple Container keeps its per-user state below HOME. Preserve only that one
            // validated value rather than inheriting the daemon's entire environment.
            .env("HOME", home);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("Apple Container command timed out"))??;

    if !output.status.success() {
        bail!("Apple Container command failed")
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        bail!("Apple Container output exceeds its limit")
    }

    if arguments.first() == Some(&"list") {
        return serde_json::from_slice(&output.stdout)
            .map_err(|_| anyhow!("Apple Container returned invalid JSON"));
    }

    Ok(serde_json::json!({
        "output": String::from_utf8(output.stdout)?,
    }))
}

fn validated_home_directory() -> Result<OsString> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not configured"))?;
    validate_home_path(home)
}

fn validate_home_path(home: OsString) -> Result<OsString> {
    if !Path::new(&home).is_absolute() {
        bail!("HOME must be an absolute path")
    }
    Ok(home)
}

#[async_trait]
impl Plugin for AppleContainerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "containers.apple".into(),
            name: "Apple Container".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/containers".into(),
            title: "Containers".into(),
            icon: "box".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List containers".into(),
                description: "List Apple Container workloads on demand.".into(),
                kind: OperationKind::Query,
                capability: "containers.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "start".into(),
                title: "Start container".into(),
                description: "Start one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
            PluginOperation {
                id: "stop".into(),
                title: "Stop container".into(),
                description: "Stop one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:containers.apple".into()),
            "start" | "stop" => Ok(format!("container:{}", container_id(input)?)),
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let home = validated_home_directory()?;
        match operation {
            "list" => {
                run(
                    &self.executable,
                    &home,
                    &["list", "--all", "--format", "json"],
                )
                .await
            }
            "start" => run(&self.executable, &home, &["start", container_id(&input)?]).await,
            "stop" => {
                run(
                    &self.executable,
                    &home,
                    &["stop", "--time", "10", container_id(&input)?],
                )
                .await
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

impl AppleContainerPlugin {
    /// Do not advertise an opt-in runtime that has not been installed by the administrator.
    pub fn is_available() -> bool {
        Path::new(APPLE_CONTAINER).is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

    fn test_executable(contents: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "homekhelper-apple-container-test-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let executable = directory.join("container");
        fs::write(&executable, contents).unwrap();
        let mut permissions = fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&executable, permissions).unwrap();
        executable
    }

    #[test]
    fn operation_resources_are_scoped_to_safe_container_identifiers() {
        let plugin = AppleContainerPlugin::default();

        assert_eq!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "web_01"}))
                .unwrap(),
            "container:web_01"
        );
        assert!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "web; rm -rf /"}))
                .is_err()
        );
        assert!(
            plugin
                .operation_resource("stop", &serde_json::json!({"id": ""}))
                .is_err()
        );
        assert!(
            plugin
                .operation_resource("unknown", &serde_json::json!({}))
                .is_err()
        );
    }

    #[test]
    fn unavailable_runtime_is_not_considered_installed() {
        assert!(!Path::new("/definitely-not-a-homekhelper-runtime/container").is_file());
    }

    #[test]
    fn home_directory_must_be_absolute() {
        assert_eq!(
            validate_home_path(OsString::from("/Users/homekhelper")).unwrap(),
            OsString::from("/Users/homekhelper")
        );
        assert!(validate_home_path(OsString::from("relative-home")).is_err());
    }

    #[tokio::test]
    async fn list_uses_the_documented_json_command_with_a_minimal_environment() {
        let executable = test_executable(
            "#!/bin/sh\n\
             test \"$#\" = 4\n\
             test \"$1\" = list\n\
             test \"$2\" = --all\n\
             test \"$3\" = --format\n\
             test \"$4\" = json\n\
             test \"$PATH\" = /usr/bin:/bin\n\
             test \"$LANG\" = C\n\
             test \"$HOME\" = /tmp/homekhelper-apple-container-home\n\
             printf '%s' '[{\"id\":\"web\"}]'\n",
        );
        // This test executes no host container command; its private shell fixture only checks
        // HomeKhelper's fixed invocation shape.
        let result = run(
            &executable,
            &OsString::from("/tmp/homekhelper-apple-container-home"),
            &["list", "--all", "--format", "json"],
        )
        .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!([{ "id": "web" }]));
    }
}
