#![cfg(target_os = "linux")]

use homekhelper_plugin_api::Plugin;
use homekhelper_wasm_runtime::{WasmLimits, WasmPlugin, WasmPluginOptions};
use std::{
    fs,
    os::{fd::AsRawFd, unix::net::UnixListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const QUERY_RESULT: &str = r#"{"component_tree":{"type":"card","title":"process-activated"}}"#;

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn create() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "homekhelper-component-process-{}-{nonce}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&directory)
            .expect("create private process-test directory");
        Self(directory)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn valid_component() -> Vec<u8> {
    let escaped_result = QUERY_RESULT.replace('"', "\\\"");
    let source = format!(
        r#"(component
          (type $host (instance
            (export "host-api-version" (func (result s32)))
            (export "capability-granted" (func (param "capability" s32) (result s32)))))
          (import "homekhelper:guest/host@1.0.0" (instance $host (type $host)))
          (core module $m
            (memory (export "memory") 1)
            (data (i32.const 16) "{escaped_result}")
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
              i32.const 4096)
            (func (export "run") (param i32 i32) (result i32)
              i32.const 0
              i32.const 16
              i32.store
              i32.const 4
              i32.const {output_len}
              i32.store
              i32.const 0))
          (core instance $i (instantiate $m))
          (type $run-type (func (param "input" string) (result string)))
          (func $run (type $run-type)
            (canon lift (core func $i "run")
              (memory (core memory $i "memory"))
              (realloc (core func $i "realloc"))
              string-encoding=utf8))
          (export "run" (func $run)))"#,
        output_len = QUERY_RESULT.len()
    );
    wat::parse_str(source).expect("valid WIT component test fixture")
}

struct ComponentSocketEnvironment(Option<std::ffi::OsString>);

impl ComponentSocketEnvironment {
    fn set(path: &std::path::Path) -> Self {
        let previous = std::env::var_os("HOMEKHELPER_WASM_COMPONENT_SOCKET");
        // SAFETY: this dedicated integration-test process has one test and the value is restored
        // by the guard before it exits. The runtime reads the variable only for this invocation.
        unsafe { std::env::set_var("HOMEKHELPER_WASM_COMPONENT_SOCKET", path) };
        Self(previous)
    }
}

impl Drop for ComponentSocketEnvironment {
    fn drop(&mut self) {
        // SAFETY: see `set`; restoring the inherited environment prevents test configuration from
        // leaking into Cargo's next integration-test binary.
        unsafe {
            match &self.0 {
                Some(value) => std::env::set_var("HOMEKHELPER_WASM_COMPONENT_SOCKET", value),
                None => std::env::remove_var("HOMEKHELPER_WASM_COMPONENT_SOCKET"),
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn systemd_activated_worker_process_serves_the_daemon_component_client() {
    let directory = TempDirectory::create();
    let socket_path = directory.0.join("worker.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind private test activation socket");
    let inherited_listener = listener
        .try_clone()
        .expect("duplicate activation listener for child");
    let inherited_fd = inherited_listener.as_raw_fd();
    let worker_binary = env!("CARGO_BIN_EXE_homekhelper-wasm-component-worker");

    // The shell records its PID in LISTEN_PID, then `exec`s the real worker without changing
    // PID. `pre_exec` only duplicates the already-created listener to systemd's documented fd 3.
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("export LISTEN_PID=$$ LISTEN_FDS=1; exec \"$1\" --socket-worker")
        .arg("homekhelper-systemd-activation-test")
        .arg(worker_binary)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(move || {
            if libc::dup2(inherited_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = ChildGuard(command.spawn().expect("spawn socket-activated worker"));
    drop(inherited_listener);

    let _socket_environment = ComponentSocketEnvironment::set(&socket_path);
    let plugin = WasmPlugin::new_with_options(
        "integration.component",
        "Systemd activated integration component",
        "1.0.0",
        valid_component(),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            limits: WasmLimits {
                fuel: 100_000,
                max_memory_bytes: 64 * 1024,
                ..WasmLimits::default()
            },
            ..WasmPluginOptions::default()
        },
    )
    .expect("construct signed-component equivalent plugin");
    let response = plugin
        .invoke("run", serde_json::json!({"query":"status"}))
        .await
        .expect("daemon-side component client invokes systemd worker");
    assert_eq!(
        response,
        serde_json::from_str::<serde_json::Value>(QUERY_RESULT)
            .expect("expected component result is valid JSON")
    );

    assert!(
        child.0.try_wait().unwrap().is_none(),
        "worker exited before idle timeout"
    );
    child
        .0
        .kill()
        .expect("stop test worker without waiting for idle timeout");
    let status = child.0.wait().expect("reap test worker");
    assert!(
        !status.success(),
        "worker should exit only after explicit test stop"
    );
}
