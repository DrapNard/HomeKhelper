#![cfg(target_os = "linux")]

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::{fd::AsRawFd, unix::net::UnixListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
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

#[derive(Serialize)]
struct Request {
    component_base64: String,
    invocation_abi_version: u32,
    input: serde_json::Value,
    fuel: u64,
    max_memory_bytes: usize,
    max_tables: usize,
    max_table_elements: usize,
    max_instances: usize,
    max_component_handles: usize,
    max_hostcall_fuel: usize,
    capabilities: Vec<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    result: Option<serde_json::Value>,
    error: Option<String>,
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

#[test]
fn systemd_activated_worker_process_executes_a_component_over_its_unix_socket() {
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

    let component = valid_component();
    let request = Request {
        component_base64: base64::engine::general_purpose::STANDARD.encode(component),
        invocation_abi_version: 2,
        input: serde_json::json!({"query":"status"}),
        fuel: 100_000,
        max_memory_bytes: 64 * 1024,
        max_tables: 1,
        max_table_elements: 10_000,
        max_instances: 1,
        max_component_handles: 1024,
        max_hostcall_fuel: 64 * 1024,
        capabilities: vec![1],
    };
    let mut frame = serde_json::to_vec(&request).unwrap();
    frame.push(b'\n');
    assert!(frame.len() <= homekhelper_wasm_component_worker::MAX_FRAME_BYTES);

    let mut client = std::os::unix::net::UnixStream::connect(&socket_path)
        .expect("connect through the inherited worker listener");
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    client.write_all(&frame).expect("send component invocation");
    let mut response_frame = Vec::new();
    BufReader::new(client)
        .read_until(b'\n', &mut response_frame)
        .expect("read bounded worker response");
    assert!(response_frame.len() <= 68 * 1024);
    assert_eq!(response_frame.last(), Some(&b'\n'));
    let response: Response =
        serde_json::from_slice(&response_frame[..response_frame.len() - 1]).unwrap();
    assert_eq!(response.error, None, "worker returned an error");
    assert_eq!(
        response.result,
        Some(serde_json::from_str(QUERY_RESULT).unwrap())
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
