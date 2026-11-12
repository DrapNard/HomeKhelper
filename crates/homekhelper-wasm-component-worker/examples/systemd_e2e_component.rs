//! Writes a tiny component-model guest for the disposable systemd VM E2E.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::env::args_os()
        .nth(1)
        .ok_or("expected output file path")?;
    let result = r#"{"component_tree":{"type":"card","title":"systemd-worker-ok"}}"#;
    let escaped = result.replace('"', "\\\"");
    let source = format!(
        r#"(component
          (type $host (instance
            (export "host-api-version" (func (result s32)))
            (export "capability-granted" (func (param "capability" s32) (result s32)))))
          (import "homekhelper:guest/host@1.0.0" (instance $host (type $host)))
          (core module $m
            (memory (export "memory") 1)
            (data (i32.const 16) "{escaped}")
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
        output_len = result.len(),
    );
    let bytes = wat::parse_str(source)?;
    std::fs::write(output, bytes)?;
    Ok(())
}
