(module
  (import "homekhelper" "host_api_version" (func $host-api-version (result i32)))
  (import "homekhelper" "capability_granted" (func $capability-granted (param i32) (result i32)))
  (func (export "run")
    call $host-api-version
    i32.const 1
    i32.ne
    if unreachable end
    i32.const 1
    call $capability-granted
    drop))
