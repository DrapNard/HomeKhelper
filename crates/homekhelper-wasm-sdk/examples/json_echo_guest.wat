(module
  (import "homekhelper" "host_api_version" (func $host-api-version (result i32)))
  (import "homekhelper" "invocation_abi_version" (func $invocation-abi-version (result i32)))
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32)
    i32.const 32)
  (func (export "run") (param $pointer i32) (param $length i32) (result i64)
    call $host-api-version
    i32.const 1
    i32.ne
    if unreachable end
    call $invocation-abi-version
    i32.const 2
    i32.ne
    if unreachable end
    local.get $length
    i64.extend_i32_u
    i64.const 32
    i64.shl
    local.get $pointer
    i64.extend_i32_u
    i64.or))
