(module
  (import "homekhelper" "host_api_version" (func $host-api-version (result i32)))
  (import "homekhelper" "invocation_abi_version" (func $invocation-abi-version (result i32)))
  (import "homekhelper" "capability_granted" (func $capability-granted (param i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 128) "{\22ok\22:true,\22plugin_state_available\22:false}")
  (data (i32.const 256) "{\22error\22:\22incompatible_host\22}")
  (func (export "alloc") (param $size i32) (result i32)
    local.get $size
    i32.const 65536
    i32.gt_u
    if (result i32) i32.const -1 else i32.const 32 end)
  (func (export "run") (param $pointer i32) (param $length i32) (result i64)
    call $host-api-version
    i32.const 1
    i32.ne
    if
      i64.const 29
      i64.const 32
      i64.shl
      i64.const 256
      i64.or
      return
    end
    call $invocation-abi-version
    i32.const 2
    i32.ne
    if
      i64.const 29
      i64.const 32
      i64.shl
      i64.const 256
      i64.or
      return
    end
    i32.const 1
    call $capability-granted
    drop
    i64.const 42
    i64.const 32
    i64.shl
    i64.const 128
    i64.or))
