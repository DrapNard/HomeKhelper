(component
  (type $host (instance
    (export "host-api-version" (func (result s32)))
    (export "capability-granted" (func (param "capability" s32) (result s32)))))
  (import "homekhelper:guest/host@1.0.0" (instance $host (type $host)))
  (alias export $host "capability-granted" (func $capability-granted))
  (core func $capability-granted-core (canon lower (func $capability-granted)))
  (core module $m
    (import "$root" "capability-granted" (func (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 16) "{\22granted\22:true}")
    (data (i32.const 64) "{\22granted\22:false}")
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (func (export "run") (param i32 i32) (result i32)
      i32.const 1
      call 0
      if
        i32.const 0
        i32.const 16
        i32.store
        i32.const 4
        i32.const 16
        i32.store
      else
        i32.const 0
        i32.const 64
        i32.store
        i32.const 4
        i32.const 17
        i32.store
      end
      i32.const 0))
  (core instance $i
    (instantiate $m
      (with "$root"
        (instance
          (export "capability-granted" (func $capability-granted-core))))))
  (type $run-type (func (param "input" string) (result string)))
  (func $run (type $run-type)
    (canon lift (core func $i "run")
      (memory (core memory $i "memory"))
      (realloc (core func $i "realloc"))
      string-encoding=utf8))
  (export "run" (func $run)))
