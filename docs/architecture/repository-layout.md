# Proposed Repository Layout

``` text
HomeKhelper/
├── Cargo.toml
├── README.md
├── ROADMAP.md
├── CONTRIBUTING.md
├── crates/
│   ├── homekhelper-core/
│   ├── homekhelper-daemon/
│   ├── homekhelper-api/
│   ├── homekhelper-events/
│   ├── homekhelper-auth/
│   ├── homekhelper-config/
│   ├── homekhelper-state/
│   ├── homekhelper-capabilities/
│   ├── homekhelper-plugin-api/
│   ├── homekhelper-plugin-runtime/
│   ├── homekhelper-wasm-runtime/
│   ├── homekhelper-platform/
│   └── homekhelper-sdk/
├── platform/
│   ├── linux/
│   └── macos/
├── tools/
│   ├── corec/
│   └── homectl/
├── modules/
├── web/
├── docs/
└── rfcs/
```

The implementation may consolidate crates early to avoid premature
fragmentation. Logical modularity does not require one process or crate
per subsystem.
