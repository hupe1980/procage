# Contract: Base V4

```rust
pub enum Base { None, V1, V2, V3, V4 } // V4: V3 + quiet denies (macOS); V2 on Linux. JSON "v4".
pub enum Construct { …, BaseV4 }        // "base-v4": exact on macOS, T1, T2

pub mod base {
    pub const MACOS_V4_QUIET_SERVICES: &[&str];   // analyticsd, analyticsd.messagetracer, system.logger
    pub const MACOS_V4_QUIET_BUNDLES: &[&str];    // CoreDevice.framework, CoreSimulator.framework
    pub const MACOS_V4_QUIET_INFO_TYPES: &[&str]; // vfs.disk-space
    pub fn macos_v4_quiet() -> Vec<Rule>;         // V3's quiet rules, then these three
}
pub mod sbpl { pub enum Filter { …, InfoType(String) } } // (info-type "…"), escaped
pub mod presets { minimal::v4(), agent_readonly::v4(root), agent_workspace::v4(root), build::v4(root) }
```

Rendering (after `(deny default)`, before every allow):

```text
(deny file-read* (require-any (subpath "/Library/Developer/PrivateFrameworks/CoreDevice.framework") (subpath "/Library/Developer/PrivateFrameworks/CoreSimulator.framework")) (with no-report))
(deny mach-lookup (require-any (global-name "com.apple.analyticsd") (global-name "com.apple.analyticsd.messagetracer") (global-name "com.apple.system.logger")) (with no-report))
(deny system-info (info-type "vfs.disk-space") (with no-report))
```

Bindings: Python `Policy.preset(name, version: Literal[1, 2, 3, 4], workspace=None)`,
Node.js `Policy.preset(name, version: 1 | 2 | 3 | 4, options?)`; any other
version raises/throws `PolicyError`. A JSON policy may name `"base": "v4"`.
