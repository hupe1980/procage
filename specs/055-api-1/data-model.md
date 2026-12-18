# Data model: The API that 1.0 freezes

| Entity | Fields | Rules |
|---|---|---|
| `Policy` (+ `workdir`) | as 0.8, plus `workdir: Option<AbsPath>` | `workdir` covered by a read, write or exec rule (literal or subpath) and by no hide rule (`PolicyError::Workdir`); gives no access |
| `Policy::accept` | `BTreeSet<Construct>` | approximations the policy accepts by name; written only when not empty; in the digest; listed in plan, `explain`, receipt; presets v4 with `tmpdir`: `{grant-tmpdir}` |
| `Network::Proxy(Allowlist)` | the allowlist | at least one entry; no allow-all; part of the digest |
| `Allowlist` | ordered entries: name, wildcard suffix (two or more labels), optional port; address range | built only by `Allowlist::new`; serialised as canonical strings, read back through `new` |
| Policy document v2 | `version: 2`, optional `$schema`, the policy's fields | unknown fields and other versions refused; `$schema` ignored, never written |
| `SpawnArgs` | grant bindings (name, path), descriptors (`fd`, `fds`) | per spawn; `tmpdir` reserved |
| `CageOptions` | lowering, violations, link audit and exemptions, handoff audit, walk limit, policy in receipt, output limit (64 MiB), proxy limits and resolver; macOS compile limit; Linux tier, homes, runtime dirs, Landlock ABI | private fields; builders |
| `Output` | status, stdout, stderr, violations, receipt, `timed_out`, `truncated` | each stream ≤ the output limit; `timed_out` only when the child was still running at the deadline |
| `ViolationKind` | Read, Write, Exec, Connect, Signal, Other | from one table per OS; unlisted → Other |
| `CageError` / `SpawnError` | per phase, union of both OSes | `hint()`; `{}` one line, `{:#}` one item per line and the hint |

## State transitions

```text
Child:  running ─ wait/try_wait/wait_timeout sees exit → exited (run not ended)
        running/exited ─ kill / output / receipt / audit / drop → run ended (no process left)
        any ─ detach → released (no lifetime control)
output: spawn → readers start → child exits (or deadline → kill) → run ended
        → record complete → readers joined (≤ 2 s) → Output
```
