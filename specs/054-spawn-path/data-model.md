# Data model: A fast and bounded spawn path

All in memory, in the caller process.

| Entity | Fields | Lifetime | Rules |
|---|---|---|---|
| Compiled profile (`Bytecode`) | bytes | until the last holder drops it | counted (compiles, live) for tests |
| Process-wide cache | ≤ 32 × (SHA-256 key, profile) | process | most recent first; only a cage's own profile, never proxy-bound |
| Slot table | (run-marker slot, proxy slot) → profile | the cage and its live runs (`Arc`) | filled only by a compile with that pair's parameters; a retired run-marker slot's entries removed |
| Run-marker slot | number, state `InUse`/`Retired` | process | lowest free first; `Retired` never reused |
| Proxy slot | listeners (one per protocol), addresses, profile overrides, state | the cage and its live runs; `Retired` listeners until process exit | `Free → Held → Free` only after a clean end, drained; otherwise `Held → Retired` |
| Lease | run-marker `Run`, proxy slot index, the cage's `Slots` | one run | freed or retired at run end; retired on `detach` and failed spawns |
| Process handle (Linux) | pidfd, start time | one signal | signal only when the start time read after opening equals the listing's |
| `Done` (Linux) | flag + condition variable | one run | set by the supervisor when no process of the run is left |
| Link-check entry (`Meta`) | kind, link count, device, inode, owner | one walk | from `lstat` (per-file) or a bulk record; a bulk error is an unreadable entry |

## State transitions

```text
proxy slot:  (bind) → Free → Held ─ clean end, loops stopped, drained → Free
                              └──── detach / failed kill / no fence / loops late → Retired (listeners leaked)
run-marker:  Free → InUse ─ end found nothing and record delivered → Free
                         └─ otherwise / detach / dropped → Retired
```
