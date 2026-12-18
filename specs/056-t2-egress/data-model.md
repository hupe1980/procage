# Data model: allowlisted egress on Linux T2, and loopback on Linux

| Entity | Fields | Rules |
|---|---|---|
| `SupervisedNet` (plan) | `Proxy` or `Loopback(Ports)` | built by the lowering for T2 `Network::Proxy` and T1/T2 `Network::Loopback` only |
| `LinuxNetwork::Supervised` | the `SupervisedNet` | replaces the never-built `LoopbackRelay`; no network namespace |
| `endpoint::Addr` | `Unspec` or an IP socket address | parsed from at most 128 bytes; `AF_INET` ≥ 16, `AF_INET6` ≥ 24 bytes; anything else an `AddrError` |
| `endpoint::Rule` | the `SupervisedNet`, the run's listener addresses, the first unprivileged port | one decision per `Call` (`Connect`, `Bind`, `Listen`); IPv4-mapped counts as IPv4 |
| `Condition::SocketNotTcp { unix }` | whether `AF_UNIX` is allowed | denies `socket` unless TCP stream on `AF_INET`/`AF_INET6` (protocol 0 or 6), or `AF_UNIX` with `unix` |
| `Condition::FlagsAny { arg, mask }` | argument index, bit mask | denies when any bit of `mask` is set in the argument's low 32 bits |
| Receipt `backend.network` (Linux) | `namespace`, `supervisor` or `filter` | how the run's network was confined |

## State transitions (one supervised call)

```text
notified ─ process found, socket duplicated, kind checked ─┬─ Unix connect/bind ─ backstop? ─ yes → CONTINUE / no → EPERM
                                                           ├─ other kind → EPERM (recorded)
                                                           └─ TCP ─ address read once ─ still valid? ─ no → dropped
                                                                                                     └─ yes ─ rule ─ refused → EPERM (recorded)
                                                                                                                    └─ allowed → performed on the duplicate (blocking connect: on a worker) → kernel's result
```
