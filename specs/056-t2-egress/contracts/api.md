# Contract: public surface touched by supervised networking

## `procage-policy`

- `linux::Syscall`: `Connect`, `Bind`, `Listen`, `Sendto`, `Sendmsg`,
  `Sendmmsg` (names `connect`, `bind`, `listen`, `sendto`, `sendmsg`,
  `sendmmsg`).
- `linux::Condition::SocketNotTcp { unix: bool }`,
  `linux::Condition::FlagsAny { arg: u8, mask: u32 }`; `matches` decides
  them as the filter does.
- `linux::LinuxNetwork::Supervised(SupervisedNet)`; `LoopbackRelay`
  removed (hard cut).
- `linux::SupervisedNet::{Proxy, Loopback(Ports)}` (`#[non_exhaustive]`).
- `linux::endpoint::{parse, Addr, AddrError, Call, Rule}`; `Rule::allows`.
- Constants `MSG_FASTOPEN`, `SOCK_STREAM`, `SOCK_TYPE_MASK`,
  `IPPROTO_TCP`.
- Lowering outcomes: `net-proxy` exact on T2; `net-loopback` exact on T1
  and T2 (Linux: TCP only, UDP sockets refused).

## `procage`

- `ReceiptBackend::Linux { network: String, .. }`: `namespace`,
  `supervisor` or `filter`.
- New gaps from `Cage::with_options` (`net-proxy`, `net-loopback`,
  unsupported, subject naming the cause: an enclosing listener, Yama
  `ptrace_scope` 3, `pidfd_getfd` refused with its remedy) and from a spawn
  (`SpawnError::Gaps`) or `Cage::exec` where no supervisor can run.
- Refused network calls in a run's violations: operation `connect`,
  `bind` or `listen`, target `address:port`, kind `connect`, denied by
  `not granted`.

Python and Node.js: no new API; the same policies now build cages on T2
(proxy) and T1/T2 (loopback).
