# Research: Transparent egress on Linux T1

Date: 2026-12-19. Measured on Linux 7.0 (Docker Desktop's linuxkit kernel,
aarch64) in the `rust:1.99` image with seccomp and AppArmor unconfined
(tier T1).

## What 056 already gives

- The run's seccomp supervisor performs `connect` itself on a duplicate of
  the child's socket (`pidfd_getfd`), with its own copy of the address,
  and answers the child with the kernel's result; blocking connects run on
  a per-run worker pool. Every IP call is performed, never continued.
- On T1 `Network::Proxy` keeps its own network namespace: the child brings
  up `lo`, listens on the proxy ports and hands the listeners over before
  it drops its capabilities.
- What 056 does not give: any route for a program that ignores the proxy
  variables. It neither answers DNS nor routes a direct connect, on any
  tier.

So 058 is not delivered by 056, but its mechanism can be 056's.

## Prior art

| Approach | Used by | How a flow is named | Fit |
|---|---|---|---|
| Proxy variables only, direct routes blocked | Claude Code's sandbox runtime (bubblewrap with `--unshare-net` and a bridged proxy), Codex, nono, httpjail on macOS ("weak mode") | by the program (`CONNECT`) | today's procage; programs that ignore the variables fail |
| netfilter `REDIRECT`/`TPROXY` in a namespace + embedded DNS | httpjail on Linux (nftables, needs root), the contribution behind the first version of this record | SNI / `Host` from the bytes | needs netfilter tables and modules, parsers, rules for nameless flows, a CDN rule |
| TUN device + userspace TCP/IP stack | pasta/passt, slirp4netns, gVisor netstack, tun2socks | by address (or by fake-IP DNS) | a second network stack, or a helper process and a dependency; gives full reach, which an allowlist then has to take away |
| Fake-IP DNS + redirection | sing-box, Clash/mihomo, Surge (`198.18.0.0/15`) | by the synthetic address the DNS answer handed out | names every TCP protocol, no shared addresses |
| Seccomp notification that performs `connect` | Syd; procage 056 | — | already in procage |

Landlock: TCP port rules since ABI 4; UDP rights (bind, connect-send) in
ABI 10 (Linux 7.2). Both match ports, not addresses, so neither can confine
DNS without a namespace (decides the T2 question).

## Decision

**Fake-IP DNS answered by the run, plus the supervisor routing `connect`
into the existing proxy**, inside the T1 namespace that already is the
boundary.

- Naming by synthetic address removes every naming problem of the first
  version at once: SSH, databases and other server-speaks-first protocols
  work; two names never share an address; nothing is parsed; there is no
  naming deadline. What remains is exactly the proxy's `CONNECT` decision.
- Routing by the supervisor costs one notification per `connect` (none per
  byte) and needs no netfilter, no kernel module, no capability after the
  child sequence. It cannot widen the boundary: the duplicate socket lives
  in the run's namespace.
- DNS reaches the run by one local route (`local 0.0.0.0/0 dev lo`), which
  makes every IPv4 address local in the namespace; the answerer binds
  `0.0.0.0:53` and answers from the address the query went to
  (`IP_PKTINFO`). Verified before building: a connected UDP client (glibc,
  Go), an unconnected one that checks the answer's source (musl), UDP to
  another port (`ECONNREFUSED` at once), TCP to an unlistened address
  (`ECONNREFUSED`), all in a user-namespace-owned network namespace.

Rejected, with reasons in the spec's Clarifications: SNI/`Host` naming,
netfilter, a TUN stack, rewriting `/etc/resolv.conf`, supervising `sendto`,
a new `Network::Transparent` intent, T2 routing.

## Dependencies

None. The DNS codec is about 120 lines (one question, `A` answers only,
no compression on input), the route one 36-byte netlink message, the
answerer's I/O two `recvmsg`/`sendmsg` wrappers in `linux::sys`. No crate
(hickory-proto, rtnetlink, netlink-packet-route) brings value for that
size: each would add a dependency tree larger than the code it replaces.

## Measurements

`PROCAGE_MEASURE=1 cargo test -p procage --test proxy measure_transparent_egress`
on the T1 lane (Linux 7.0, aarch64, Docker Desktop, debug build), medians:

- spawn of a T1 proxy run (`/usr/bin/true`, 100 each): see the table
  below.
- echo round trip on a new connection (200 each): `CONNECT` through
  `HTTPS_PROXY` against resolve-and-connect routed by the supervisor.

| Measure | Without routing | With routing |
|---|---|---|
| spawn (µs) | 1460 | 1631 |
| round trip on a new connection (µs) | 376 | 488 |

The routed round trip includes the child's own DNS query (the `CONNECT`
one does not resolve in the child).

Routing costs about 170 µs per spawn (the route message, the DNS socket
and the supervisor's start) and about 110 µs per new connection (a DNS
round trip to the run and a supervised `connect`); both are small next to
any real network round trip.
