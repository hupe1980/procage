+++
title = "Egress proxy, allowlist and per-flow decisions"
description = "Limit a sandboxed child process's network to an allowlist of hosts, or decide each flow in your code: a per-run HTTP and SOCKS5 proxy, checked DNS, no direct route."
weight = 81

[extra]
seo_title = "Egress allowlist and per-flow decisions for sandboxed processes · procage"
group = "Guides"
nav = "Proxy"
+++

With `Network::Proxy`, each run gets a proxy of its own that connects only to the hosts an allowlist names, and the kernel keeps the child from every other route. Works on macOS and both Linux tiers. Needs the `proxy` feature (on by default; without it: `CageError::ProxyFeature`).

```rust
use procage::policy::{Allowlist, Network};
use procage::{Cage, CageOptions, ViolationKind};

let mut policy = policy.clone();
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io", "static.rust-lang.org"])?);
let cage = Cage::with_options(&policy, &CageOptions::default().with_violations())?;
let out = cage.output(std::process::Command::new("cargo").arg("fetch"))?;
for v in out.violations.iter().filter(|v| v.kind == ViolationKind::Connect) {
    eprintln!("sandbox: {v}"); // proxy (pid 0) was denied network-outbound evil.example:443 (not on the allowlist)
}
```

Each run's proxy serves HTTP (`CONNECT` and plain HTTP) and SOCKS5 on loopback listeners of its own, both decided by the one allowlist. `CageOptions::with_proxy_limits` sets its connection and timeout limits, `CageOptions::with_proxy_resolver` the resolver of the names it allows (default: the system resolver). The `proxy_fetch` example (`cargo run --example proxy_fetch`) fetches one allowed and one refused host.

The child gets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (and their lower-case forms) naming its run's proxy; `NO_PROXY` is removed. On macOS and Linux tier T2, programs that ignore these variables fail: there is no direct route. On Linux tier T1 they reach the same hosts through the same proxy ([below](#programs-that-ignore-the-proxy-variables-linux-t1)).

## What the allowlist allows

| Entry | Allows |
|---|---|
| `crates.io` | that host, any port |
| `api.example.com:443` | that host on port 443 |
| `*.npmjs.org` | every subdomain (not `npmjs.org` itself) |
| `192.0.2.0/24`, `[2001:db8::]/32`, `10.1.2.3` | those addresses, as literals or after resolution |

`*` and a wildcard over one label (`*.com`) are refused when the list is built: there is no allow-all entry. An empty list allows nothing: each flow is refused, or left to a [decider](#deciding-each-flow).

## How a request is decided

- **One canonical host.** The host a request names (a `CONNECT` target, an absolute `http://` URI, a SOCKS5 name or address) is parsed once: lower case, one trailing dot removed, A-labels only. That value is checked and connected to. NUL and control bytes, percent encoding, userinfo, non-ASCII names and a `Host` header that differs from the URI are refused.
- **Addresses are addresses.** Every IPv4 notation (`2130706433`, `0x7f.1`, `017700000001`, `127.1`) and IPv4-mapped IPv6 read as the address they are, and need a range entry.
- **Resolution is checked.** A name the list refuses is never resolved. An allowed name is resolved once; loopback, private, link-local (cloud metadata included), shared and other non-public addresses, also inside mapped or translated IPv6, are refused unless a range entry holds them. The proxy connects to the address it checked.
- **No content.** After the `CONNECT` or SOCKS5 reply the proxy relays bytes unchanged. It never terminates TLS. The allowlist binds host names, not content: a host that serves other sites (shared hosting, domain fronting through a CDN) is reachable with whatever they serve.
- **Bounded.** By default a run has at most 64 connections and 10 seconds for a handshake and a connect (`with_proxy_limits` changes both); its connections close when the run ends.

## Deciding each flow

`CageOptions::with_proxy_decider` asks your code about each flow the allowlist does not allow, instead of refusing it: a permission service, a prompt to the user, a rule of your own.

```rust
use procage::proxy::Flow;

let options = CageOptions::default().with_violations().with_proxy_decider(|flow: &Flow| {
    flow.host == "pypi.org" || flow.host.ends_with(".pythonhosted.org")
});
```

- **What it is given.** `Flow { host, port, protocol, run }`. `host` is the canonical bare host: lower case, no trailing dot, A-labels, IPv6 without brackets, never with the port. It is the same whether the name came from a `CONNECT`, a plain HTTP request, SOCKS5, a transparent connect or a DNS query, so `host` alone is a stable permission key. `port` is 0 for a DNS query; `protocol` is `http`, `socks5`, `transparent` or `dns`; `run` is the run's process id.
- **Once per host and run.** The first answer for a host holds for the rest of the run, at every port and on every route; flows to a host being decided wait for that one decision. The next run asks again. Hosts the allowlist allows are never asked about.
- **Fails closed.** `false`, an `Err` or a panic denies the flow, as does, in Python and Node.js, an exception, a rejection, any answer other than `true` or no answer within the timeout. Nothing falls back to a direct route. A decision that failed is not remembered: the next flow to that host asks again. Each denial is a `connect` violation (or `network-dns`) whose target says `denied by the caller's decision` or `no decision: …`.
- **Not everything is asked.** Malformed requests, the connection limit and addresses that are not public (loopback, private, link-local, cloud metadata) outside an allowlisted range are refused before any decision. An allowed name is resolved after the decision and connected to only at an address that passes the same checks. An address is decided as itself, so a name that was denied is not reached through its address.
- **Linux T1.** The run's DNS asks at the query (`host` is the name, `port` 0, `protocol` `dns`): an allowed name gets its run address, a denied one `REFUSED`, and the connect that follows is not asked about again. A connect to a public address outside the ranges is asked about as that address. Resolvers give up after about 5 seconds per try: a slower decider can lose the first query.
- **Where it runs.** On a proxy thread, while the flow waits and counts against the run's connection limit. It may block; from async Rust capture a `tokio::runtime::Handle` and call `handle.block_on(...)` in it.
- **Receipts** say `egress_decider: true` for a run whose proxy had a decider.

From Python: `Cage(policy, decide=fn, decide_timeout=30.0)`, where `fn(flow)` returns `True` to allow ([Python](@/docs/python.md)). From Node.js: `new Cage(policy, { decide, decideTimeoutMs })`, where `decide(flow)` returns `true` or a promise of it ([Node.js](@/docs/nodejs.md)).

## How the child is kept to it

| System | Boundary |
|---|---|
| macOS | The profile allows outbound connections to the run's proxy ports only: loopback ports of the run's own, passed as profile parameters. Every other address, UDP and DNS included, is denied. |
| Linux T1 | The child runs in a network namespace of its own. Before it is restricted it brings up the namespace's loopback, listens there on the proxy ports, and hands the listeners to the parent, which serves them. They are the only endpoints the child can reach; Landlock allows the child's own connects to those ports only (ABI 4+), and seccomp allows only IP sockets (and Unix sockets if `ipc.unix_sockets` names paths). The run's seccomp supervisor routes the child's other connects to the same proxy (transparent egress, below); nothing it does can leave the namespace. |
| Linux T2 | No network namespace, and port rules alone are no boundary (TCP Fast Open, MPTCP). The run's [seccomp supervisor](@/docs/linux.md#loopback-and-proxy-only-networking) decides every `connect`, `bind` and `listen` and performs the allowed ones itself on a duplicate of the child's socket: the child connects to its run's own listeners (fresh loopback ports per run, bound until no process of the run is left) and nothing else; it cannot bind or listen on an IP socket, and only TCP stream sockets exist. Needs `pidfd_getfd`: in Docker, `--cap-add SYS_PTRACE` (otherwise a capability gap that says so). |

A run cannot reach another run's proxy: on macOS its profile names only its own ports, on Linux the other run's listeners are in another namespace.

On macOS a cage keeps one set of listeners per concurrent run, each compiled once, so a proxied spawn costs what a cached spawn costs. A detached run's listeners stay bound, unserved, until your process exits, so no later run gets its ports. The escape suites test every direct route on each tier and the parser's single reading of a host; a fuzz target backs the parser.

## Programs that ignore the proxy variables (Linux T1)

Many programs never read `HTTPS_PROXY`: Node.js's `fetch`, `git` over SSH, tools built without proxy support, anything that opens a socket itself. On tier T1 they work under the same allowlist, with nothing to configure:

- **The run answers its own DNS.** Inside the run's network namespace every IPv4 address is local, and a DNS answerer of the run listens on port 53, so a query to any nameserver reaches it, whatever the resolver (glibc, musl, Go). It answers a name the allowlist names (at any port), or the [decider](#deciding-each-flow) allows, with a *run address* of its own from `198.18.0.0/15`, the same one for the whole run (at most 16 384 names), and every other name with `REFUSED`, reported as `network-dns`. Other record types of an allowed name (`AAAA`, `HTTPS`, `SVCB`, …) get an empty answer. No query ever leaves the run, so names cannot carry data out.
- **The supervisor routes the connect.** The run's [seccomp supervisor](@/docs/linux.md#loopback-and-proxy-only-networking) handles each `connect`. A TCP connect to a run address is connected to the proxy's transparent listener in the run's namespace, followed by a record naming the host and port; one to an address inside an allowlisted range likewise, naming the address. The proxy then decides exactly as for an HTTP `CONNECT`: the allowlist at that port, one resolution, the address checks. A connect to the proxy's own ports is made as asked; every other connect fails with `EPERM` and is reported.
- **Every TCP protocol works**, since the host comes from the address, not from the bytes: TLS, plain HTTP, SSH, a database. Two names never share an address, so allowing one tenant of a CDN does not allow the next.
- **UDP** to any other port meets no socket and fails at once (`ECONNREFUSED`), so HTTP/3 clients fall back to TCP without waiting.

The receipt's `backend.network` says `transparent`. Where the run's supervisor cannot run (an enclosing seccomp listener, Yama `ptrace_scope` 3, `pidfd_getfd` refused) the cage is built without the routing and says `namespace`: the namespace is the boundary either way.

What it does not do: IPv6 run addresses (no `AAAA` answers; a nameserver reachable only over IPv6 gets no answer), DNS over TCP or encrypted DNS to a resolver of the program's own choosing (an ordinary connect: refused unless a range allows that resolver, and the addresses it returns are real ones, reached only inside a range), and `getpeername` on a routed socket names the transparent listener, not the run address. macOS and tier T2 keep the proxy variables only: without a network namespace a datagram's destination cannot be confined (`sendmsg` carries it where seccomp cannot look, and Landlock's UDP rules match ports, not addresses).

## Without procage

`procage::proxy` is the `procage-proxy` crate: std only, no `unsafe`. Its `Allowlist` is the policy's own (`procage_policy::net::Allowlist`, re-exported). It serves listeners you give it, for any process:

```rust
use std::net::TcpListener;
use procage::proxy::{Allowlist, Protocol, Proxy};

let proxy = Proxy::new(Allowlist::new(["crates.io"])?);
let run = proxy.serve(vec![(Protocol::Http, TcpListener::bind("127.0.0.1:0")?)], |r| eprintln!("{r}"))?;
// … dropping `run` (or `run.close()`, which says whether its accept loops
// ended within a second) stops serving and closes every connection.
```

## URL-level rules: bring your own proxy

procage decides per host, never per URL: its proxy does not terminate TLS. For rules on method or path, run your own TLS-terminating proxy and cage the child with `Network::Loopback` at that proxy's port, with the proxy variables on the command. On macOS, T1 and T2 the child then connects to loopback at that port and nowhere else.

```rust
use procage::policy::{Network, Port, Ports};

policy.net = Network::Loopback(Ports::List([Port::new(8080)?].into()));
let mut cmd = std::process::Command::new("pip");
cmd.args(["install", "requests"]);
for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
    cmd.env(var, "http://127.0.0.1:8080");
}
cmd.env("SSL_CERT_FILE", "/path/to/your-proxy-ca.pem");
let out = Cage::new(&policy)?.output(&mut cmd)?;
```

- **CA trust is per client**: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CARGO_HTTP_CAINFO`, …, at a path the policy lets the child read. Clients that pin certificates fail.
- **Programs that ignore the proxy variables fail closed** on every system: transparent egress (T1) routes only to procage's own proxy.
- **The CA key and the decrypted traffic stay with you**, outside procage's trust boundary; protect the proxy as the boundary it now is.
