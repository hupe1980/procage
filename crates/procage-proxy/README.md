# procage-proxy

An egress proxy with a domain allowlist for sandboxed processes and AI
agents: HTTP `CONNECT`, plain HTTP and SOCKS5. Each request's host is
parsed once into a canonical value, checked against the allowlist,
resolved after the check, and connected only at addresses it checked
(private, loopback and cloud-metadata addresses need an allowlisted
range). It never terminates TLS. There is no allow-all.

[procage](https://crates.io/crates/procage) runs one per caged run for
`Network::Proxy`; use this crate directly to serve your own listeners.

```sh
cargo add procage-proxy
```

```rust
use std::net::TcpListener;
use procage_proxy::{Allowlist, Protocol, Proxy};

let allow = Allowlist::new(["crates.io", "*.crates.io", "index.crates.io:443"])?;
let proxy = Proxy::new(allow);
let listener = TcpListener::bind("127.0.0.1:0")?;
let run = proxy.serve(vec![(Protocol::Http, listener)], |refusal| {
    eprintln!("proxy: {refusal}");
})?;
// HTTPS_PROXY=http://{run.addrs()[0].1} for the child; dropping `run`
// closes the listener and every connection.
```

`Proxy::with_decider` asks your code about what the allowlist does
not allow, once per host and port: a canonical bare host (a name or IP
literal), port and protocol. Anything but an allow denies; addresses that
are not public stay refused, unless `with_local_decisions` offers it
loopback and private ones too.

The allowlist binds host names, not content: an allowed host that serves
other sites (shared hosting, domain fronting) is reachable with whatever
they serve.

MSRV: Rust 1.98 (N-2). What stays stable:
<https://hupe1980.github.io/procage/docs/stability/>.

Docs: <https://hupe1980.github.io/procage/docs/> ·
API: <https://docs.rs/procage-proxy>

Licensed under either of Apache License 2.0 or MIT, at your option.
