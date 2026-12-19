//! The transparent listener: a connection starts with one target record in
//! the SOCKS5 address form (kind `1` IPv4, `3` name, `4` IPv6; the address;
//! the port), written by whoever routed the connection here, and carries
//! the client's own bytes after it. The proxy never answers: an allowed
//! target is relayed, a refused one closed.

use std::net::TcpStream;

use crate::socks::{Target, read, target};
use crate::{Protocol, Reason, Refusal, Shared, shown};

/// The record, the decision and the connect; the upstream connection on
/// success (nothing to send first).
pub(crate) fn handshake(shared: &Shared, client: &mut TcpStream) -> Option<(TcpStream, Vec<u8>)> {
    let [kind] = read::<1>(client)?;
    let refuse = |host: &[u8], port: u16, reason: Reason| {
        shared.refuse(Refusal {
            host: shown(host),
            port,
            protocol: Protocol::Transparent,
            reason,
        });
    };
    let (raw, host, port) = match target(client, kind) {
        Target::Read(raw, host, port) => (raw, host, port),
        Target::UnknownKind => {
            refuse(&[], 0, Reason::Malformed(format!("address kind {kind}")));
            return None;
        }
        Target::Ended => return None,
    };
    let host = match host {
        Ok(host) => host,
        Err(why) => {
            refuse(&raw, port, Reason::Malformed(why));
            return None;
        }
    };
    match shared.open(&host, port, Protocol::Transparent) {
        Ok(upstream) => Some((upstream, Vec::new())),
        Err(reason) => {
            refuse(host.to_string().as_bytes(), port, reason);
            None
        }
    }
}
