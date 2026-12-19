//! A cage's own proxy (feature `proxy`): the proxy of a `Network::Proxy`
//! policy, its listeners (HTTP and SOCKS5), the proxy variables, and its
//! refusals in the run's record.
//!
//! On macOS the listeners belong to the cage, in slots: the profile allows
//! a run to connect to its own slot's ports only (escape class R-36), and
//! a slot's ports are compiled into a profile once, so sequential runs
//! reuse slot 0 and its compiled profile. A run holds its slot until no
//! process of the run is left; then the connections still queued are
//! closed unserved and the slot is free. A slot whose run may have left a
//! process behind (detach, a failed kill) is retired: its listeners stay
//! bound, and nothing serves them, until the process exits, so their ports
//! are never handed to a later run.

use std::net::{SocketAddr, TcpListener};
use std::process::Command;

use procage_policy::Network;
use procage_proxy::{Protocol, Proxy, Run};

use crate::violation::{Sink, Violation, lock};

/// The proxy of a cage's `Network::Proxy` policy, built from its
/// allowlist and the options' limits and resolver; `None` for any other
/// network.
pub(crate) fn for_policy(
    policy: &procage_policy::Policy,
    options: &crate::CageOptions,
) -> Option<Proxied> {
    let Network::Proxy(allow) = &policy.net else {
        return None;
    };
    Some(Proxied {
        proxy: options.proxy(allow),
        protocols: vec![
            (Protocol::Http, procage_policy::PROXY_HTTP_PORT),
            (Protocol::Socks5, procage_policy::PROXY_SOCKS_PORT),
        ],
    })
}

/// The proxy and the protocols it serves: both, each with its port in the
/// run's network namespace (Linux; macOS binds its own).
#[derive(Debug, Clone)]
pub(crate) struct Proxied {
    proxy: Proxy,
    /// Each protocol with its port in the run's network namespace.
    protocols: Vec<(Protocol, u16)>,
}

impl Proxied {
    /// Each protocol with its port in the run's network namespace.
    #[cfg(target_os = "linux")]
    pub(crate) fn protocols(&self) -> &[(Protocol, u16)] {
        &self.protocols
    }

    /// The allowlist.
    #[cfg(target_os = "linux")]
    pub(crate) fn allowlist(&self) -> &procage_policy::Allowlist {
        self.proxy.allowlist()
    }

    /// Whether a decider answers what the allowlist does not allow.
    #[cfg(target_os = "linux")]
    pub(crate) fn decides(&self) -> bool {
        self.proxy.has_decider()
    }

    /// Serves the run's listeners for run `run` (its first process id);
    /// refusals go into `record` when the run reports violations.
    pub(crate) fn serve(
        &self,
        listeners: Vec<(Protocol, TcpListener)>,
        record: Option<Sink>,
        run: u32,
    ) -> Option<Run> {
        self.proxy
            .clone()
            .with_run(run)
            .serve(listeners, move |refusal| {
                if let Some(record) = &record {
                    lock(record).push(Violation::refused(&refusal));
                }
            })
            .ok()
    }
}

/// Points the usual proxy variables at the run's addresses (the child sees
/// these, whatever the environment policy passes) and removes the
/// exceptions, which could only make a client try a route that fails.
pub(crate) fn set_env(command: &mut Command, addrs: &[(Protocol, SocketAddr)]) {
    let url = |p: Protocol| {
        addrs
            .iter()
            .find(|(q, _)| *q == p)
            .and_then(|(_, a)| match p {
                Protocol::Http => Some(format!("http://{a}")),
                Protocol::Socks5 => Some(format!("socks5h://{a}")),
                _ => None,
            })
    };
    let http = url(Protocol::Http);
    let all = url(Protocol::Socks5).or_else(|| http.clone());
    for (names, value) in [
        (["HTTP_PROXY", "http_proxy"], &http),
        (["HTTPS_PROXY", "https_proxy"], &http),
        (["ALL_PROXY", "all_proxy"], &all),
    ] {
        if let Some(v) = value {
            for name in names {
                command.env(name, v);
            }
        }
    }
    for name in ["NO_PROXY", "no_proxy"] {
        command.env_remove(name);
    }
}

/// A cage's listener slots (macOS).
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(crate) struct Pool {
    protocols: Vec<Protocol>,
    slots: std::sync::Mutex<Vec<Slot>>,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct Slot {
    /// One listener per protocol; empty once retired.
    listeners: Vec<(Protocol, TcpListener)>,
    addrs: Vec<(Protocol, SocketAddr)>,
    state: State,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    Held,
    Retired,
}

/// A slot a run took: its index, copies of its listeners for the run's
/// proxy, and their addresses.
#[cfg(target_os = "macos")]
pub(crate) struct Taken {
    pub(crate) index: u32,
    pub(crate) listeners: Vec<(Protocol, TcpListener)>,
    pub(crate) addrs: Vec<(Protocol, SocketAddr)>,
}

#[cfg(target_os = "macos")]
impl Pool {
    /// A pool with slot 0 bound, for `proxied`'s protocols.
    pub(crate) fn new(proxied: &Proxied) -> std::io::Result<Pool> {
        let protocols: Vec<Protocol> = proxied.protocols.iter().map(|&(p, _)| p).collect();
        let first = Slot::bind(&protocols)?;
        Ok(Pool {
            protocols,
            slots: std::sync::Mutex::new(vec![first]),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The profile parameters of slot `index`: its ports.
    pub(crate) fn overrides(&self, index: u32) -> Vec<(String, String)> {
        let slots = self.lock();
        let Some(slot) = slots.get(index as usize) else {
            return Vec::new();
        };
        slot.addrs
            .iter()
            .filter_map(|(protocol, addr)| {
                let param = match protocol {
                    Protocol::Http => procage_policy::PROXY_HTTP_PARAM,
                    Protocol::Socks5 => procage_policy::PROXY_SOCKS_PARAM,
                    _ => return None,
                };
                Some((param.to_string(), format!("localhost:{}", addr.port())))
            })
            .collect()
    }

    /// Holds the lowest free slot, binding a new one when none is free.
    /// Connections queued on the slot meanwhile are closed unserved first.
    pub(crate) fn take(&self) -> std::io::Result<Taken> {
        let mut slots = self.lock();
        let index = loop {
            match slots.iter().position(|s| s.state == State::Free) {
                Some(index) if slots[index].listeners.iter().all(|(_, l)| drain(l)) => {
                    break index;
                }
                Some(index) => slots[index].retire(),
                None => {
                    slots.push(Slot::bind(&self.protocols)?);
                    break slots.len() - 1;
                }
            }
        };
        let slot = &mut slots[index];
        let listeners = slot
            .listeners
            .iter()
            .map(|(p, l)| Ok((*p, l.try_clone()?)))
            .collect::<std::io::Result<Vec<_>>>()?;
        slot.state = State::Held;
        Ok(Taken {
            index: u32::try_from(index).unwrap_or_else(|_| unreachable!("fewer than 2^32 slots")),
            listeners,
            addrs: slot.addrs.clone(),
        })
    }

    /// Ends a run's hold on slot `index`: free again when `clean` (no
    /// process of the run is left and its proxy stopped); otherwise
    /// retired. `true` when freed.
    pub(crate) fn release(&self, index: u32, clean: bool) -> bool {
        let mut slots = self.lock();
        let Some(slot) = slots.get_mut(index as usize) else {
            return false;
        };
        if slot.state != State::Held {
            return slot.state == State::Free;
        }
        if clean {
            slot.state = State::Free;
        } else {
            slot.retire();
        }
        clean
    }

    /// Slots per state (free, held, retired), for tests.
    pub(crate) fn census(&self) -> (usize, usize, usize) {
        let slots = self.lock();
        let count = |state| slots.iter().filter(|s| s.state == state).count();
        (
            count(State::Free),
            count(State::Held),
            count(State::Retired),
        )
    }
}

#[cfg(target_os = "macos")]
impl Slot {
    /// Never used again: the listeners stay bound, and nothing serves them,
    /// until the process exits, so their ports can never be another run's.
    fn retire(&mut self) {
        self.state = State::Retired;
        for (_, listener) in self.listeners.drain(..) {
            std::mem::forget(listener);
        }
    }

    fn bind(protocols: &[Protocol]) -> std::io::Result<Slot> {
        let mut listeners = Vec::new();
        let mut addrs = Vec::new();
        for &protocol in protocols {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            addrs.push((protocol, listener.local_addr()?));
            listeners.push((protocol, listener));
        }
        Ok(Slot {
            listeners,
            addrs,
            state: State::Free,
        })
    }
}

/// Accepts and closes every connection queued on `listener`, without
/// blocking; `false` when that failed (the slot is then retired).
#[cfg(target_os = "macos")]
fn drain(listener: &TcpListener) -> bool {
    if listener.set_nonblocking(true).is_err() {
        return false;
    }
    let drained = loop {
        match listener.accept() {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break true,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
            Err(_) => break false,
        }
    };
    listener.set_nonblocking(false).is_ok() && drained
}
