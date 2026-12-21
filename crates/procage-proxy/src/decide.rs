//! Decisions: what a run does with a flow its allowlist does not allow.
//!
//! A [`Decide`] (the caller's code) answers allow or deny for one host at
//! one port. A run asks it at most once for each: the answer holds for the
//! rest of the run on every route, and flows for a decision that is pending
//! wait for it. A decision that fails (an `Err`, a panic) denies its flow
//! and is not remembered, so the next flow asks again.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe, catch_unwind};
use std::sync::{Condvar, Mutex, MutexGuard};

use crate::{Host, Protocol, Reason, shown};

/// The most decisions a run remembers; past it each flow to a new host or
/// port asks again.
pub(crate) const MAX_DECISIONS: usize = 16_384;

/// One flow as a decider sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Flow {
    /// The host in its one canonical form ([`Host::parse`]), without port
    /// or brackets: a name in lower case without a trailing dot, in ASCII
    /// (A-labels, never decoded), or an IP address (`192.0.2.1`,
    /// `2001:db8::1`; an IPv4-mapped one as IPv4). The same host is the same
    /// string on every route, so it is a stable key for the caller's rules.
    pub host: String,
    /// The port asked for.
    pub port: u16,
    /// The route: the listener's protocol.
    pub protocol: Protocol,
    /// The run, as [`Proxy::with_run`](crate::Proxy::with_run) named it
    /// (procage: the process id of the run's first process); 0 when unset.
    pub run: u32,
}

impl Flow {
    /// A flow, for testing a decider.
    pub fn new(host: impl Into<String>, port: u16, protocol: Protocol, run: u32) -> Flow {
        Flow {
            host: host.into(),
            port,
            protocol,
            run,
        }
    }
}

/// The caller's decision for a flow the allowlist does not allow.
///
/// Called on the proxy thread of that flow, before the host is resolved; it
/// may block, which holds only the flows waiting for this host and port. Any
/// closure `Fn(&Flow) -> bool` is a
/// `Decide`. The bounds are those of [`Resolve`](crate::Resolve): wrap state
/// that is not unwind safe in `AssertUnwindSafe`.
pub trait Decide: Send + Sync + RefUnwindSafe + UnwindSafe + 'static {
    /// `Ok(true)` allows the host at this port for the rest of the run,
    /// `Ok(false)` denies it; `Err(why)` is a decision that failed: the flow
    /// is denied, `why` recorded, and the next one asks again.
    fn decide(&self, flow: &Flow) -> Result<bool, String>;
}

impl<F> Decide for F
where
    F: Fn(&Flow) -> bool + Send + Sync + RefUnwindSafe + UnwindSafe + 'static,
{
    fn decide(&self, flow: &Flow) -> Result<bool, String> {
        Ok(self(flow))
    }
}

/// What a run's decider answered, by host and port.
#[derive(Default)]
pub(crate) struct Decisions {
    table: Mutex<HashMap<(String, u16), State>>,
    settled: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Allowed,
    Denied,
}

impl Decisions {
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, u16), State>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Decides `host` at `port`: the run's remembered decision, else
    /// `decider`, asked once however many flows wait. `Err` is
    /// [`Reason::Denied`], or [`Reason::Undecided`] when it failed.
    pub(crate) fn decide(
        &self,
        decider: &dyn Decide,
        host: &Host,
        port: u16,
        protocol: Protocol,
        run: u32,
    ) -> Result<(), Reason> {
        let name = match host {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        let key = (name.clone(), port);
        let mut table = self.lock();
        let remember = loop {
            match table.get(&key) {
                Some(State::Allowed) => return Ok(()),
                Some(State::Denied) => return Err(Reason::Denied),
                Some(State::Pending) => {
                    table = self.settled.wait(table).unwrap_or_else(|e| e.into_inner());
                }
                None if table.len() < MAX_DECISIONS => {
                    table.insert(key.clone(), State::Pending);
                    break true;
                }
                None => break false,
            }
        };
        drop(table);
        let flow = Flow::new(name, port, protocol, run);
        let answer = catch_unwind(AssertUnwindSafe(|| decider.decide(&flow)))
            .unwrap_or_else(|_| Err("the decider panicked".into()));
        if remember {
            let mut table = self.lock();
            match answer {
                Ok(true) => table.insert(key, State::Allowed),
                Ok(false) => table.insert(key, State::Denied),
                Err(_) => table.remove(&key),
            };
            drop(table);
            self.settled.notify_all();
        }
        match answer {
            Ok(true) => Ok(()),
            Ok(false) => Err(Reason::Denied),
            Err(why) => Err(Reason::Undecided(shown(why.as_bytes()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Asks `d` for the name `host` at `port` through HTTP.
    fn ask(d: &Decisions, by: &dyn Decide, host: &str, port: u16) -> Result<(), Reason> {
        d.decide(by, &Host::Name(host.into()), port, Protocol::Http, 7)
    }

    #[test]
    fn an_answer_holds_for_its_host_and_port_on_every_route() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let by = move |f: &Flow| {
            s.lock().unwrap().push(f.clone());
            f.port == 443
        };
        let (d, yes) = (Decisions::default(), Host::Name("yes.test".into()));
        for protocol in [Protocol::Transparent, Protocol::Http, Protocol::Socks5] {
            assert_eq!(d.decide(&by, &yes, 443, protocol, 7), Ok(()));
            assert_eq!(
                d.decide(&by, &yes, 853, protocol, 7),
                Err(Reason::Denied),
                "an allowed port opens no other"
            );
        }
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                Flow::new("yes.test", 443, Protocol::Transparent, 7),
                Flow::new("yes.test", 853, Protocol::Transparent, 7),
            ]
        );
    }

    #[test]
    fn a_failed_decision_denies_and_is_asked_again() {
        struct Flaky(AtomicUsize);
        impl Decide for Flaky {
            fn decide(&self, _: &Flow) -> Result<bool, String> {
                match self.0.fetch_add(1, Ordering::SeqCst) {
                    0 => Err("service down\n\u{1b}[2J".into()),
                    1 => panic!("decider bug"),
                    _ => Ok(true),
                }
            }
        }
        let (d, by) = (Decisions::default(), Flaky(AtomicUsize::new(0)));
        assert_eq!(
            ask(&d, &by, "x.test", 443),
            Err(Reason::Undecided("service down\\n\\u{1b}[2J".into()))
        );
        assert_eq!(
            ask(&d, &by, "x.test", 443),
            Err(Reason::Undecided("the decider panicked".into()))
        );
        assert_eq!(ask(&d, &by, "x.test", 443), Ok(()));
        assert_eq!(ask(&d, &by, "x.test", 443), Ok(()));
        assert_eq!(by.0.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn concurrent_flows_share_one_decision() {
        struct Slow(AtomicUsize);
        impl Decide for Slow {
            fn decide(&self, _: &Flow) -> Result<bool, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                Ok(true)
            }
        }
        let (d, by) = (Decisions::default(), Slow(AtomicUsize::new(0)));
        std::thread::scope(|s| {
            for _ in 0..10 {
                s.spawn(|| assert_eq!(ask(&d, &by, "slow.test", 443), Ok(())));
            }
        });
        assert_eq!(by.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_table_is_bounded() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let by = move |_: &Flow| {
            c.fetch_add(1, Ordering::SeqCst);
            true
        };
        let d = Decisions::default();
        for port in 0..u16::try_from(MAX_DECISIONS).unwrap() {
            assert_eq!(ask(&d, &by, "h.test", port), Ok(()));
        }
        assert_eq!(d.lock().len(), MAX_DECISIONS);
        // Past the bound: decided, not remembered.
        assert_eq!(ask(&d, &by, "more.test", 1), Ok(()));
        assert_eq!(ask(&d, &by, "more.test", 1), Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_DECISIONS + 2);
        assert_eq!(d.lock().len(), MAX_DECISIONS);
    }
}
