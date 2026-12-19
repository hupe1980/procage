//! Decisions: what a run does with a flow its allowlist does not allow.
//!
//! A [`Decide`] (the caller's code) answers allow or deny for one host. A
//! run asks it at most once per host: the answer holds for the rest of the
//! run, whatever the port or route, and flows for a host whose decision is
//! pending wait for it. A decision that fails (an `Err`, a panic) denies its
//! flow and is not remembered, so the next flow asks again.

use std::collections::HashMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::{Allowlist, Host, Protocol, Reason, shown};

/// The most hosts a run remembers decisions for; past it each flow to a new
/// host asks again.
pub const MAX_DECISIONS: usize = 16_384;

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
    /// The port asked for; 0 for a DNS query ([`Protocol::Dns`]).
    pub port: u16,
    /// The route: the listener's protocol, or [`Protocol::Dns`].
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
/// Called on the proxy thread of that flow (or on the DNS thread of a
/// query), before the host is resolved; it may block, which holds only the
/// flows waiting for this host. Any closure `Fn(&Flow) -> bool` is a
/// `Decide`. The bounds are those of [`Resolve`](crate::Resolve): wrap state
/// that is not unwind safe in `AssertUnwindSafe`.
pub trait Decide: Send + Sync + RefUnwindSafe + UnwindSafe + 'static {
    /// `Ok(true)` allows the host for the rest of the run, `Ok(false)`
    /// denies it; `Err(why)` is a decision that failed: the flow is denied,
    /// `why` recorded, and the next flow to the host asks again.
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

/// A run's decisions: its allowlist, its decider and what the decider
/// answered, by host. Cheap to clone; every clone is the same table.
///
/// [`Run::decisions`](crate::Run::decisions) hands it out so that a DNS
/// front end (procage's on Linux tier T1) decides a query as the proxy
/// decides a connection: a name allowed at the query is not asked again
/// when the connection follows.
#[derive(Clone)]
pub struct Decisions(Arc<Inner>);

struct Inner {
    allow: Arc<Allowlist>,
    decider: Option<Arc<dyn Decide>>,
    run: u32,
    table: Mutex<HashMap<String, State>>,
    settled: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Allowed,
    Denied,
}

impl fmt::Debug for Decisions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decisions")
            .field("decider", &self.0.decider.is_some())
            .field("run", &self.0.run)
            .finish_non_exhaustive()
    }
}

impl Decisions {
    pub(crate) fn new(allow: Arc<Allowlist>, decider: Option<Arc<dyn Decide>>, run: u32) -> Self {
        Decisions(Arc::new(Inner {
            allow,
            decider,
            run,
            table: Mutex::new(HashMap::new()),
            settled: Condvar::new(),
        }))
    }

    /// Whether a decider answers what the allowlist does not allow.
    pub fn has_decider(&self) -> bool {
        self.0.decider.is_some()
    }

    fn listed(&self, host: &Host, port: u16, protocol: Protocol) -> bool {
        let allow = &self.0.allow;
        match host {
            Host::Ip(ip) => allow.in_range(*ip),
            Host::Name(name) if protocol == Protocol::Dns => allow.allows_host(name),
            Host::Name(name) => allow.allows_name(name, port),
        }
    }

    /// What [`decide`](Self::decide) answers without asking the decider:
    /// the allowlist, else the run's remembered decision; `None` when the
    /// decider would be asked (or is being asked).
    pub fn settled(
        &self,
        host: &Host,
        port: u16,
        protocol: Protocol,
    ) -> Option<Result<(), Reason>> {
        if self.listed(host, port, protocol) {
            return Some(Ok(()));
        }
        if self.0.decider.is_none() {
            return Some(Err(Reason::NotAllowed));
        }
        let key = match host {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        match self.lock().get(&key) {
            Some(State::Allowed) => Some(Ok(())),
            Some(State::Denied) => Some(Err(Reason::Denied)),
            _ => None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, State>> {
        self.0.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Decides `host` at `port` for `protocol`: allowed by the allowlist
    /// (a name entry, at that port unless `protocol` is [`Protocol::Dns`];
    /// a range), else by the run's remembered decision, else by asking the
    /// decider once. Never resolves a name and never connects; the address
    /// checks of [`Proxy`](crate::Proxy) come after it.
    ///
    /// `Err` is [`Reason::NotAllowed`] without a decider,
    /// [`Reason::Denied`] when the decider denied the host and
    /// [`Reason::Undecided`] when its decision failed.
    pub fn decide(&self, host: &Host, port: u16, protocol: Protocol) -> Result<(), Reason> {
        if self.listed(host, port, protocol) {
            return Ok(());
        }
        let Some(decider) = &self.0.decider else {
            return Err(Reason::NotAllowed);
        };
        let key = match host {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        let mut table = self.lock();
        let remember = loop {
            match table.get(&key) {
                Some(State::Allowed) => return Ok(()),
                Some(State::Denied) => return Err(Reason::Denied),
                Some(State::Pending) => {
                    table = self
                        .0
                        .settled
                        .wait(table)
                        .unwrap_or_else(|e| e.into_inner());
                }
                None if table.len() < MAX_DECISIONS => {
                    table.insert(key.clone(), State::Pending);
                    break true;
                }
                None => break false,
            }
        };
        drop(table);
        let flow = Flow::new(key.clone(), port, protocol, self.0.run);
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
            self.0.settled.notify_all();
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn name(n: &str) -> Host {
        Host::Name(n.into())
    }

    fn with(decider: impl Decide) -> Decisions {
        let allow = Allowlist::new(["listed.test", "port.test:443", "10.1.0.0/16"]).unwrap();
        Decisions::new(Arc::new(allow), Some(Arc::new(decider)), 7)
    }

    fn counting(answer: bool) -> (Decisions, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let d = with(move |_: &Flow| {
            c.fetch_add(1, Ordering::SeqCst);
            answer
        });
        (d, calls)
    }

    #[test]
    fn the_allowlist_answers_first_and_without_a_decider_nothing_else_is_allowed() {
        let (d, calls) = counting(false);
        assert_eq!(d.decide(&name("listed.test"), 80, Protocol::Http), Ok(()));
        assert_eq!(d.decide(&name("port.test"), 443, Protocol::Socks5), Ok(()));
        assert_eq!(d.decide(&name("port.test"), 0, Protocol::Dns), Ok(()));
        assert_eq!(
            d.decide(&Host::Ip([10, 1, 2, 3].into()), 22, Protocol::Transparent),
            Ok(())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // A port the entry does not name is asked.
        assert_eq!(
            d.decide(&name("port.test"), 80, Protocol::Http),
            Err(Reason::Denied)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let none = Decisions::new(Arc::new(Allowlist::new(["listed.test"]).unwrap()), None, 0);
        assert!(!none.has_decider());
        assert_eq!(
            none.decide(&name("other.test"), 443, Protocol::Http),
            Err(Reason::NotAllowed)
        );
    }

    #[test]
    fn a_host_is_asked_once_whatever_the_port_and_route() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let d = with(move |f: &Flow| {
            s.lock().unwrap().push(f.clone());
            f.host == "yes.test"
        });
        assert_eq!(d.decide(&name("yes.test"), 0, Protocol::Dns), Ok(()));
        assert_eq!(
            d.decide(&name("yes.test"), 443, Protocol::Transparent),
            Ok(())
        );
        assert_eq!(d.decide(&name("yes.test"), 80, Protocol::Http), Ok(()));
        assert_eq!(
            d.decide(&name("no.test"), 443, Protocol::Http),
            Err(Reason::Denied)
        );
        assert_eq!(
            d.decide(&name("no.test"), 0, Protocol::Dns),
            Err(Reason::Denied)
        );
        let seen = seen.lock().unwrap();
        assert_eq!(
            *seen,
            vec![
                Flow::new("yes.test", 0, Protocol::Dns, 7),
                Flow::new("no.test", 443, Protocol::Http, 7),
            ]
        );
    }

    #[test]
    fn a_failed_decision_denies_and_is_asked_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        struct Flaky(Arc<AtomicUsize>);
        impl Decide for Flaky {
            fn decide(&self, _: &Flow) -> Result<bool, String> {
                match self.0.fetch_add(1, Ordering::SeqCst) {
                    0 => Err("service down\n\u{1b}[2J".into()),
                    1 => panic!("decider bug"),
                    _ => Ok(true),
                }
            }
        }
        let d = with(Flaky(c));
        assert_eq!(
            d.decide(&name("x.test"), 443, Protocol::Http),
            Err(Reason::Undecided("service down\\n\\u{1b}[2J".into()))
        );
        assert_eq!(
            d.decide(&name("x.test"), 443, Protocol::Http),
            Err(Reason::Undecided("the decider panicked".into()))
        );
        assert_eq!(d.decide(&name("x.test"), 443, Protocol::Http), Ok(()));
        assert_eq!(d.decide(&name("x.test"), 443, Protocol::Http), Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn concurrent_flows_to_one_host_share_one_decision() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let d = with(move |_: &Flow| {
            c.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            true
        });
        let threads: Vec<_> = (0..10)
            .map(|_| {
                let d = d.clone();
                std::thread::spawn(move || d.decide(&name("slow.test"), 443, Protocol::Http))
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap(), Ok(()));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn settled_answers_only_what_needs_no_decider() {
        let (d, calls) = counting(false);
        assert_eq!(
            d.settled(&name("listed.test"), 443, Protocol::Http),
            Some(Ok(()))
        );
        assert_eq!(d.settled(&name("x.test"), 443, Protocol::Http), None);
        assert_eq!(
            d.decide(&name("x.test"), 443, Protocol::Http),
            Err(Reason::Denied)
        );
        assert_eq!(
            d.settled(&name("x.test"), 80, Protocol::Dns),
            Some(Err(Reason::Denied))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_table_is_bounded() {
        let (d, calls) = counting(true);
        for i in 0..MAX_DECISIONS {
            assert_eq!(
                d.decide(&name(&format!("h{i}.test")), 1, Protocol::Http),
                Ok(())
            );
        }
        assert_eq!(d.lock().len(), MAX_DECISIONS);
        // Past the bound: decided, not remembered.
        assert_eq!(d.decide(&name("more.test"), 1, Protocol::Http), Ok(()));
        assert_eq!(d.decide(&name("more.test"), 1, Protocol::Http), Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_DECISIONS + 2);
        assert_eq!(d.lock().len(), MAX_DECISIONS);
    }
}
