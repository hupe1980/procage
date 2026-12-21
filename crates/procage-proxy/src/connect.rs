//! The connect: a host's checked addresses raced against each other
//! (RFC 8305), so one dead address or address family costs a moment.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How long an attempt runs alone before the next address joins.
const STAGGER: Duration = Duration::from_millis(250);

/// The most addresses one connect tries.
const MAX_ADDRESSES: usize = 8;

/// Connects to the first of `addrs` that accepts at `port`, within
/// `timeout` for all of them; else the first attempt's error.
pub(crate) fn connect(
    addrs: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ErrorKind> {
    race(addrs, timeout, move |ip, left| {
        TcpStream::connect_timeout(&SocketAddr::new(ip, port), left)
    })
}

fn race<T: Send + 'static>(
    addrs: &[IpAddr],
    timeout: Duration,
    attempt: impl Fn(IpAddr, Duration) -> io::Result<T> + Copy + Send + 'static,
) -> Result<T, ErrorKind> {
    // The common case costs no thread.
    if let &[only] = addrs {
        return attempt(only, timeout).map_err(|e| e.kind());
    }
    let deadline = Instant::now() + timeout;
    let mut waiting = in_turn(addrs).into_iter();
    let (tx, rx) = channel();
    let mut running = 0usize;
    let mut failed = None;
    loop {
        if let Some(ip) = waiting.next() {
            let tx = tx.clone();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(failed.unwrap_or(ErrorKind::TimedOut));
            }
            let spawned = std::thread::Builder::new()
                .name("procage-proxy-connect".into())
                // A connection that comes second is closed: nobody
                // receives it.
                .spawn(move || drop(tx.send(attempt(ip, left))));
            match spawned {
                Ok(_) => running += 1,
                Err(e) => {
                    failed.get_or_insert(e.kind());
                    continue;
                }
            }
        } else if running == 0 {
            return Err(failed.unwrap_or(ErrorKind::AddrNotAvailable));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let wait = if waiting.len() > 0 {
            left.min(STAGGER)
        } else {
            left
        };
        match rx.recv_timeout(wait) {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                running -= 1;
                failed.get_or_insert(e.kind());
            }
            Err(RecvTimeoutError::Timeout) if left > wait => {}
            Err(_) => return Err(failed.unwrap_or(ErrorKind::TimedOut)),
        }
    }
}

/// At most [`MAX_ADDRESSES`] of `addrs`, the resolver's order kept within
/// each family and the families taking turns, its first one first.
fn in_turn(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let first = addrs.first().is_some_and(IpAddr::is_ipv6);
    let (mut a, mut b) = (
        addrs.iter().filter(|ip| ip.is_ipv6() == first),
        addrs.iter().filter(|ip| ip.is_ipv6() != first),
    );
    let mut turns = Vec::with_capacity(addrs.len().min(MAX_ADDRESSES));
    loop {
        let pair = [a.next(), b.next()];
        if pair == [None, None] {
            break;
        }
        turns.extend(pair.into_iter().flatten());
    }
    turns.truncate(MAX_ADDRESSES);
    turns
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn families_take_turns_and_the_list_is_bounded() {
        assert_eq!(
            in_turn(&ips(&["::1", "::2", "::3", "1.1.1.1", "1.1.1.2"])),
            ips(&["::1", "1.1.1.1", "::2", "1.1.1.2", "::3"])
        );
        assert_eq!(in_turn(&vec![ips(&["::1"])[0]; 100]).len(), MAX_ADDRESSES);
    }

    #[test]
    fn a_refused_address_costs_no_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let start = Instant::now();
        // Nothing listens on ::1 at this port.
        let stream = connect(&ips(&["::1", "127.0.0.1"]), port, Duration::from_secs(5)).unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ips(&["127.0.0.1"])[0]);
        assert!(start.elapsed() < STAGGER, "{:?}", start.elapsed());
    }

    #[test]
    fn a_silent_address_holds_the_next_for_a_moment_only() {
        let list = ips(&["::1", "127.0.0.1"]);
        let start = Instant::now();
        let won = race(&list, Duration::from_secs(5), |ip, _| {
            if ip.is_ipv6() {
                std::thread::sleep(Duration::from_secs(1));
            }
            Ok(ip)
        });
        assert_eq!(won, Ok(list[1]));
        assert!(start.elapsed() < Duration::from_millis(700));
    }

    #[test]
    fn silent_addresses_end_at_the_timeout_and_few_are_tried() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static TRIED: AtomicUsize = AtomicUsize::new(0);
        let start = Instant::now();
        let none = race(
            &vec![ips(&["::1"])[0]; 100],
            Duration::from_millis(400),
            |_, left| -> io::Result<()> {
                TRIED.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(left);
                Err(ErrorKind::TimedOut.into())
            },
        );
        assert_eq!(none, Err(ErrorKind::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(TRIED.load(Ordering::SeqCst) <= 3, "one per 250 ms");
        let refused = race(
            &vec![ips(&["::1"])[0]; 100],
            Duration::from_secs(5),
            |_, _| -> io::Result<()> {
                TRIED.fetch_add(100, Ordering::SeqCst);
                Err(ErrorKind::ConnectionRefused.into())
            },
        );
        assert_eq!(refused, Err(ErrorKind::ConnectionRefused));
        assert_eq!(TRIED.load(Ordering::SeqCst) / 100, MAX_ADDRESSES);
    }

    #[test]
    fn every_address_refused_is_an_error_at_once() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let start = Instant::now();
        for list in [&["127.0.0.1"][..], &["::1", "127.0.0.1"]] {
            assert!(connect(&ips(list), port, Duration::from_secs(5)).is_err());
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(connect(&[], port, Duration::from_secs(5)).is_err());
    }
}
