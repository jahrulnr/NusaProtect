//! The platform-neutral half of split DNS: ask system DNS first, fail over to
//! the tunnel resolver, and route what it answered through the tunnel.
//!
//! Linux runs it in the `allowroute` daemon behind an nftables redirect.
//! Windows and macOS run it inside the VPN service, which points the system
//! resolver at it.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{build_query, decide, host_route, inspect_dns, is_public_unicast, prefix_covers};

const QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
/// In-flight DNS queries handled concurrently; excess datagrams are dropped
/// and the client retries, which is normal DNS behaviour.
const MAX_INFLIGHT: usize = 64;
/// How often the sweeper looks for expired DNS-derived routes.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// A DNS-derived tunnel route is re-validated after this long. A name that now
/// resolves publicly loses its tunnel route so it cannot get stuck behind the
/// VPN after one bad answer. `0` keeps routes until disconnect.
pub const DEFAULT_ROUTE_TTL: Duration = Duration::from_secs(300);
/// One year. Absurd for DNS, but keeps `Instant::now() + ttl` from overflowing.
pub const MAX_ROUTE_TTL_SECS: u64 = 31_536_000;

static QUERY_ID: AtomicU16 = AtomicU16::new(0x4e50);

/// Keeps upstream queries out of the platform's own DNS interception.
pub trait SocketPrep: Send + Sync {
    fn udp(&self, _socket: &UdpSocket) -> io::Result<()> {
        Ok(())
    }
    fn connect(&self, server: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&server, timeout)
    }
}

/// Upstream queries need no marking where only the system resolver is redirected.
pub struct Unmarked;
impl SocketPrep for Unmarked {}

pub struct UdpDns<P>(pub P);
impl<P: SocketPrep> DnsIo for UdpDns<P> {
    fn query(&self, pkt: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
        query_dns(&self.0, pkt, servers)
    }
}

pub struct Shared {
    pub tun: String,
    pub tun_addrs: Vec<IpAddr>,
    /// Where installed routes are recorded for `down`; `None` where the process
    /// that owns the routes also removes them.
    pub state_dir: Option<PathBuf>,
    pub prefixes: Vec<String>,
    pub tunnel_dns: Vec<IpAddr>,
    pub route_ttl: Duration,
    /// Routes installed outside DNS answers (VPN prefixes, tunnel-DNS host
    /// routes). A tracked name that claims the same CIDR must not delete it
    /// when released.
    pub static_routes: HashSet<String>,
    pub routes: Mutex<Vec<String>>,
    pub route_state: Mutex<RouteState>,
    pub skipped_dns: Mutex<HashSet<IpAddr>>,
    pub routes_io: Arc<dyn RouteCtl>,
    pub dns_io: Arc<dyn DnsIo>,
    pub get_system_resolvers: Arc<dyn Fn(&Shared) -> Vec<SocketAddr> + Send + Sync>,
    pub iface_up: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    pub stop: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// Answer DNS on both sockets until `keep_running` returns false. It is polled
/// at least every 200 ms, the UDP read timeout.
pub fn serve(
    udp: UdpSocket,
    tcp: TcpListener,
    shared: &Arc<Shared>,
    keep_running: impl Fn() -> bool,
) -> io::Result<()> {
    udp.set_read_timeout(Some(Duration::from_millis(200)))?;
    tcp.set_nonblocking(true)?;
    let udp = Arc::new(udp);
    let tcp_shared = Arc::clone(shared);
    thread::spawn(move || tcp_loop(tcp, tcp_shared));
    if shared.route_ttl > Duration::ZERO {
        let sweep_shared = Arc::clone(shared);
        thread::spawn(move || sweeper(sweep_shared));
    }
    let inflight = Arc::new(AtomicUsize::new(0));
    let mut last_drop_notice: Option<Instant> = None;
    while keep_running() {
        let mut buf = [0u8; 4096];
        match udp.recv_from(&mut buf) {
            Ok((len, src)) => {
                // One slow upstream must not serialize every client behind it.
                // Only this recv thread increments, so inflight never exceeds
                // MAX_INFLIGHT; excess datagrams drop and clients retry.
                if inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
                    if last_drop_notice.is_none_or(|at| at.elapsed() > Duration::from_secs(10)) {
                        eprintln!("allowroute: dropping DNS queries: {MAX_INFLIGHT} already in flight");
                        last_drop_notice = Some(Instant::now());
                    }
                    continue;
                }
                inflight.fetch_add(1, Ordering::Relaxed);
                let udp = Arc::clone(&udp);
                let shared = Arc::clone(shared);
                let guard = Inflight(Arc::clone(&inflight));
                let query = buf[..len].to_vec();
                thread::spawn(move || {
                    let _guard = guard;
                    let reply = handle_query(&query, &shared);
                    let _ = udp.send_to(&reply, src);
                });
            }
            // Windows reports an earlier reply's ICMP rejection on the next read.
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionReset
                ) => {}
            Err(err) => {
                eprintln!("allowroute: udp: {err}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(())
}

fn persist(shared: &Shared, routes: &[String]) {
    if let Some(dir) = &shared.state_dir {
        let _ = write_routes(dir, &shared.tun, routes);
    }
}

/// A resolved name that produced tunnel host routes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug)]
pub struct TrackedRoute {
    pub cidrs: Vec<String>,
    pub expires: Instant,
}

/// DNS-derived tunnel state: host routes grouped by the name that produced
/// them, plus a refcount so two names sharing an address keep the route until
/// both are gone.
#[derive(Default)]
pub struct RouteState {
    pub by_name: HashMap<RouteKey, TrackedRoute>,
    pub refs: HashMap<String, usize>,
}

/// Kernel route I/O so the bookkeeping logic can run against a fake in tests.
pub trait RouteCtl: Send + Sync {
    fn add(&self, cidr: &str) -> io::Result<()>;
    fn del(&self, cidr: &str);
}

/// Upstream DNS transport so query flows can be simulated in tests.
pub trait DnsIo: Send + Sync {
    fn query(&self, pkt: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>>;
}

/// Returns the in-flight slot on drop, even when the worker panics.
struct Inflight(Arc<AtomicUsize>);

impl Drop for Inflight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn tcp_loop(listener: TcpListener, shared: Arc<Shared>) {
    while !(shared.stop)() {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let shared = Arc::clone(&shared);
                thread::spawn(move || {
                    if let Some(query) = read_tcp_dns(&mut stream) {
                        let reply = handle_query(&query, &shared);
                        let _ = write_tcp_dns(&mut stream, &reply);
                    }
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                eprintln!("allowroute: tcp: {err}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

pub fn handle_query(query: &[u8], shared: &Shared) -> Vec<u8> {
    let question = inspect_dns(query);
    let system = (shared.get_system_resolvers)(shared);
    let system_resp = shared.dns_io.query(query, &system);
    let system_addrs = system_resp.as_ref().and_then(|pkt| inspect_dns(pkt)).map(|view| view.answers).unwrap_or_default();
    let looked = decide(&system_addrs, &[]);
    if !looked.addresses.is_empty() && !looked.use_tunnel {
        // A name that fell back to the tunnel earlier but now resolves
        // publicly loses its tunnel route right away, not at TTL expiry.
        if let Some(view) = question {
            let key = RouteKey {
                name: view.qname,
                qtype: view.qtype,
            };
            let tracked = shared.route_state.lock().expect("route_state").by_name.contains_key(&key);
            if tracked {
                eprintln!("allowroute: {} resolves publicly again; removing tunnel route", key.name);
                remove_tracked(&key, shared);
            }
        }
        return system_resp.unwrap_or_else(|| servfail(query));
    }
    let tunnel_resp = shared.dns_io.query(query, &socket_addrs(&shared.tunnel_dns));
    let tunnel_addrs = tunnel_resp.as_ref().and_then(|pkt| inspect_dns(pkt)).map(|view| view.answers).unwrap_or_default();
    let looked = decide(&system_addrs, &tunnel_addrs);
    if looked.use_tunnel {
        let (name, qtype) = question.map(|v| (v.qname, v.qtype)).unwrap_or_default();
        install_answers(&name, qtype, &looked.addresses, shared);
        if let Some(pkt) = tunnel_resp {
            return pkt;
        }
    }
    system_resp.unwrap_or_else(|| servfail(query))
}

pub fn remember(shared: &Shared, cidr: &str) {
    let mut guard = shared.routes.lock().expect("routes");
    if !guard.iter().any(|have| have == cidr) {
        guard.push(cidr.to_string());
    }
    persist(shared, &guard);
}

fn forget(shared: &Shared, cidr: &str) {
    let mut guard = shared.routes.lock().expect("routes");
    if guard.iter().any(|have| have == cidr) {
        guard.retain(|have| have != cidr);
        persist(shared, &guard);
    }
}

/// Route a tunnel answer through the tunnel and, when the answer came from a
/// named question, record it so the route expires after `route_ttl`. The
/// bookkeeping and the kernel changes share one critical section: a
/// concurrent `remove_tracked`/`clear_tracked` can never delete a route whose
/// refcount was just claimed, nor miss an install that already ran.
fn install_answers(name: &str, qtype: u16, addrs: &[IpAddr], shared: &Shared) {
    let mut state = shared.route_state.lock().expect("route_state");
    let mut installed = Vec::new();
    for addr in addrs {
        if shared.prefixes.iter().any(|prefix| prefix_covers(prefix, *addr)) {
            if !name.is_empty() {
                eprintln!("allowroute: {name} -> {addr} via tunnel (inside VPN prefix)");
            }
            continue;
        }
        let cidr = host_route(*addr);
        if shared.routes_io.add(&cidr).is_ok() {
            remember(shared, &cidr);
            installed.push(cidr);
            if !name.is_empty() {
                eprintln!("allowroute: {name} -> {addr} via tunnel");
            }
        }
    }
    if name.is_empty() {
        return;
    }
    let key = RouteKey { name: name.to_string(), qtype };
    let RouteState { by_name, refs } = &mut *state;
    let entry = by_name.entry(key).or_insert_with(|| TrackedRoute {
        cidrs: Vec::new(),
        expires: Instant::now(),
    });
    entry.expires = Instant::now() + shared.route_ttl;
    // Addresses that disappeared from the answer lose their route now, not
    // when the whole name is removed.
    let stale: Vec<String> = entry
        .cidrs
        .iter()
        .filter(|cidr| !installed.contains(cidr))
        .cloned()
        .collect();
    for cidr in stale {
        entry.cidrs.retain(|have| have != &cidr);
        release_cidr(refs, &cidr, shared);
    }
    for cidr in installed {
        if !entry.cidrs.contains(&cidr) {
            entry.cidrs.push(cidr.clone());
            *refs.entry(cidr).or_insert(0) += 1;
        }
    }
}

/// Drop every DNS-derived tunnel route. Kept for `clear`: names that fell
/// over to the tunnel re-decide on their next lookup instead of staying
/// pinned until disconnect.
pub fn clear_tracked(shared: &Shared) {
    let keys: Vec<RouteKey> = {
        let state = shared.route_state.lock().expect("route_state");
        state.by_name.keys().cloned().collect()
    };
    let count = keys.len();
    for key in keys {
        remove_tracked(&key, shared);
    }
    if count > 0 {
        eprintln!("allowroute: cleared {count} DNS-derived tunnel routes");
    }
}

/// Release one name's claim on a route; the last claim deletes the route.
/// Must be called with `route_state` held — see `install_answers`.
fn release_cidr(refs: &mut HashMap<String, usize>, cidr: &str, shared: &Shared) {
    match refs.get_mut(cidr) {
        Some(count) => {
            *count -= 1;
            if *count > 0 {
                return;
            }
        }
        None => {
            eprintln!("allowroute: refcount underflow for {cidr}");
            return;
        }
    }
    refs.remove(cidr);
    if shared.static_routes.contains(cidr) {
        // The CIDR is also a static route (prefix or tunnel-DNS host route):
        // the tracked name loses its claim but the route itself must stay.
        return;
    }
    shared.routes_io.del(cidr);
    forget(shared, cidr);
}

/// Remove a tracked name's host routes; a route shared with another tracked
/// name stays until that name also goes away.
pub fn remove_tracked(key: &RouteKey, shared: &Shared) {
    let mut state = shared.route_state.lock().expect("route_state");
    let RouteState { by_name, refs } = &mut *state;
    let Some(entry) = by_name.remove(key) else { return };
    for cidr in entry.cidrs {
        release_cidr(refs, &cidr, shared);
    }
}

/// Re-validate an expired tracked route: a name that now resolves publicly
/// loses its tunnel route; one that still only resolves through the tunnel is
/// renewed. When nothing resolves at all the route stays — the TTL does not
/// apply to an unresolvable name.
pub fn revalidate(key: &RouteKey, shared: &Shared) {
    let Some(query) = build_query(&key.name, key.qtype, QUERY_ID.fetch_add(1, Ordering::Relaxed)) else {
        remove_tracked(key, shared);
        return;
    };
    let system = (shared.get_system_resolvers)(shared);
    let system_addrs = shared
        .dns_io
        .query(&query, &system)
        .and_then(|pkt| inspect_dns(&pkt))
        .map(|view| view.answers)
        .unwrap_or_default();
    if system_addrs.iter().any(|ip| is_public_unicast(*ip)) {
        eprintln!("allowroute: {} now resolves publicly; removing tunnel route", key.name);
        remove_tracked(key, shared);
        return;
    }
    let tunnel_addrs = shared
        .dns_io
        .query(&query, &socket_addrs(&shared.tunnel_dns))
        .and_then(|pkt| inspect_dns(&pkt))
        .map(|view| view.answers)
        .unwrap_or_default();
    if !tunnel_addrs.is_empty() {
        install_answers(&key.name, key.qtype, &tunnel_addrs, shared);
        return;
    }
    let mut state = shared.route_state.lock().expect("route_state");
    if let Some(entry) = state.by_name.get_mut(key) {
        entry.expires = Instant::now() + shared.route_ttl;
    }
}

pub fn sweeper(shared: Arc<Shared>) {
    while !(shared.stop)() {
        thread::sleep(SWEEP_INTERVAL);
        if (shared.stop)() {
            break;
        }
        let expired: Vec<RouteKey> = {
            let state = shared.route_state.lock().expect("route_state");
            state
                .by_name
                .iter()
                .filter(|(_, entry)| entry.expires <= Instant::now())
                .map(|(key, _)| key.clone())
                .collect()
        };
        for key in expired {
            if (shared.stop)() {
                break;
            }
            revalidate(&key, &shared);
        }
    }
}

fn query_dns(prep: &dyn SocketPrep, query: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
    for server in servers {
        if let Some(pkt) = query_one(prep, query, *server) {
            return Some(pkt);
        }
    }
    None
}

fn query_one(prep: &dyn SocketPrep, query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let udp = query_udp(prep, query, server)?;
    if inspect_truncated(&udp) {
        return query_tcp(prep, query, server).or(Some(udp));
    }
    Some(udp)
}

fn inspect_truncated(packet: &[u8]) -> bool {
    packet.len() >= 4 && packet[2] & 0x02 != 0
}

fn query_udp(prep: &dyn SocketPrep, query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().ok()? } else { "[::]:0".parse().ok()? };
    let sock = UdpSocket::bind(bind).ok()?;
    prep.udp(&sock).ok()?;
    sock.set_read_timeout(Some(QUERY_TIMEOUT)).ok()?;
    sock.send_to(query, server).ok()?;
    let mut buf = [0u8; 4096];
    let (len, _) = sock.recv_from(&mut buf).ok()?;
    if len < 12 || buf[0] != query[0] || buf[1] != query[1] {
        return None;
    }
    Some(buf[..len].to_vec())
}

fn query_tcp(prep: &dyn SocketPrep, query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let mut stream = prep.connect(server, QUERY_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(QUERY_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(QUERY_TIMEOUT)).ok()?;
    write_tcp_dns(&mut stream, query).ok()?;
    let pkt = read_tcp_dns(&mut stream)?;
    if pkt.len() < 2 || pkt[0] != query[0] || pkt[1] != query[1] {
        return None;
    }
    Some(pkt)
}

fn read_tcp_dns(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > 8192 {
        return None;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn write_tcp_dns(stream: &mut TcpStream, packet: &[u8]) -> io::Result<()> {
    let len = u16::try_from(packet.len()).unwrap_or(u16::MAX);
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(&packet[..len as usize])?;
    Ok(())
}

fn servfail(query: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0, 0, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
    if query.len() >= 2 {
        pkt[0] = query[0];
        pkt[1] = query[1];
    }
    pkt
}

pub fn socket_addrs(ips: &[IpAddr]) -> Vec<SocketAddr> {
    ips.iter().map(|ip| SocketAddr::new(*ip, 53)).collect()
}

pub fn write_routes(dir: &Path, tun: &str, routes: &[String]) -> io::Result<()> {
    let body: String = routes.iter().map(|cidr| format!("{cidr} {tun}\n")).collect();
    fs::create_dir_all(dir)?;
    fs::write(dir.join("routes"), body)
}
