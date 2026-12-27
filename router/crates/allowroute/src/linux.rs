//! DNS failover in front of a GlobalProtect tunnel.
//!
//! System DNS is asked first. A public answer is returned unchanged.
//! Any other result is asked again through the tunnel DNS, and the answered
//! addresses are routed via the tunnel device. `10.0.0.0/8` is also routed
//! via the tunnel so a raw address in that range does not need a name.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use allowroute::engine::*;
use allowroute::{host_route, prefix_covers, route_uses_dev};

const MARK: libc::c_int = 0x6770;
/// Not 5353: that port is held by avahi-daemon (mDNS) on many desktops.
const LISTEN_PORT: u16 = 15353;
const DEFAULT_STATE_DIR: &str = "/run/npclient/allowroute";
const RUNTIME_DIR: &str = "/run/npclient";
const NFT_FILE: &str = "/run/npclient/allowroute.nft";
const PID_FILE: &str = "allowroute.pid";

static STOP: AtomicBool = AtomicBool::new(false);
static CLEAR: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

extern "C" fn on_clear(_: libc::c_int) {
    CLEAR.store(true, Ordering::Relaxed);
}

struct Args {
    tun: String,
    tunnel_dns: Vec<IpAddr>,
    prefixes: Vec<String>,
    state_dir: PathBuf,
    route_ttl: Duration,
}

struct IpRoutes(String);
impl RouteCtl for IpRoutes {
    fn add(&self, cidr: &str) -> io::Result<()> {
        add_route(cidr, &self.0)
    }
    fn del(&self, cidr: &str) {
        del_route(cidr, &self.0);
    }
}

/// Marks upstream sockets so the nft redirect does not send them back here.
struct Marked;
impl SocketPrep for Marked {
    fn udp(&self, socket: &UdpSocket) -> io::Result<()> {
        mark_fd(socket.as_raw_fd())
    }
    /// The mark has to be set before the handshake: an unmarked SYN to port 53
    /// is redirected to this daemon, which would then query itself.
    fn connect(&self, server: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let socket = socket2::Socket::new(socket2::Domain::for_address(server), socket2::Type::STREAM, None)?;
        mark_fd(socket.as_raw_fd())?;
        socket.connect_timeout(&server.into(), timeout)?;
        Ok(socket.into())
    }
}

pub fn main() {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    match cmd.as_str() {
        "run" => {
            if let Err(err) = run(parse_args(args)) {
                eprintln!("allowroute: {err}");
                std::process::exit(1);
            }
        }
        "down" => {
            let state_dir = state_dir_from(args);
            let _ = cleanup(&state_dir);
        }
        "clear" => {
            let state_dir = state_dir_from(args);
            if let Err(err) = clear(&state_dir) {
                eprintln!("allowroute: {err}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: allowroute run --tun DEV --tunnel-dns IP[,IP] [--prefix CIDR] [--route-ttl SECS] [--state-dir DIR]");
            eprintln!("       allowroute down [--state-dir DIR]");
            eprintln!("       allowroute clear [--state-dir DIR]");
            std::process::exit(2);
        }
    }
}

fn parse_args(args: impl Iterator<Item = String>) -> Args {
    let mut tun = String::new();
    let mut tunnel_dns = Vec::new();
    let mut prefixes = Vec::new();
    let mut state_dir = PathBuf::from(DEFAULT_STATE_DIR);
    let mut route_ttl = env::var("NP_DNS_ROUTE_TTL")
        .ok()
        .and_then(|v| route_ttl_secs(&v))
        .unwrap_or(DEFAULT_ROUTE_TTL);
    let mut tokens = args.peekable();
    while let Some(token) = tokens.next() {
        match token.as_str() {
            "--tun" => tun = tokens.next().unwrap_or_default(),
            "--tunnel-dns" => tunnel_dns.extend(split_ips(&tokens.next().unwrap_or_default())),
            "--prefix" => prefixes.push(tokens.next().unwrap_or_default()),
            "--state-dir" => state_dir = PathBuf::from(tokens.next().unwrap_or_default()),
            "--route-ttl" => match tokens.peek().and_then(|v| route_ttl_secs(v)) {
                Some(ttl) => {
                    tokens.next();
                    route_ttl = ttl;
                }
                // Peeked, so the next flag is not swallowed by mistake.
                None => eprintln!("allowroute: --route-ttl needs a value in seconds; keeping {route_ttl:?}"),
            },
            other if other.starts_with("--tunnel-dns=") => {
                tunnel_dns.extend(split_ips(other.trim_start_matches("--tunnel-dns=")));
            }
            other if other.starts_with("--prefix=") => {
                prefixes.push(other.trim_start_matches("--prefix=").to_string());
            }
            other if other.starts_with("--state-dir=") => {
                state_dir = PathBuf::from(other.trim_start_matches("--state-dir="));
            }
            other if other.starts_with("--route-ttl=") => match route_ttl_secs(other.trim_start_matches("--route-ttl=")) {
                Some(ttl) => route_ttl = ttl,
                None => eprintln!("allowroute: invalid --route-ttl value; keeping {route_ttl:?}"),
            },
            other if other.starts_with("--tun=") => tun = other.trim_start_matches("--tun=").to_string(),
            _ => {}
        }
    }
    if prefixes.is_empty() {
        let from_env = env::var("NP_VPN_PREFIXES")
            .or_else(|_| env::var("GP_VPN_PREFIXES"))
            .unwrap_or_else(|_| "10.0.0.0/8".to_string());
        prefixes.extend(from_env.split(|c: char| c == ',' || c.is_whitespace()).filter(|part| !part.is_empty()).map(str::to_string));
    }
    Args { tun, tunnel_dns, prefixes, state_dir, route_ttl }
}

fn state_dir_from(args: impl Iterator<Item = String>) -> PathBuf {
    parse_args(args).state_dir
}

fn route_ttl_secs(text: &str) -> Option<Duration> {
    text.trim()
        .parse::<u64>()
        .ok()
        .map(|secs| Duration::from_secs(secs.min(MAX_ROUTE_TTL_SECS)))
}

fn split_ips(text: &str) -> Vec<IpAddr> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
        .collect()
}

fn run(args: Args) -> io::Result<()> {
    if args.tun.is_empty() || !is_dev_name(&args.tun) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing --tun"));
    }
    install_signals();
    fs::create_dir_all(&args.state_dir)?;
    // Static routes installed outside DNS answers: VPN prefixes plus host
    // routes for tunnel DNS servers that the prefixes do not already cover.
    let mut static_routes = HashSet::new();
    for prefix in &args.prefixes {
        if !is_prefix(prefix) {
            eprintln!("allowroute: ignoring prefix {prefix}");
            continue;
        }
        static_routes.insert(prefix.clone());
    }
    for dns in &args.tunnel_dns {
        if args.prefixes.iter().any(|prefix| prefix_covers(prefix, *dns)) {
            continue;
        }
        static_routes.insert(host_route(*dns));
    }
    let shared = Arc::new(Shared {
        tun: args.tun.clone(),
        tun_addrs: iface_addrs(&args.tun),
        state_dir: Some(args.state_dir.clone()),
        prefixes: args.prefixes.clone(),
        tunnel_dns: args.tunnel_dns.clone(),
        route_ttl: args.route_ttl,
        static_routes,
        routes: Mutex::new(Vec::new()),
        route_state: Mutex::new(RouteState::default()),
        skipped_dns: Mutex::new(HashSet::new()),
        routes_io: Arc::new(IpRoutes(args.tun.clone())),
        dns_io: Arc::new(UdpDns(Marked)),
        get_system_resolvers: Arc::new(system_resolvers),
        iface_up: Arc::new(iface_exists),
        stop: Arc::new(|| STOP.load(Ordering::Relaxed)),
    });
    let _ = fs::write(args.state_dir.join(PID_FILE), std::process::id().to_string());
    for cidr in &shared.static_routes {
        shared.routes_io.add(cidr)?;
        remember(&shared, cidr);
    }
    // Bind before installing nft redirect so a port conflict cannot leave DNS redirected
    // at a dead listener (previously common on desktops where avahi holds :5353).
    let udp = UdpSocket::bind(("127.0.0.1", LISTEN_PORT)).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("bind UDP 127.0.0.1:{LISTEN_PORT} failed: {err}"),
        )
    })?;
    let tcp = TcpListener::bind(("127.0.0.1", LISTEN_PORT)).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("bind TCP 127.0.0.1:{LISTEN_PORT} failed: {err}"),
        )
    })?;
    let redirect_installed = install_redirect();
    if !redirect_installed {
        let msg = "allowroute: DNS redirect was not installed; aggregate routing is still active";
        eprintln!("{msg}");
        append_log(&args.state_dir, msg);
    }
    let mut redirect_guard = RedirectGuard {
        active: redirect_installed,
    };
    eprintln!(
        "allowroute: tun {} prefixes {} tunnel-dns {} system-dns {}",
        args.tun,
        args.prefixes.join(","),
        args.tunnel_dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
        system_resolvers(&shared)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    serve(udp, tcp, &shared, || {
        // Orphan watchdog: when the tunnel device is gone this daemon only
        // harms name resolution — exit so cleanup removes the DNS redirect.
        if orphaned(&shared) {
            eprintln!("allowroute: {} is gone; shutting down", shared.tun);
            return false;
        }
        if CLEAR.swap(false, Ordering::Relaxed) {
            clear_tracked(&shared);
        }
        !STOP.load(Ordering::Relaxed)
    })?;
    // Normal shutdown: cleanup removes redirect; disarm so Drop is a no-op.
    let result = cleanup(&args.state_dir);
    redirect_guard.disarm();
    result
}

/// `clear` subcommand: ask the running daemon to drop every DNS-derived tunnel
/// route (names that fell over to the tunnel), then flush the OS resolver
/// cache so the next lookup re-decides from scratch.
fn clear(state_dir: &Path) -> io::Result<()> {
    let pid = fs::read_to_string(state_dir.join(PID_FILE))
        .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "allowroute is not running"))?;
    let pid: i32 = pid
        .trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pid file"))?;
    // A stale pid file must not signal an unrelated recycled process. Check
    // /proc/<pid>/comm where it exists (Linux); elsewhere verify the pid is
    // at least alive — a dead pid is always stale.
    match fs::read_to_string(format!("/proc/{pid}/comm")) {
        Ok(comm) if comm.trim() != "allowroute" => {
            return Err(io::Error::new(io::ErrorKind::NotFound, "allowroute is not running"));
        }
        Ok(_) => {}
        Err(_) if unsafe { libc::kill(pid, 0) } != 0 => {
            return Err(io::Error::new(io::ErrorKind::NotFound, "allowroute is not running"));
        }
        Err(_) => {}
    }
    if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    eprintln!("allowroute: clear requested");
    for tool in ["resolvectl", "systemd-resolve"] {
        if Command::new(tool)
            .arg("flush-caches")
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            break;
        }
    }
    Ok(())
}

/// Removes nft redirect if `run` unwinds or returns early after `install_redirect` succeeded.
struct RedirectGuard {
    active: bool,
}

impl RedirectGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RedirectGuard {
    fn drop(&mut self) {
        if self.active {
            remove_redirect();
        }
    }
}

fn append_log(state_dir: &Path, line: &str) {
    let log_path = state_dir
        .parent()
        .unwrap_or(Path::new(RUNTIME_DIR))
        .join("allowroute.log");
    let _ = fs::create_dir_all(log_path.parent().unwrap_or(Path::new(RUNTIME_DIR)));
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(file, "{line}");
    }
}

fn system_resolvers(shared: &Shared) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        let Ok(text) = fs::read_to_string(path) else { continue };
        for addr in parse_nameservers(&text) {
            if is_loopback(addr) {
                continue;
            }
            if !underlay_route(addr, &shared.tun, &shared.tun_addrs) {
                let mut noted = shared.skipped_dns.lock().expect("skipped_dns");
                if noted.insert(addr) {
                    eprintln!("allowroute: ignoring nameserver {addr}: only reachable via {}", shared.tun);
                }
                continue;
            }
            let sock = SocketAddr::new(addr, 53);
            if !out.contains(&sock) {
                out.push(sock);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// `nameserver` entries from a resolv.conf body, in order.
fn parse_nameservers(text: &str) -> impl Iterator<Item = IpAddr> + '_ {
    text.lines().filter_map(|line| {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            return None;
        }
        parts.next()?.parse::<IpAddr>().ok()
    })
}

/// Addresses assigned to the tunnel interface itself; they can never answer
/// DNS because they are us.
fn iface_addrs(tun: &str) -> Vec<IpAddr> {
    let Ok(out) = Command::new(ip_bin()).args(["-o", "addr", "show", "dev", tun]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut addrs = Vec::new();
    let mut parts = text.split_whitespace();
    while let Some(token) = parts.next() {
        if token != "inet" && token != "inet6" {
            continue;
        }
        if let Some(addr) = parts
            .next()
            .and_then(|addr| addr.split('/').next())
            .and_then(|addr| addr.parse::<IpAddr>().ok())
        {
            addrs.push(addr);
        }
    }
    addrs
}

/// True when `ip` can be reached without the tunnel. A nameserver that only
/// exists behind the VPN — the tunnel's own address, or corporate DNS that
/// another tool wrote into resolv.conf — cannot serve the underlay and would
/// stall every query behind its timeout. Fail open when the route cannot be
/// determined: a wrong keep costs one timeout, a wrong drop loses a resolver.
fn underlay_route(ip: IpAddr, tun: &str, tun_addrs: &[IpAddr]) -> bool {
    let family = if ip.is_ipv4() { "-4" } else { "-6" };
    let Ok(out) = Command::new(ip_bin()).args([family, "route", "get", &ip.to_string()]).output() else {
        return true;
    };
    underlay_decision(out.status.success(), &String::from_utf8_lossy(&out.stdout), ip, tun, tun_addrs)
}

/// Whether a nameserver stays usable, decided from `ip route get` output.
/// `route_ok` false means the lookup itself failed — fail open. A resolver
/// routed via the tunnel is dropped (it cannot serve the underlay), and so
/// is the tunnel's own address when `route get` reports it via `dev lo`.
fn underlay_decision(route_ok: bool, route_text: &str, ip: IpAddr, tun: &str, tun_addrs: &[IpAddr]) -> bool {
    if !route_ok {
        return true;
    }
    if route_uses_dev(route_text, tun) {
        return false;
    }
    // The tunnel's own addresses resolve through the local table (`dev lo`);
    // other local addresses (a resolver bound to the WiFi address, say) stay.
    if route_uses_dev(route_text, "lo") && tun_addrs.contains(&ip) {
        return false;
    }
    true
}

/// True while the tunnel interface exists. Checked every loop pass so a
/// disconnect that never reaches vpnc-script still ends this daemon — the
/// DNS redirect must not outlive the tunnel.
#[cfg(target_os = "linux")]
fn iface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// Non-Linux fallback; fail open so a failed check never kills a live daemon.
#[cfg(not(target_os = "linux"))]
fn iface_exists(name: &str) -> bool {
    Command::new(ip_bin())
        .args(["-o", "link", "show", "dev", name])
        .status()
        .map(|status| status.success())
        .unwrap_or(true)
}

/// True when the tunnel device vanished — the daemon is orphaned and only
/// harms name resolution until cleanup runs.
fn orphaned(shared: &Shared) -> bool {
    !(shared.iface_up)(&shared.tun)
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn add_route(cidr: &str, tun: &str) -> io::Result<()> {
    let family = if cidr.contains(':') { "-6" } else { "-4" };
    let status = Command::new(ip_bin()).args([family, "route", "replace", cidr, "dev", tun]).status()?;
    if status.success() { Ok(()) } else { Err(io::Error::other(format!("ip route replace {cidr} failed"))) }
}

fn del_route(cidr: &str, tun: &str) {
    let family = if cidr.contains(':') { "-6" } else { "-4" };
    let _ = Command::new(ip_bin()).args([family, "route", "del", cidr, "dev", tun]).status();
}

fn install_redirect() -> bool {
    let program = format!(
        "table inet gpallow {{
  chain output {{
    type nat hook output priority dstnat; policy accept;
    meta mark {MARK:#x} return
    udp dport 53 redirect to :{LISTEN_PORT}
    tcp dport 53 redirect to :{LISTEN_PORT}
  }}
}}
"
    );
    if fs::create_dir_all(RUNTIME_DIR).is_err() || fs::write(NFT_FILE, program).is_err() {
        return false;
    }
    let _ = Command::new(nft_bin()).args(["delete", "table", "inet", "gpallow"]).status();
    Command::new(nft_bin()).args(["-f", NFT_FILE]).status().map(|s| s.success()).unwrap_or(false)
}

fn remove_redirect() {
    let _ = Command::new(nft_bin()).args(["delete", "table", "inet", "gpallow"]).status();
    let _ = fs::remove_file(NFT_FILE);
}

fn cleanup(state_dir: &Path) -> io::Result<()> {
    remove_redirect();
    let _ = fs::remove_file(state_dir.join(PID_FILE));
    let path = state_dir.join("routes");
    if let Ok(text) = fs::read_to_string(&path) {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(cidr) = parts.next() else { continue };
            let Some(tun) = parts.next() else { continue };
            if is_prefix(cidr) && is_dev_name(tun) {
                del_route(cidr, tun);
            }
        }
    }
    let _ = fs::remove_file(path);
    Ok(())
}

fn install_signals() {
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as libc::sighandler_t);
        libc::signal(libc::SIGUSR1, on_clear as libc::sighandler_t);
    }
}

fn mark_fd(fd: std::os::fd::RawFd) -> io::Result<()> {
    let mark = MARK;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_int as *const libc::c_void,
            std::mem::size_of_val(&mark) as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn ip_bin() -> &'static str {
    if Path::new("/sbin/ip").exists() { "/sbin/ip" } else { "ip" }
}

fn nft_bin() -> &'static str {
    if Path::new("/usr/sbin/nft").exists() { "/usr/sbin/nft" } else { "nft" }
}

fn is_dev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_prefix(text: &str) -> bool {
    let Some((addr, len)) = text.split_once('/') else { return false };
    let Ok(len) = len.parse::<u8>() else { return false };
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => len <= 32,
        Ok(IpAddr::V6(_)) => len <= 128,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowroute::{build_query, inspect_dns};
    use std::collections::{BTreeSet, HashMap};
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    fn args(tokens: &[&str]) -> Args {
        parse_args(tokens.iter().map(|s| s.to_string()))
    }

    #[test]
    fn route_ttl_defaults_to_five_minutes() {
        assert_eq!(args(&[]).route_ttl, Duration::from_secs(300));
    }

    #[test]
    fn route_ttl_flag_and_equals_form() {
        assert_eq!(args(&["--route-ttl", "60"]).route_ttl, Duration::from_secs(60));
        assert_eq!(args(&["--route-ttl=120"]).route_ttl, Duration::from_secs(120));
        assert_eq!(args(&["--route-ttl", "0"]).route_ttl, Duration::ZERO);
    }

    #[test]
    fn route_ttl_does_not_swallow_the_next_flag() {
        let args = args(&["--route-ttl", "--prefix", "10.0.0.0/8"]);
        assert_eq!(args.route_ttl, Duration::from_secs(300));
        assert_eq!(args.prefixes, vec!["10.0.0.0/8".to_string()]);
    }

    #[test]
    fn route_ttl_rejects_garbage_and_clamps_huge() {
        assert_eq!(args(&["--route-ttl=abc"]).route_ttl, Duration::from_secs(300));
        assert_eq!(
            args(&["--route-ttl", "99999999999999"]).route_ttl,
            Duration::from_secs(MAX_ROUTE_TTL_SECS)
        );
    }

    // ---- Simulated connect/disconnect lifecycle ---------------------------
    //
    // These drive `handle_query`/`revalidate`/`clear_tracked` end to end with
    // fake route and DNS backends: no root, no sockets, no real resolver.

    const SYS_DNS: &str = "9.9.9.9";
    /// Tunnel DNS is *outside* the 10/8 prefix so it gets a static host route.
    const TUN_DNS: &str = "10.1.1.1";

    struct FakeRoutes {
        installed: Mutex<BTreeSet<String>>,
    }

    impl RouteCtl for FakeRoutes {
        fn add(&self, cidr: &str) -> io::Result<()> {
            self.installed.lock().expect("routes").insert(cidr.to_string());
            Ok(())
        }
        fn del(&self, cidr: &str) {
            self.installed.lock().expect("routes").remove(cidr);
        }
    }

    impl FakeRoutes {
        fn has(&self, cidr: &str) -> bool {
            self.installed.lock().expect("routes").contains(cidr)
        }
    }

    /// Reply packets per upstream server IP; `None` means the server times out.
    struct FakeDns {
        replies: Mutex<HashMap<IpAddr, Option<Vec<u8>>>>,
    }

    impl FakeDns {
        fn answer(&self, server: IpAddr, addrs: &[IpAddr]) {
            self.replies
                .lock()
                .expect("replies")
                .insert(server, Some(answer_packet(addrs)));
        }
        fn drop_server(&self, server: IpAddr) {
            self.replies.lock().expect("replies").insert(server, None);
        }
    }

    impl DnsIo for FakeDns {
        fn query(&self, _pkt: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
            let replies = self.replies.lock().expect("replies");
            servers
                .iter()
                .filter_map(|s| replies.get(&s.ip()).cloned().flatten())
                .next()
        }
    }

    /// A DNS response whose question is `x` and whose answers are `addrs`.
    fn answer_packet(addrs: &[IpAddr]) -> Vec<u8> {
        let mut pkt = vec![0u8, 0, 0x81, 0x80, 0, 1, 0, addrs.len() as u8, 0, 0, 0, 0];
        pkt.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
        for addr in addrs {
            let (rtype, rdata) = match addr {
                IpAddr::V4(v4) => (1u16, v4.octets().to_vec()),
                IpAddr::V6(v6) => (28u16, v6.octets().to_vec()),
            };
            pkt.extend_from_slice(&[0xc0, 0x0c]);
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&60u32.to_be_bytes());
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&rdata);
        }
        pkt
    }

    struct Fixture {
        shared: Arc<Shared>,
        routes: Arc<FakeRoutes>,
        dns: Arc<FakeDns>,
        tun_up: Arc<AtomicBool>,
        /// Resolver IPs the injected `system_resolvers` returns; empty
        /// simulates "every nameserver routes via the tunnel".
        system_servers: Arc<Mutex<Vec<IpAddr>>>,
        sys: IpAddr,
        tun_dns: IpAddr,
    }

    static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn fixture(static_routes: &[&str]) -> Fixture {
        let routes = Arc::new(FakeRoutes { installed: Mutex::new(BTreeSet::new()) });
        let dns = Arc::new(FakeDns { replies: Mutex::new(HashMap::new()) });
        let tun_up = Arc::new(AtomicBool::new(true));
        let sys: IpAddr = SYS_DNS.parse().unwrap();
        let tun_dns: IpAddr = TUN_DNS.parse().unwrap();
        let system_servers = Arc::new(Mutex::new(vec![sys]));
        let dir = std::env::temp_dir().join(format!(
            "allowroute-test-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let shared = Arc::new(Shared {
            tun: "tun0".to_string(),
            tun_addrs: Vec::new(),
            state_dir: Some(dir),
            prefixes: vec!["10.0.0.0/8".to_string()],
            tunnel_dns: vec![tun_dns],
            route_ttl: Duration::from_secs(300),
            static_routes: static_routes.iter().map(|s| s.to_string()).collect(),
            routes: Mutex::new(Vec::new()),
            route_state: Mutex::new(RouteState::default()),
            skipped_dns: Mutex::new(HashSet::new()),
            routes_io: Arc::clone(&routes) as Arc<dyn RouteCtl>,
            dns_io: Arc::clone(&dns) as Arc<dyn DnsIo>,
            get_system_resolvers: Arc::new({
                let system_servers = Arc::clone(&system_servers);
                move |_| {
                    system_servers
                        .lock()
                        .expect("system_servers")
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, 53))
                        .collect()
                }
            }),
            iface_up: Arc::new({
                let tun_up = Arc::clone(&tun_up);
                move |_| tun_up.load(Ordering::Relaxed)
            }),
            stop: Arc::new(|| false),
        });
        Fixture { shared, routes, dns, tun_up, system_servers, sys, tun_dns }
    }

    fn key(name: &str, qtype: u16) -> RouteKey {
        RouteKey { name: name.to_string(), qtype }
    }

    fn tracked_entry(shared: &Shared, name: &str, qtype: u16) -> Option<(Vec<String>, Instant)> {
        let state = shared.route_state.lock().expect("route_state");
        state.by_name.get(&key(name, qtype)).map(|e| (e.cidrs.clone(), e.expires))
    }

    fn expire_entry(shared: &Shared, name: &str, qtype: u16) {
        let mut state = shared.route_state.lock().expect("route_state");
        if let Some(entry) = state.by_name.get_mut(&key(name, qtype)) {
            entry.expires = Instant::now() - Duration::from_secs(1);
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Full fallback path: no system answer, tunnel answers a private address
    /// outside the VPN prefix -> host route installed, name tracked.
    #[test]
    fn tunnel_fallback_installs_and_tracks_route() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();

        let reply = handle_query(&q, &fx.shared);

        assert_eq!(inspect_dns(&reply).unwrap().answers, vec![ip("172.16.9.10")]);
        assert!(fx.routes.has("172.16.9.10/32"));
        let (cidrs, _) = tracked_entry(&fx.shared, "corp.internal", 1).expect("tracked");
        assert_eq!(cidrs, vec!["172.16.9.10/32".to_string()]);
    }

    /// A name that fell back earlier now resolves publicly -> the tunnel route
    /// is removed on the very next query, not at TTL expiry.
    #[test]
    fn public_answer_later_removes_tunnel_route() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);
        assert!(fx.routes.has("172.16.9.10/32"));

        fx.dns.answer(fx.sys, &[ip("93.184.216.34")]);
        let reply = handle_query(&q, &fx.shared);

        assert_eq!(inspect_dns(&reply).unwrap().answers, vec![ip("93.184.216.34")]);
        assert!(!fx.routes.has("172.16.9.10/32"));
        assert!(tracked_entry(&fx.shared, "corp.internal", 1).is_none());
    }

    /// Sweeper revalidation: expired entry + public system answer -> removed.
    #[test]
    fn revalidate_removes_name_that_now_resolves_publicly() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);
        expire_entry(&fx.shared, "corp.internal", 1);

        fx.dns.answer(fx.sys, &[ip("93.184.216.34")]);
        revalidate(&key("corp.internal", 1), &fx.shared);

        assert!(!fx.routes.has("172.16.9.10/32"));
        assert!(tracked_entry(&fx.shared, "corp.internal", 1).is_none());
    }

    /// Both resolvers dead -> the route is kept and TTL renewed, so a resolver
    /// outage can never strand a name behind a stale route.
    #[test]
    fn unresolvable_name_keeps_route_and_renews_ttl() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);
        expire_entry(&fx.shared, "corp.internal", 1);

        fx.dns.drop_server(fx.tun_dns);
        revalidate(&key("corp.internal", 1), &fx.shared);

        let (_, expires) = tracked_entry(&fx.shared, "corp.internal", 1).expect("still tracked");
        assert!(expires > Instant::now());
        assert!(fx.routes.has("172.16.9.10/32"));
    }

    /// A fresh tunnel answer drops CIDRs the answer no longer carries.
    #[test]
    fn fresh_tunnel_answer_replaces_stale_cidrs() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10"), ip("172.16.9.11")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);
        expire_entry(&fx.shared, "corp.internal", 1);

        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.11")]);
        revalidate(&key("corp.internal", 1), &fx.shared);

        assert!(!fx.routes.has("172.16.9.10/32"));
        assert!(fx.routes.has("172.16.9.11/32"));
        let (cidrs, _) = tracked_entry(&fx.shared, "corp.internal", 1).expect("tracked");
        assert_eq!(cidrs, vec!["172.16.9.11/32".to_string()]);
    }

    /// Answers inside a VPN prefix install no host route but still renew TTL —
    /// regression for the every-5s revalidation churn.
    #[test]
    fn prefix_covered_answers_renew_ttl_without_route() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("10.9.9.9")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);

        assert!(!fx.routes.has("10.9.9.9/32"));
        let (cidrs, first_expiry) = tracked_entry(&fx.shared, "corp.internal", 1).expect("tracked");
        assert!(cidrs.is_empty());

        expire_entry(&fx.shared, "corp.internal", 1);
        revalidate(&key("corp.internal", 1), &fx.shared);
        let (_, renewed) = tracked_entry(&fx.shared, "corp.internal", 1).expect("tracked");
        assert!(renewed > first_expiry || renewed > Instant::now());
    }

    #[test]
    fn clear_tracked_removes_every_dns_derived_route() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        for name in ["a.internal", "b.internal"] {
            let q = build_query(name, 1, 0x1234).unwrap();
            handle_query(&q, &fx.shared);
        }
        assert!(fx.routes.has("172.16.9.10/32"));

        clear_tracked(&fx.shared);

        assert!(!fx.routes.has("172.16.9.10/32"));
        assert!(fx.shared.route_state.lock().expect("route_state").by_name.is_empty());
    }

    /// A CIDR shared by two names stays until the last claim is released.
    #[test]
    fn shared_cidr_survives_until_last_name_removed() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        for name in ["a.internal", "b.internal"] {
            let q = build_query(name, 1, 0x1234).unwrap();
            handle_query(&q, &fx.shared);
        }

        remove_tracked(&key("a.internal", 1), &fx.shared);
        assert!(fx.routes.has("172.16.9.10/32"));

        remove_tracked(&key("b.internal", 1), &fx.shared);
        assert!(!fx.routes.has("172.16.9.10/32"));
    }

    /// Regression: a tracked name resolving to the tunnel-DNS address (a
    /// static route) must not delete that route when released — losing it
    /// breaks every later tunnel query.
    #[test]
    fn static_route_survives_tracked_release() {
        let tun_cidr = "10.1.1.1/32";
        let fx = fixture(&[tun_cidr]);
        fx.routes.installed.lock().expect("routes").insert(tun_cidr.to_string());
        fx.shared.routes.lock().expect("routes").push(tun_cidr.to_string());
        fx.dns.drop_server(fx.sys);
        fx.dns.answer(fx.tun_dns, &[fx.tun_dns]);
        let q = build_query("dns.corp.internal", 1, 0x1234).unwrap();
        handle_query(&q, &fx.shared);

        remove_tracked(&key("dns.corp.internal", 1), &fx.shared);

        assert!(fx.routes.has(tun_cidr));
        assert!(fx.shared.routes.lock().expect("routes").contains(&tun_cidr.to_string()));
    }

    /// Blackout reproduction: when every system resolver is skipped (all
    /// nameservers route via the tunnel, e.g. broad split-includes), queries
    /// fall to the tunnel alone — the observed dead-DNS state once the tunnel
    /// dies behind a live daemon.
    #[test]
    fn empty_system_list_sends_everything_to_tunnel() {
        let fx = fixture(&[]);
        fx.system_servers.lock().expect("system_servers").clear();
        fx.dns.answer(fx.tun_dns, &[ip("172.16.9.10")]);
        let q = build_query("corp.internal", 1, 0x1234).unwrap();

        let reply = handle_query(&q, &fx.shared);

        assert_eq!(inspect_dns(&reply).unwrap().answers, vec![ip("172.16.9.10")]);
        assert!(fx.routes.has("172.16.9.10/32"));
    }

    /// Orphan watchdog: the daemon must want to stop once the tunnel device
    /// vanishes (disconnect path that never reached vpnc-script).
    #[test]
    fn orphan_watchdog_trips_when_tun_vanishes() {
        let fx = fixture(&[]);
        assert!(!orphaned(&fx.shared));
        fx.tun_up.store(false, Ordering::Relaxed);
        assert!(orphaned(&fx.shared));
    }

    #[test]
    fn nothing_resolves_returns_servfail() {
        let fx = fixture(&[]);
        fx.dns.drop_server(fx.sys);
        fx.dns.drop_server(fx.tun_dns);
        let q = build_query("gone.internal", 1, 0x1234).unwrap();
        let reply = handle_query(&q, &fx.shared);
        assert_eq!(&reply[2..4], &[0x81, 0x82]);
    }

    #[test]
    fn parse_nameservers_reads_only_nameserver_lines() {
        let text = "# comment\nnameserver 8.8.8.8\nsearch corp.local\nnameserver 1.1.1.1 extra\nnameserver bogus\n";
        let found: Vec<IpAddr> = parse_nameservers(text).collect();
        assert_eq!(found, vec![ip("8.8.8.8"), ip("1.1.1.1")]);
    }

    #[test]
    fn underlay_decision_skips_tunnel_only_resolvers() {
        let tun_addrs = vec![ip("10.4.0.2")];
        // Resolver reachable via the underlay stays.
        assert!(underlay_decision(true, "8.8.8.8 via 192.168.1.1 dev wlan0", ip("8.8.8.8"), "tun0", &tun_addrs));
        // Resolver only reachable via the tunnel is dropped.
        assert!(!underlay_decision(true, "10.20.0.1 dev tun0 scope link", ip("10.20.0.1"), "tun0", &tun_addrs));
        // The tunnel's own address (dev lo) is dropped.
        assert!(!underlay_decision(true, "local 10.4.0.2 dev lo", ip("10.4.0.2"), "tun0", &tun_addrs));
        // Route lookup failure fails open: keep the resolver.
        assert!(underlay_decision(false, "", ip("8.8.8.8"), "tun0", &tun_addrs));
    }
}
