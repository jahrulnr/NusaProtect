//! Split tunnelling for services without an external vpnc-script.
//!
//! Public addresses stay on the normal network. The VPN prefixes, and every
//! name that only the tunnel resolver can answer, use the tunnel. On Linux the
//! `allowroute` daemon does this behind an nftables redirect; here the same
//! engine runs inside the service and the system resolver is pointed at it.
#![cfg_attr(not(any(windows, target_os = "macos", test)), allow(dead_code))]
use allowroute::engine::{DEFAULT_ROUTE_TTL, MAX_ROUTE_TTL_SECS};
use ipnet::IpNet;
use std::{io, net::IpAddr, net::SocketAddr, time::Duration};

type Environment = [(String, Option<String>)];

/// Set in the rewritten environment, so an empty include list means "no
/// routes" instead of "route everything".
pub(crate) const MARKER: &str = "NP_SPLIT_TUNNEL";
/// Where the macOS resolver finds the proxy when port 53 was already taken.
pub(crate) const DNS_PORT: &str = "NP_DNS_PORT";
const MAX_PREFIXES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitTunnel {
  prefixes: Vec<IpNet>,
  dns_route_ttl: Duration,
}

impl Default for SplitTunnel {
  /// What the Linux package does without any setting.
  fn default() -> Self {
    Self {
      prefixes: vec!["10.0.0.0/8".parse().expect("constant prefix")],
      dns_route_ttl: DEFAULT_ROUTE_TTL,
    }
  }
}

impl SplitTunnel {
  /// For npclient, which reads the same variables as the Linux vpnc-script.
  pub fn from_env() -> io::Result<Self> {
    let ttl = std::env::var("NP_DNS_ROUTE_TTL")
      .ok()
      .and_then(|ttl| ttl.trim().parse().ok());
    match std::env::var("NP_VPN_PREFIXES").or_else(|_| std::env::var("GP_VPN_PREFIXES")) {
      Ok(text) => {
        let prefixes: Vec<_> = text
          .split(|c: char| c == ',' || c.is_whitespace())
          .filter(|part| !part.is_empty())
          .map(str::to_owned)
          .collect();
        Self::new(&prefixes, ttl)
      }
      Err(_) => Self::new(&["10.0.0.0/8".into()], ttl),
    }
  }

  /// `dns_route_ttl` of zero keeps DNS-derived routes until disconnect.
  pub fn new(prefixes: &[String], dns_route_ttl: Option<u64>) -> io::Result<Self> {
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidInput, message);
    if prefixes.len() > MAX_PREFIXES {
      return Err(invalid(format!("At most {MAX_PREFIXES} VPN prefixes are supported")));
    }
    let mut parsed = Vec::new();
    for text in prefixes {
      let prefix: IpNet = text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("Invalid VPN prefix: {text}")))?;
      if prefix.prefix_len() == 0 {
        return Err(invalid(format!("{text} would send all traffic through the VPN")));
      }
      let prefix = prefix.trunc();
      if !parsed.contains(&prefix) {
        parsed.push(prefix);
      }
    }
    Ok(Self {
      prefixes: parsed,
      dns_route_ttl: dns_route_ttl.map_or(DEFAULT_ROUTE_TTL, |ttl| {
        Duration::from_secs(ttl.min(MAX_ROUTE_TTL_SECS))
      }),
    })
  }
}

/// OpenConnect's configuration callback, rewritten for a split tunnel.
#[derive(Debug)]
pub(crate) struct Plan {
  pub environment: Vec<(String, Option<String>)>,
  pub tunnel_dns: Vec<IpAddr>,
  pub tunnel_addresses: Vec<IpAddr>,
  pub routes: Vec<IpNet>,
}

fn value<'a>(environment: &'a Environment, key: &str) -> &'a str {
  environment
    .iter()
    .rev()
    .find(|(name, _)| name == key)
    .and_then(|(_, value)| value.as_deref())
    .unwrap_or("")
}

fn included(environment: &Environment, key: &str) -> io::Result<Vec<IpNet>> {
  let count: u32 = match value(environment, key) {
    "" => 0,
    text => text
      .parse()
      .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid {key} count")))?,
  };
  (0..count)
    .map(|index| {
      let address = value(environment, &format!("{key}_{index}_ADDR"));
      let length = value(environment, &format!("{key}_{index}_MASKLEN"));
      format!("{address}/{length}")
        .parse::<IpNet>()
        .map(|route| route.trunc())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid {key} route")))
    })
    .collect()
}

impl Plan {
  /// Keep what the gateway asked to route, except a default route; add the VPN
  /// prefixes and host routes for its resolvers; send DNS to `proxy`.
  pub fn new(environment: &Environment, split: &SplitTunnel, proxy: SocketAddr) -> io::Result<Self> {
    let address = |key: &str| value(environment, key).parse::<IpAddr>().ok();
    let tunnel_addresses: Vec<IpAddr> = ["INTERNAL_IP4_ADDRESS", "INTERNAL_IP6_ADDRESS"]
      .iter()
      .filter_map(|key| address(key))
      .collect();
    let assigned = |ip: IpAddr| tunnel_addresses.iter().any(|own| own.is_ipv4() == ip.is_ipv4());

    let mut routes = included(environment, "CISCO_SPLIT_INC")?;
    routes.extend(included(environment, "CISCO_IPV6_SPLIT_INC")?);
    routes.retain(|route| route.prefix_len() != 0);
    routes.extend(split.prefixes.iter().copied());

    let mut tunnel_dns = Vec::new();
    for text in ["INTERNAL_IP4_DNS", "INTERNAL_IP6_DNS"]
      .iter()
      .flat_map(|key| value(environment, key).split_whitespace())
    {
      let server: IpAddr = text
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid VPN DNS server"))?;
      if assigned(server) && !tunnel_dns.contains(&server) {
        tunnel_dns.push(server);
      }
    }
    for server in &tunnel_dns {
      if !routes.iter().any(|route| route.contains(server)) {
        routes.push(IpNet::from(*server));
      }
    }
    routes.retain(|route| assigned(route.addr()));
    let mut unique = Vec::new();
    for route in routes {
      if !unique.contains(&route) {
        unique.push(route);
      }
    }

    let mut rewritten: Vec<(String, Option<String>)> = environment
      .iter()
      .filter(|(key, _)| {
        !key.starts_with("CISCO_SPLIT_INC")
          && !key.starts_with("CISCO_IPV6_SPLIT_INC")
          // The proxy asks both resolvers for every name, so per-domain rules
          // would only bypass it.
          && key != "CISCO_SPLIT_DNS"
          && key != "INTERNAL_IP4_DNS"
          && key != "INTERNAL_IP6_DNS"
      })
      .cloned()
      .collect();
    let mut set = |key: String, value: String| rewritten.push((key, Some(value)));
    set(MARKER.into(), "1".into());
    if !tunnel_dns.is_empty() {
      set("INTERNAL_IP4_DNS".into(), proxy.ip().to_string());
      if proxy.port() != 53 {
        set(DNS_PORT.into(), proxy.port().to_string());
      }
    }
    for (key, ipv4) in [("CISCO_SPLIT_INC", true), ("CISCO_IPV6_SPLIT_INC", false)] {
      let family: Vec<_> = unique.iter().filter(|route| route.addr().is_ipv4() == ipv4).collect();
      set(key.into(), family.len().to_string());
      for (index, route) in family.iter().enumerate() {
        set(format!("{key}_{index}_ADDR"), route.network().to_string());
        set(format!("{key}_{index}_MASK"), route.netmask().to_string());
        set(format!("{key}_{index}_MASKLEN"), route.prefix_len().to_string());
      }
    }
    Ok(Self {
      environment: rewritten,
      tunnel_dns,
      tunnel_addresses,
      routes: unique,
    })
  }
}

#[cfg(any(windows, target_os = "macos"))]
pub(crate) use proxy::Proxy;
#[cfg(any(windows, target_os = "macos"))]
pub use proxy::clear;

#[cfg(any(windows, target_os = "macos"))]
mod proxy {
  use super::{Plan, SplitTunnel};
  use allowroute::engine::{RouteCtl, RouteState, Shared, UdpDns, Unmarked, clear_tracked, serve};
  use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr, TcpListener, UdpSocket},
    sync::{
      Arc, Mutex, Weak,
      atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
  };

  static ACTIVE: Mutex<Weak<Shared>> = Mutex::new(Weak::new());
  /// A lookup reads the adapters once, not once per query of a page load.
  const RESOLVER_CACHE: Duration = Duration::from_secs(3);

  /// Forget every route that came from a DNS answer. False when no split
  /// tunnel is running.
  pub fn clear() -> bool {
    let shared = ACTIVE.lock().unwrap_or_else(|error| error.into_inner()).upgrade();
    match shared {
      Some(shared) => {
        clear_tracked(&shared);
        true
      }
      None => false,
    }
  }

  /// The DNS listener. It is bound before the system resolver points at it, so
  /// a taken port fails the connection instead of breaking name resolution.
  pub(crate) struct Proxy {
    sockets: Option<(UdpSocket, TcpListener)>,
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<(JoinHandle<()>, Arc<Shared>)>,
  }

  impl Proxy {
    pub fn bind(candidates: &[SocketAddr]) -> io::Result<Self> {
      let mut last = io::Error::other("No DNS listener address");
      for candidate in candidates {
        let bound = UdpSocket::bind(candidate).and_then(|udp| {
          // Both protocols need the same port when the system picked it.
          let address = udp.local_addr()?;
          Ok((TcpListener::bind(address)?, udp, address))
        });
        match bound {
          Ok((tcp, udp, address)) => {
            return Ok(Self {
              sockets: Some((udp, tcp)),
              address,
              stop: Arc::new(AtomicBool::new(false)),
              worker: None,
            });
          }
          Err(error) => {
            log::warn!("Split DNS cannot listen on {candidate}: {error}");
            last = error;
          }
        }
      }
      Err(io::Error::new(
        last.kind(),
        format!("Another program uses the DNS port that split tunnelling needs: {last}"),
      ))
    }

    #[cfg(target_os = "macos")]
    pub fn address(&self) -> SocketAddr {
      self.address
    }

    pub fn start(
      &mut self,
      plan: &Plan,
      split: &SplitTunnel,
      tunnel: &str,
      routes: Arc<dyn RouteCtl>,
      resolvers: impl Fn() -> Vec<IpAddr> + Send + Sync + 'static,
    ) -> io::Result<()> {
      let (udp, tcp) = self
        .sockets
        .take()
        .ok_or_else(|| io::Error::other("Split DNS is already running"))?;
      let own = self.address;
      let cache: Mutex<Option<(Instant, Vec<SocketAddr>)>> = Mutex::new(None);
      let system = move |_: &Shared| {
        let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((at, servers)) = cache.as_ref() {
          if at.elapsed() < RESOLVER_CACHE {
            return servers.clone();
          }
        }
        let servers: Vec<_> = resolvers()
          .into_iter()
          .map(|ip| SocketAddr::new(ip, 53))
          .filter(|server| *server != own)
          .collect();
        *cache = Some((Instant::now(), servers.clone()));
        servers
      };
      let stop = self.stop.clone();
      let shared = Arc::new(Shared {
        tun: tunnel.into(),
        tun_addrs: plan.tunnel_addresses.clone(),
        state_dir: None,
        prefixes: plan.routes.iter().map(ToString::to_string).collect(),
        tunnel_dns: plan.tunnel_dns.clone(),
        route_ttl: split.dns_route_ttl,
        static_routes: plan.routes.iter().map(ToString::to_string).collect(),
        routes: Mutex::new(Vec::new()),
        route_state: Mutex::new(RouteState::default()),
        skipped_dns: Mutex::new(HashSet::new()),
        routes_io: routes,
        dns_io: Arc::new(UdpDns(Unmarked)),
        get_system_resolvers: Arc::new(system),
        iface_up: Arc::new(|_| true),
        stop: Arc::new(move || stop.load(Ordering::Relaxed)),
      });
      log::info!(
        "Split tunnel on {tunnel}: routes [{}], DNS through {}, VPN resolvers {:?}, system resolvers {:?}",
        shared.prefixes.join(", "),
        self.address,
        shared.tunnel_dns,
        (shared.get_system_resolvers)(&shared)
      );
      let running = shared.clone();
      let worker = std::thread::Builder::new().name("split-dns".into()).spawn(move || {
        let stop = running.stop.clone();
        if let Err(error) = serve(udp, tcp, &running, || !stop()) {
          log::error!("Split DNS stopped: {error}");
        }
      })?;
      *ACTIVE.lock().unwrap_or_else(|error| error.into_inner()) = Arc::downgrade(&shared);
      self.worker = Some((worker, shared));
      Ok(())
    }

    fn stop(&mut self) {
      self.stop.store(true, Ordering::Relaxed);
      self.sockets = None;
      if let Some((worker, shared)) = self.worker.take() {
        let _ = worker.join();
        clear_tracked(&shared);
      }
    }
  }

  impl Drop for Proxy {
    fn drop(&mut self) {
      self.stop();
    }
  }
}

/// Read one `scutil` dictionary: the values of an array, or one scalar.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn scutil_values(output: &str, key: &str) -> Vec<String> {
  let mut lines = output.lines().map(str::trim);
  let Some(first) = lines.by_ref().find_map(|line| {
    let (name, value) = line.split_once(" : ")?;
    (name == key).then_some(value)
  }) else {
    return Vec::new();
  };
  if first != "<array> {" {
    return vec![first.to_owned()];
  }
  lines
    .take_while(|line| *line != "}")
    .filter_map(|line| line.split_once(" : ").map(|(_, value)| value.to_owned()))
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_scutil_dictionaries() {
    let output = "<dictionary> {\n  NusaProtectSourceService : 1A2B\n  SearchDomains : <array> {\n    0 : lan\n  }\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : 2001:db8::53\n  }\n}\n";
    assert_eq!(
      scutil_values(output, "ServerAddresses"),
      ["192.168.1.1", "2001:db8::53"]
    );
    assert_eq!(scutil_values(output, "NusaProtectSourceService"), ["1A2B"]);
    assert!(scutil_values("  No such key\n", "ServerAddresses").is_empty());
  }

  fn environment(extra: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    [
      ("TUNIDX", "16"),
      ("VPNGATEWAY", "198.51.100.1"),
      ("INTERNAL_IP4_ADDRESS", "10.20.30.4"),
      ("INTERNAL_IP4_DNS", "10.20.0.1 172.16.0.53"),
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(|(key, value)| (key.into(), Some(value.into())))
    .collect()
  }
  fn proxy() -> SocketAddr {
    "127.78.80.53:53".parse().unwrap()
  }
  fn routes(plan: &Plan) -> Vec<String> {
    plan.routes.iter().map(ToString::to_string).collect()
  }

  #[test]
  fn gateway_without_includes_does_not_become_a_full_tunnel() {
    let plan = Plan::new(&environment(&[]), &SplitTunnel::default(), proxy()).unwrap();
    // 10.20.0.1 is inside the prefix; the other resolver needs its own route.
    assert_eq!(routes(&plan), ["10.0.0.0/8", "172.16.0.53/32"]);
    assert_eq!(value(&plan.environment, MARKER), "1");
    assert_eq!(value(&plan.environment, "CISCO_SPLIT_INC"), "2");
    assert_eq!(value(&plan.environment, "CISCO_SPLIT_INC_0_MASK"), "255.0.0.0");
    assert_eq!(value(&plan.environment, "INTERNAL_IP4_DNS"), "127.78.80.53");
    assert_eq!(value(&plan.environment, DNS_PORT), "");
    assert_eq!(value(&plan.environment, "VPNGATEWAY"), "198.51.100.1");
    assert_eq!(plan.tunnel_dns.len(), 2);
  }

  #[test]
  fn gateway_routes_are_kept_but_a_default_route_is_not() {
    let plan = Plan::new(
      &environment(&[
        ("CISCO_SPLIT_INC", "2"),
        ("CISCO_SPLIT_INC_0_ADDR", "0.0.0.0"),
        ("CISCO_SPLIT_INC_0_MASK", "0.0.0.0"),
        ("CISCO_SPLIT_INC_0_MASKLEN", "0"),
        ("CISCO_SPLIT_INC_1_ADDR", "192.168.7.9"),
        ("CISCO_SPLIT_INC_1_MASKLEN", "24"),
        ("CISCO_SPLIT_DNS", "corp.example"),
        ("CISCO_DEF_DOMAIN", "corp.example"),
      ]),
      &SplitTunnel::new(&["172.16.0.0/12".into()], None).unwrap(),
      "127.0.0.1:15353".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(routes(&plan), ["192.168.7.0/24", "172.16.0.0/12", "10.20.0.1/32"]);
    assert_eq!(value(&plan.environment, "CISCO_SPLIT_DNS"), "");
    assert_eq!(value(&plan.environment, "CISCO_DEF_DOMAIN"), "corp.example");
    assert_eq!(value(&plan.environment, DNS_PORT), "15353");
  }

  #[test]
  fn ipv6_routes_need_an_ipv6_tunnel_address() {
    let split = SplitTunnel::new(&["10.0.0.0/8".into(), "fd00::/8".into()], None).unwrap();
    let plan = Plan::new(&environment(&[]), &split, proxy()).unwrap();
    assert_eq!(value(&plan.environment, "CISCO_IPV6_SPLIT_INC"), "0");
    let plan = Plan::new(&environment(&[("INTERNAL_IP6_ADDRESS", "fd00::4")]), &split, proxy()).unwrap();
    assert_eq!(value(&plan.environment, "CISCO_IPV6_SPLIT_INC_0_ADDR"), "fd00::");
    assert_eq!(value(&plan.environment, "CISCO_IPV6_SPLIT_INC_0_MASKLEN"), "8");
  }

  #[test]
  fn vpn_without_resolvers_leaves_system_dns_alone() {
    let plan = Plan::new(
      &environment(&[("INTERNAL_IP4_DNS", "")]),
      &SplitTunnel::default(),
      proxy(),
    )
    .unwrap();
    assert!(plan.tunnel_dns.is_empty());
    assert_eq!(value(&plan.environment, "INTERNAL_IP4_DNS"), "");
  }

  #[test]
  fn prefixes_are_validated() {
    assert!(SplitTunnel::new(&["0.0.0.0/0".into()], None).is_err());
    assert!(SplitTunnel::new(&["10.0.0.0/8; route".into()], None).is_err());
    assert!(SplitTunnel::new(&vec!["10.0.0.0/8".to_string(); MAX_PREFIXES + 1], None).is_err());
    let split = SplitTunnel::new(&["10.1.2.3/8".into(), " 10.0.0.0/8".into()], Some(u64::MAX)).unwrap();
    assert_eq!(split.prefixes.len(), 1);
    assert_eq!(split.dns_route_ttl.as_secs(), MAX_ROUTE_TTL_SECS);
  }
}
