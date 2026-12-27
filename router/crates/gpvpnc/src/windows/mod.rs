//! Windows network installation driven by OpenConnect's normal configuration callback.
mod configuration;
mod dns;
mod ip_helper;
mod recovery;
mod system_tunnel;
use crate::split::{Plan, Proxy, SplitTunnel};
use configuration::Configuration;
use std::{io, net::SocketAddr, sync::Arc};
pub use system_tunnel::SystemTunnel;

/// Its own loopback address, so a resolver on 127.0.0.1 can keep port 53.
const PROXY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 78, 80, 53)), 53);

pub struct NetworkConfigurator {
  split: Option<SplitTunnel>,
  connection: Option<Connection>,
  recovery_key: String,
  system_tunnel: Option<SystemTunnel>,
}
struct Connection {
  dns: dns::Installed,
  network: ip_helper::Installed,
  // Dropped last: DNS must stop pointing here before the listener closes.
  _proxy: Option<Proxy>,
}
impl NetworkConfigurator {
  /// Use a separate HKLM journal and DNS tag for an isolated network configuration.
  pub fn new(recovery_key: &str) -> io::Result<Self> {
    Self::with_owner(recovery_key, None)
  }

  fn with_owner(recovery_key: &str, system_tunnel: Option<SystemTunnel>) -> io::Result<Self> {
    recovery::Journal::begin(recovery_key)?;
    Ok(Self {
      split: None,
      connection: None,
      recovery_key: recovery_key.into(),
      system_tunnel,
    })
  }

  /// Route only the VPN prefixes and names that need the VPN, instead of
  /// following a gateway that asks for all traffic.
  pub fn with_split_tunnel(mut self, split: SplitTunnel) -> Self {
    self.split = Some(split);
    self
  }

  pub fn configure(&mut self, reason: &str, environment: &[(String, Option<String>)]) -> io::Result<()> {
    match reason {
      "pre-init" | "attempt-reconnect" => Ok(()),
      "connect" | "reconnect" => {
        self.disconnect()?;
        let mut split = None;
        let configuration = match &self.split {
          Some(settings) => {
            let plan = Plan::new(environment, settings, PROXY)?;
            let configuration = Configuration::parse(&plan.environment)?;
            if !plan.tunnel_dns.is_empty() {
              split = Some((Proxy::bind(&[PROXY])?, plan, settings.clone()));
            }
            configuration
          }
          None => Configuration::parse(environment)?,
        };
        let network = ip_helper::Installed::apply(&configuration, &self.recovery_key)?;
        let proxy = match split {
          Some((mut proxy, plan, settings)) => {
            let interface = configuration.interface;
            proxy.start(
              &plan,
              &settings,
              &format!("interface {interface}"),
              Arc::new(ip_helper::TunnelRoutes(interface)),
              move || ip_helper::system_resolvers(interface),
            )?;
            Some(proxy)
          }
          None => None,
        };
        let dns = dns::Installed::apply(&configuration, &self.recovery_key, self.system_tunnel.as_ref())?;
        self.connection = Some(Connection {
          dns,
          network,
          _proxy: proxy,
        });
        Ok(())
      }
      "disconnect" => self.disconnect(),
      _ => Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("Unknown VPN configuration reason: {reason}"),
      )),
    }
  }
  fn disconnect(&mut self) -> io::Result<()> {
    if let Some(mut connection) = self.connection.take() {
      let dns = connection.dns.restore();
      let network = connection.network.restore();
      dns.and(network)
    } else {
      Ok(())
    }
  }
}

/// Recover an isolated journal and only the DNS rules recorded under its name.
pub fn recover(recovery_key: &str) -> io::Result<()> {
  recover_routes(recovery_key)?;
  dns::remove_journal_policy(recovery_key)
}

fn recover_routes(recovery_key: &str) -> io::Result<()> {
  if let Some(journal) = recovery::Journal::open(recovery_key)? {
    for (name, route) in journal.routes()? {
      ip_helper::recover_route(&route)?;
      journal.forget(&name)?;
    }
  }
  Ok(())
}
