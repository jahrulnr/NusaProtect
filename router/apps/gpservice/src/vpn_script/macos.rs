use super::split::split_tunnel;
use gpapi::service::request::ConnectArgs;
use gpvpnc::macos::NetworkConfigurator;
use openconnect::{Vpn, VpnBuilder};
use std::sync::Mutex;

pub(crate) fn builder(server: &str, cookie: &str, args: &ConnectArgs) -> anyhow::Result<VpnBuilder> {
  anyhow::ensure!(
    args.vpnc_script().is_none(),
    "macOS does not support custom VPN scripts"
  );
  let network = Mutex::new(NetworkConfigurator::new(split_tunnel(args)?));
  Ok(
    Vpn::builder(server, cookie).network_configuration_handler(move |configuration| {
      network
        .lock()
        .map_err(|_| std::io::Error::other("macOS network state is unavailable"))?
        .configure(&configuration.reason, &configuration.environment)
    }),
  )
}
