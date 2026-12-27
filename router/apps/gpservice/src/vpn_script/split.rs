use gpapi::service::request::ConnectArgs;
use gpvpnc::split::SplitTunnel;

/// The desktop's split tunnel setting, or what the Linux package does by
/// default. A bad prefix is refused; it must not turn into a full tunnel.
pub(crate) fn split_tunnel(args: &ConnectArgs) -> std::io::Result<SplitTunnel> {
  match args.split_tunnel() {
    Some(split) => SplitTunnel::new(&split.prefixes, split.dns_route_ttl),
    None => Ok(SplitTunnel::default()),
  }
}
