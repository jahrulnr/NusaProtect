use crate::split::{Plan, Proxy, SplitTunnel, scutil_values};
use std::{
  fs,
  io::{self, BufRead, BufReader, Read, Write},
  net::IpAddr,
  process::{Command, Stdio},
  sync::Arc,
  thread,
};

const VPNC_SCRIPT: &str = include_str!("macos-vpnc-script.sh");
/// Port 53 first, because every program honours it. Another resolver may hold
/// it (dnsmasq); then the system resolver is told the port instead.
const PROXY: [&str; 2] = ["127.0.0.1:53", "127.0.0.1:0"];
/// The physical host route to the gateway outlives the tunnel interface, so it
/// is written down for the next start to remove after a crash.
const GATEWAY_RECORD: &str = "/var/run/nusaprotect.gateway";
const SOURCE_SERVICE: &str = "NusaProtectSourceService";

pub struct NetworkConfigurator {
  split: SplitTunnel,
  active: Option<Active>,
}
struct Active {
  tunnel: String,
  environment: Vec<(String, Option<String>)>,
  _proxy: Option<Proxy>,
}

impl NetworkConfigurator {
  pub fn new(split: SplitTunnel) -> Self {
    Self { split, active: None }
  }

  pub fn configure(&mut self, reason: &str, environment: &[(String, Option<String>)]) -> io::Result<()> {
    match reason {
      "connect" | "reconnect" => {
        self.disconnect()?;
        let mut proxy = Proxy::bind(&PROXY.map(|address| address.parse().expect("constant address")))?;
        let plan = Plan::new(environment, &self.split, proxy.address())?;
        let tunnel = variable(environment, "TUNDEV").to_owned();
        let running = if plan.tunnel_dns.is_empty() {
          None
        } else {
          let interface = tunnel.clone();
          proxy.start(
            &plan,
            &self.split,
            &tunnel,
            Arc::new(TunnelRoutes(tunnel.clone())),
            move || system_resolvers(&interface),
          )?;
          Some(proxy)
        };
        if let Err(error) = fs::write(GATEWAY_RECORD, variable(environment, "VPNGATEWAY")) {
          log::warn!("Could not record the VPN gateway route: {error}");
        }
        // Set first, so a failed script is still undone.
        self.active = Some(Active {
          tunnel,
          environment: plan.environment,
          _proxy: running,
        });
        let environment = self.active.as_ref().expect("just set").environment.clone();
        run_script(VPNC_SCRIPT, "connect", &environment)?;
        flush_dns_cache();
        Ok(())
      }
      "disconnect" => self.disconnect(),
      _ => run_script(VPNC_SCRIPT, reason, environment),
    }
  }

  fn disconnect(&mut self) -> io::Result<()> {
    let Some(active) = self.active.take() else {
      return Ok(());
    };
    let result = run_script(VPNC_SCRIPT, "disconnect", &active.environment);
    if result.is_err() {
      // DNS that points at a closed listener would take the machine offline.
      remove_services(|tunnel| tunnel == active.tunnel);
    }
    let _ = fs::remove_file(GATEWAY_RECORD);
    drop(active);
    flush_dns_cache();
    result
  }
}

impl Drop for NetworkConfigurator {
  fn drop(&mut self) {
    if let Err(error) = self.disconnect() {
      log::warn!("Could not restore the macOS network configuration: {error}");
    }
  }
}

/// Undo what a killed service left behind. The tunnel interface and its routes
/// die with the process; resolver settings and the gateway route do not.
pub fn recover() {
  let removed = remove_services(|_| true);
  if let Ok(gateway) = fs::read_to_string(GATEWAY_RECORD) {
    if let Ok(gateway) = gateway.trim().parse::<IpAddr>() {
      let _ = route("delete", &gateway.to_string(), None);
    }
    let _ = fs::remove_file(GATEWAY_RECORD);
  }
  if removed > 0 {
    log::info!("Removed DNS settings left by an earlier VPN session");
    flush_dns_cache();
  }
}

fn variable<'a>(environment: &'a [(String, Option<String>)], key: &str) -> &'a str {
  environment
    .iter()
    .find(|(name, _)| name == key)
    .and_then(|(_, value)| value.as_deref())
    .unwrap_or("")
}

fn scutil(commands: &str) -> io::Result<String> {
  let mut child = Command::new("/usr/sbin/scutil")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()?;
  child
    .stdin
    .take()
    .expect("stdin is piped")
    .write_all(format!("{commands}\nquit\n").as_bytes())?;
  Ok(String::from_utf8_lossy(&child.wait_with_output()?.stdout).into_owned())
}

/// Remove resolver services that this program published. Its own marker, not
/// the utun name, says whose they are: other VPNs use utun as well.
fn remove_services(owned: impl Fn(&str) -> bool) -> usize {
  let listed = scutil("list State:/Network/Service/utun[0-9]*/IPv4").unwrap_or_default();
  let mut removed = 0;
  for tunnel in listed
    .lines()
    .filter_map(|line| line.split("/Service/").nth(1)?.strip_suffix("/IPv4"))
  {
    let service = format!("State:/Network/Service/{tunnel}");
    let marked =
      scutil(&format!("show {service}/IPv4")).is_ok_and(|text| !scutil_values(&text, SOURCE_SERVICE).is_empty());
    if marked && owned(tunnel) {
      let _ = scutil(&format!("remove {service}/DNS\nremove {service}/IPv4"));
      removed += 1;
    }
  }
  removed
}

/// Resolvers of the network under the tunnel, read again on every use because
/// the user can switch networks. A manual setting wins over DHCP.
fn system_resolvers(tunnel: &str) -> Vec<IpAddr> {
  let show = |key: String| scutil(&format!("show {key}")).unwrap_or_default();
  let source = scutil_values(&show(format!("State:/Network/Service/{tunnel}/IPv4")), SOURCE_SERVICE)
    .into_iter()
    .next()
    .or_else(|| {
      scutil_values(&show("State:/Network/Global/IPv4".into()), "PrimaryService")
        .into_iter()
        .next()
    });
  let Some(source) = source.filter(|source| source != tunnel) else {
    return Vec::new();
  };
  for scope in ["Setup", "State"] {
    let servers: Vec<IpAddr> = scutil_values(
      &show(format!("{scope}:/Network/Service/{source}/DNS")),
      "ServerAddresses",
    )
    .iter()
    .filter_map(|address| address.parse().ok())
    .filter(|server| !uses_interface(*server, tunnel))
    .collect();
    if !servers.is_empty() {
      return servers;
    }
  }
  Vec::new()
}

fn uses_interface(destination: IpAddr, interface: &str) -> bool {
  let family = if destination.is_ipv4() { "-inet" } else { "-inet6" };
  Command::new("/sbin/route")
    .args(["-n", "get", family, &destination.to_string()])
    .output()
    .is_ok_and(|output| {
      String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.trim() == format!("interface: {interface}"))
    })
}

fn route(action: &str, address: &str, interface: Option<&str>) -> io::Result<()> {
  let family = if address.contains(':') { "-inet6" } else { "-inet" };
  let mut command = Command::new("/sbin/route");
  command.args(["-n", action, family, "-host", address]);
  if let Some(interface) = interface {
    command.args(["-interface", interface]);
  }
  let output = command.output()?;
  if output.status.success() {
    Ok(())
  } else {
    Err(io::Error::other(
      String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    ))
  }
}

struct TunnelRoutes(String);
impl allowroute::engine::RouteCtl for TunnelRoutes {
  fn add(&self, cidr: &str) -> io::Result<()> {
    let address = cidr.split('/').next().unwrap_or_default();
    match route("add", address, Some(&self.0)) {
      Err(error) if error.to_string().contains("File exists") => Ok(()),
      result => result,
    }
  }
  fn del(&self, cidr: &str) {
    let address = cidr.split('/').next().unwrap_or_default();
    if let Err(error) = route("delete", address, Some(&self.0)) {
      log::warn!("Could not remove the tunnel route for {cidr}: {error}");
    }
  }
}

fn flush_dns_cache() {
  for (program, arguments) in [
    ("/usr/bin/dscacheutil", &["-flushcache"][..]),
    ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
  ] {
    let _ = Command::new(program)
      .args(arguments)
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .status();
  }
}

fn run_script(script: &str, reason: &str, environment: &[(String, Option<String>)]) -> io::Result<()> {
  // Only compiled-in content reaches the shell. Gateway values stay in a
  // child-local environment, never interpolated into shell commands.
  let mut command = Command::new("/bin/sh");
  command.args(["-c", script, "vpnc-script"]).env_clear().current_dir("/");
  for (name, value) in environment {
    match value {
      Some(value) => {
        command.env(name, value);
      }
      None => {
        command.env_remove(name);
      }
    }
  }
  command
    .env("reason", reason)
    .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
    .env("HOME", "/var/root")
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  let mut child = command.spawn()?;
  let stdout = child.stdout.take().expect("stdout is piped");
  let stderr = child.stderr.take().expect("stderr is piped");
  let status = thread::scope(|scope| {
    // Drain both pipes while waiting, so either stream can exceed pipe capacity.
    let stdout = scope.spawn(|| log_output(stdout, reason, log::Level::Info));
    let stderr = scope.spawn(|| log_output(stderr, reason, log::Level::Warn));
    let status = child.wait();
    let stdout = stdout
      .join()
      .unwrap_or_else(|_| Err(io::Error::other("VPN script stdout reader panicked")));
    let stderr = stderr
      .join()
      .unwrap_or_else(|_| Err(io::Error::other("VPN script stderr reader panicked")));
    stdout?;
    stderr?;
    status
  })?;
  if status.success() {
    Ok(())
  } else {
    Err(io::Error::other(format!(
      "VPN configuration failed for {reason}: {status}"
    )))
  }
}

fn log_output(output: impl Read, reason: &str, level: log::Level) -> io::Result<()> {
  let mut reader = BufReader::new(output);
  let mut line = Vec::new();
  loop {
    line.clear();
    // Split oversized lines into bounded chunks, including output without a newline.
    if reader.by_ref().take(8192).read_until(b'\n', &mut line)? == 0 {
      return Ok(());
    }
    if line.last() == Some(&b'\n') {
      line.pop();
      if line.last() == Some(&b'\r') {
        line.pop();
      }
    }
    log::log!(level, "vpnc-script [{reason}]: {}", String::from_utf8_lossy(&line));
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::Mutex;

  struct CapturedLogs(Mutex<Vec<(log::Level, String)>>);

  static LOGS: CapturedLogs = CapturedLogs(Mutex::new(Vec::new()));

  impl log::Log for CapturedLogs {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
      true
    }

    fn log(&self, record: &log::Record<'_>) {
      let message = record.args().to_string();
      if message.starts_with("vpnc-script [capture-test]: ") {
        self.0.lock().unwrap().push((record.level(), message));
      }
    }

    fn flush(&self) {}
  }

  #[test]
  fn captures_both_streams_with_levels_and_reason_even_on_failure() {
    log::set_logger(&LOGS).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let error = run_script(
      "printf 'first\\n\\nlast'; printf 'warning\\r\\nfinal' >&2; exit 23",
      "capture-test",
      &[],
    )
    .unwrap_err();
    assert!(error.to_string().contains("23"));
    let mut records = std::mem::take(&mut *LOGS.0.lock().unwrap());
    records.sort();
    let mut expected = vec![
      (log::Level::Info, "vpnc-script [capture-test]: first".to_string()),
      (log::Level::Info, "vpnc-script [capture-test]: ".to_string()),
      (log::Level::Info, "vpnc-script [capture-test]: last".to_string()),
      (log::Level::Warn, "vpnc-script [capture-test]: warning".to_string()),
      (log::Level::Warn, "vpnc-script [capture-test]: final".to_string()),
    ];
    expected.sort();
    assert_eq!(records, expected);

    // Each stream exceeds pipe capacity. Both must be drained before wait returns.
    run_script(
      r#"
      i=0
      while [ "$i" -lt 3000 ]; do
        printf 'stdout-abcdefghijklmnopqrstuvwxyz0123456789\n'
        printf 'stderr-abcdefghijklmnopqrstuvwxyz0123456789\n' >&2
        i=$((i + 1))
      done
      "#,
      "capture-test",
      &[],
    )
    .unwrap();
    let records = std::mem::take(&mut *LOGS.0.lock().unwrap());
    assert_eq!(
      records.iter().filter(|(level, _)| *level == log::Level::Info).count(),
      3000
    );
    assert_eq!(
      records.iter().filter(|(level, _)| *level == log::Level::Warn).count(),
      3000
    );

    log_output(&vec![b'x'; 20000][..], "capture-test", log::Level::Info).unwrap();
    log_output(&[0xff, b'\n'][..], "capture-test", log::Level::Warn).unwrap();
    let records = std::mem::take(&mut *LOGS.0.lock().unwrap());
    let prefix = "vpnc-script [capture-test]: ";
    assert_eq!(records.len(), 4);
    assert_eq!(records[0].1.len() - prefix.len(), 8192);
    assert_eq!(records[1].1.len() - prefix.len(), 8192);
    assert_eq!(records[2].1.len() - prefix.len(), 3616);
    assert_eq!(records[3], (log::Level::Warn, format!("{prefix}\u{fffd}")));
  }

  #[test]
  fn embedded_shell_syntax_is_valid_and_does_not_load_vpnc_hooks() {
    assert!(
      Command::new("/bin/sh")
        .args(["-n", "-c", VPNC_SCRIPT, "vpnc-script"])
        .status()
        .unwrap()
        .success()
    );
    assert!(!VPNC_SCRIPT.contains("/etc/vpnc"));
    assert!(!VPNC_SCRIPT.contains("run_hooks"));
  }

  #[test]
  fn tunnel_self_routes_are_skipped_without_skipping_other_routes() {
    // Exercise the embedded route functions with a recorder instead of changing
    // the host's routing table or running the script's initialization.
    let mut script = String::from(
      "route() { printf '%s\\n' \"$*\"; }\n\
       INTERNAL_IP4_ADDRESS=10.197.121.133\n\
       route_syntax_netmask=-netmask\n\
       route_syntax_del=delete\n",
    );
    for name in ["set_network_route", "del_network_route"] {
      let declaration = format!("\t{name}() {{");
      let start = VPNC_SCRIPT.rfind(&declaration).unwrap();
      let end = start + VPNC_SCRIPT[start..].find("\n\t}").unwrap() + 3;
      script.push_str(&VPNC_SCRIPT[start..end]);
      script.push('\n');
    }
    script.push_str(
      "set_network_route 10.197.121.133 255.255.255.255 32 utun7\n\
       del_network_route 10.197.121.133 255.255.255.255 32 utun7\n\
       set_network_route 10.15.70.11 255.255.255.255 32 utun7\n\
       set_network_route 10.0.0.0 255.0.0.0 8 utun7\n\
       del_network_route 10.15.70.11 255.255.255.255 32 utun7\n\
       set_network_route 10.197.121.133 255.255.255.255 32 utun7 10.197.121.1\n",
    );
    let output = Command::new("/bin/sh").args(["-c", &script]).output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
      String::from_utf8(output.stdout).unwrap(),
      "add -net 10.15.70.11 -netmask 255.255.255.255 10.197.121.133\n\
       add -net 10.0.0.0 -netmask 255.0.0.0 10.197.121.133\n\
       delete -net 10.15.70.11 -netmask 255.255.255.255 10.197.121.133\n\
       add -net 10.197.121.133 -netmask 255.255.255.255 10.197.121.1\n"
    );
  }

  #[test]
  fn runner_passes_configuration_as_data_and_uses_a_trusted_environment() {
    let environment = vec![
      ("TUNDEV".into(), Some("utun3; exit 99".into())),
      ("UNSET_VARIABLE".into(), None),
      ("PATH".into(), Some("/untrusted".into())),
    ];
    run_script(
      r#"
      [ "$0" = vpnc-script ] && [ "$reason" = connect ] &&
      [ "$TUNDEV" = 'utun3; exit 99' ] && [ -z "${UNSET_VARIABLE+x}" ] &&
      [ "$PATH" = /usr/bin:/bin:/usr/sbin:/sbin ] && [ "$HOME" = /var/root ]
    "#,
      "connect",
      &environment,
    )
    .unwrap();
    assert!(run_script("exit 23", "connect", &environment).is_err());
  }
}

#[cfg(test)]
#[path = "macos_dns_tests.rs"]
mod dns_tests;
