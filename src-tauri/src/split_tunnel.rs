//! Which destinations use the VPN.
//!
//! The Windows and macOS services take the prefixes with the connect request.
//! On Linux OpenConnect runs a vpnc-script and builds its environment itself,
//! so a value set in this process would never reach `allowroute`; a small
//! wrapper script exports it.
use gpapi::service::request::ConnectRequest;
use serde::Deserialize;

const DEFAULT_PREFIX: &str = "10.0.0.0/8";
/// Matches `DEFAULT_ROUTE_TTL` in allowroute.
const DEFAULT_ROUTE_TTL: u32 = 300;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SplitSettings {
    pub vpn_prefixes: Option<String>,
    /// Seconds; 0 keeps routes until disconnect.
    pub dns_route_ttl: Option<u32>,
    pub vpnc_script: Option<String>,
}

impl SplitSettings {
    pub fn validate(&self) -> Result<(), String> {
        self.prefixes().map(drop)
    }

    fn prefixes(&self) -> Result<Vec<String>, String> {
        let text = self.vpn_prefixes.as_deref().unwrap_or("");
        let prefixes: Vec<_> = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(bad) = prefixes.iter().find(|prefix| !is_cidr(prefix)) {
            return Err(format!("\"{bad}\" is not a range like 10.0.0.0/8"));
        }
        Ok(if prefixes.is_empty() {
            vec![DEFAULT_PREFIX.into()]
        } else {
            prefixes
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn apply(&self, request: ConnectRequest) -> Result<ConnectRequest, String> {
        Ok(
            request.with_split_tunnel(Some(gpapi::service::request::SplitTunnelArgs {
                prefixes: self.prefixes()?,
                dns_route_ttl: Some(self.dns_route_ttl.unwrap_or(DEFAULT_ROUTE_TTL).into()),
            })),
        )
    }

    #[cfg(target_os = "linux")]
    pub fn apply(&self, request: ConnectRequest) -> Result<ConnectRequest, String> {
        let script = wrapper::write(
            self.vpnc_script.as_deref(),
            &self.prefixes()?.join(" "),
            self.dns_route_ttl.unwrap_or(DEFAULT_ROUTE_TTL),
        )?;
        Ok(request.with_vpnc_script(script))
    }
}

fn is_cidr(text: &str) -> bool {
    let Some((address, length)) = text.split_once('/') else {
        return false;
    };
    let Ok(length) = length.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(address) => length <= if address.is_ipv4() { 32 } else { 128 },
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
mod wrapper {
    use std::{
        fs, io,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    const STOCK_SCRIPTS: &[&str] = &[
        "/etc/vpnc/vpnc-script",
        "/usr/share/vpnc-scripts/vpnc-script",
        "/usr/sbin/vpnc-script",
        "/usr/local/sbin/vpnc-script",
    ];
    const INSTALLED_SCRIPT: &str = "/usr/libexec/npclient/vpnc-script";

    pub(super) fn write(
        configured: Option<&str>,
        prefixes: &str,
        route_ttl: u32,
    ) -> Result<String, String> {
        let bundled = bundled_script();
        let inner = choose(configured, &bundled.to_string_lossy(), bundled.is_file());
        let path = crate::settings::config_dir().join("vpnc-allowroute.sh");
        write_executable(&path, &body(prefixes, route_ttl, &inner))
            .map_err(|error| format!("Cannot write {}: {error}", path.display()))?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn bundled_script() -> PathBuf {
        // Installed layout: /usr/bin/npgui → /usr/libexec/npclient/vpnc-script
        let beside = std::env::current_exe()
            .and_then(|executable| executable.canonicalize())
            .ok()
            .and_then(|executable| {
                Some(
                    executable
                        .parent()?
                        .parent()?
                        .join("libexec/npclient/vpnc-script"),
                )
            });
        if let Some(script) = beside.filter(|script| script.is_file()) {
            return script;
        }
        #[cfg(debug_assertions)]
        {
            let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../router/packaging/files/usr/libexec/npclient/vpnc-script");
            if source.is_file() {
                return source;
            }
        }
        PathBuf::from(INSTALLED_SCRIPT)
    }

    /// A distribution's stock script would install a default route, so it is
    /// replaced by the bundled one. A script of the user's own is kept.
    pub(super) fn choose(configured: Option<&str>, bundled: &str, bundled_exists: bool) -> String {
        match configured.map(str::trim).filter(|path| !path.is_empty()) {
            Some(path) if bundled_exists && STOCK_SCRIPTS.contains(&path) => bundled.into(),
            Some(path) => path.into(),
            None if bundled_exists => bundled.into(),
            None => STOCK_SCRIPTS[0].into(),
        }
    }

    pub(super) fn body(prefixes: &str, route_ttl: u32, inner: &str) -> String {
        format!(
            "#!/bin/sh\nexport NP_VPN_PREFIXES={}\nexport NP_DNS_ROUTE_TTL={route_ttl}\nexec {} \"$@\"\n",
            quote(prefixes),
            quote(inner),
        )
    }

    fn write_executable(path: &Path, body: &str) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    }

    fn quote(text: &str) -> String {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes(text: &str) -> Result<Vec<String>, String> {
        SplitSettings {
            vpn_prefixes: Some(text.into()),
            ..Default::default()
        }
        .prefixes()
    }

    #[test]
    fn empty_prefixes_use_the_default() {
        assert_eq!(prefixes("  ").unwrap(), ["10.0.0.0/8"]);
        assert_eq!(SplitSettings::default().prefixes().unwrap(), ["10.0.0.0/8"]);
    }

    #[test]
    fn reads_a_list_and_rejects_anything_else() {
        assert_eq!(
            prefixes("10.0.0.0/8, 192.168.9.0/24").unwrap(),
            ["10.0.0.0/8", "192.168.9.0/24"]
        );
        assert!(prefixes("10.0.0.0/8;touch /tmp/x").is_err());
        assert!(prefixes("10.0.0.0/33").is_err());
        assert!(prefixes("fd00::/8").is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_stock_script_is_replaced() {
        let bundled = "/opt/fork/vpnc-script";
        assert_eq!(
            wrapper::choose(Some("/etc/vpnc/vpnc-script"), bundled, true),
            bundled
        );
        assert_eq!(wrapper::choose(None, bundled, true), bundled);
        assert_eq!(
            wrapper::choose(Some("/opt/mine/vpnc-script"), bundled, true),
            "/opt/mine/vpnc-script"
        );
        assert_eq!(
            wrapper::choose(None, bundled, false),
            "/etc/vpnc/vpnc-script"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wrapper_exports_the_settings_and_runs_the_script() {
        assert_eq!(
            wrapper::body("10.0.0.0/8", 300, "/opt/it's/vpnc-script"),
            "#!/bin/sh\nexport NP_VPN_PREFIXES='10.0.0.0/8'\nexport NP_DNS_ROUTE_TTL=300\nexec '/opt/it'\\''s/vpnc-script' \"$@\"\n"
        );
    }
}
