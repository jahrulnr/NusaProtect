//! One connection attempt: portal, sign-in, gateway, then hand over to the
//! service. Questions for the user are asked where they come up.
use gpapi::{
    credential::{AuthCookieCredential, Credential, PasswordCredential},
    gateway::{Gateway, GatewayLogin, GatewayLoginClient},
    gp_params::GpParams,
    hip::HipSource,
    os_profile::{ClientOs, HostIdentity, OsProfile},
    portal::{PortalConfig, Prelogin, PreloginOptions, discovery::discover, prelogin},
    process::auth_launcher::SamlAuthLauncher,
    service::{
        request::{ConnectRequest, DisconnectRequest, WsRequest},
        vpn_state::{ConnectInfo, VpnState},
    },
    session::{
        GatewayAuthentication,
        desktop::{AuthenticatedGateway, ConnectionPlan},
    },
};
use log::info;
use serde::Deserialize;
use std::{path::PathBuf, time::Duration};
use zeroize::Zeroizing;

use crate::{
    error::{ApiError, ApiResult, ErrorKind},
    split_tunnel::SplitSettings,
    state::{Answer, AppState, Attempt, Prompt, Step},
};

/// The connection settings, as the window keeps them. Empty text means
/// "not set".
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectOptions {
    pub reuse_session: bool,
    pub external_browser: bool,
    pub hidpi: bool,
    pub certificate: Option<String>,
    pub client_key: Option<String>,
    pub key_password: Option<String>,
    pub client_os: Option<String>,
    pub os_version: Option<String>,
    pub client_version: Option<String>,
    pub user_agent: Option<String>,
    #[serde(flatten)]
    pub split: SplitSettings,
    pub disable_ipv6: bool,
    pub no_dtls: bool,
    pub reconnect_timeout: Option<u32>,
    pub mtu: Option<u32>,
    pub hip_report: bool,
    pub hip_script: Option<String>,
}

fn set(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

impl ConnectOptions {
    fn client_os(&self) -> ClientOs {
        match set(&self.client_os) {
            Some("windows") => ClientOs::Windows,
            Some("macos") => ClientOs::Mac,
            Some("linux") => ClientOs::Linux,
            _ if cfg!(windows) => ClientOs::Windows,
            _ if cfg!(target_os = "macos") => ClientOs::Mac,
            _ => ClientOs::Linux,
        }
    }

    /// `identity` comes from the service, which can read more than this user can.
    async fn os_profile(&self, identity: Option<HostIdentity>) -> ApiResult<OsProfile> {
        let mut builder = OsProfile::builder(self.client_os());
        if let Some(identity) = identity {
            builder = builder.host_identity(identity);
        }
        if let Some(version) = set(&self.os_version) {
            builder = builder.os_version(version);
        }
        if let Some(agent) = set(&self.user_agent) {
            builder = builder.user_agent(agent);
        }
        if let Some(version) = set(&self.client_version) {
            builder = builder.client_version(version);
        }
        tokio::task::spawn_blocking(move || {
            gpapi::os_profile::desktop::collect_profile(builder, None)
        })
        .await
        .map_err(|error| ApiError::new(ErrorKind::Other, error.to_string()))
    }

    fn params(&self, profile: OsProfile) -> GpParams {
        let mut builder = GpParams::builder(profile);
        builder
            .certificate(set(&self.certificate).map(str::to_owned))
            .sslkey(set(&self.client_key).map(str::to_owned))
            .key_password(
                self.key_password
                    .clone()
                    .filter(|password| !password.is_empty()),
            );
        builder.build()
    }

    fn hip_source(&self) -> HipSource {
        match set(&self.hip_script) {
            _ if !self.hip_report => HipSource::Disabled,
            // The Windows and macOS services run no scripts that a user can edit.
            Some(path) if cfg!(target_os = "linux") => HipSource::UserScript { path: path.into() },
            _ => HipSource::Generated,
        }
    }
}

/// Kept after a successful sign-in, so switching gateways and connecting again
/// ask for nothing. Never holds the password.
#[derive(Clone)]
pub struct CachedAuth {
    portal: String,
    region: String,
    credential: AuthCookieCredential,
    options: ConnectOptions,
}

/// Everything that stays the same during one attempt.
struct Flow<'a> {
    state: &'a AppState,
    attempt: &'a Attempt,
    options: ConnectOptions,
    params: GpParams,
    clean: bool,
}

struct SignedIn {
    config: PortalConfig,
    cookie: AuthCookieCredential,
    password: Option<PasswordCredential>,
}

pub async fn connect(
    state: &AppState,
    attempt: &Attempt,
    portal: &str,
    gateway: Option<&str>,
    options: ConnectOptions,
) -> ApiResult<()> {
    // Without the service a sign-in would be wasted.
    state.client()?;
    // Bad settings are cheaper to report before the user signs in.
    options
        .split
        .validate()
        .map_err(|error| ApiError::new(ErrorKind::Settings, error))?;

    let clean = state.take_clean() || !options.reuse_session;
    if !clean {
        if let Some(cached) = state
            .cached_auth()
            .filter(|cached| cached.portal.eq_ignore_ascii_case(portal))
        {
            match reconnect(state, attempt, cached, gateway, options.clone()).await {
                // Only a refused session is worth a new sign-in. Without a network
                // that would fail as well, and say less about why.
                Err(error) if error.kind == ErrorKind::SignIn => {
                    info!("The saved session was not accepted ({error}); signing in again");
                    state.cache_auth(None);
                }
                result => return result,
            }
        }
    }

    let flow = Flow::new(state, attempt, options, clean).await?;
    attempt.step(Step::Contacting);
    let options =
        PreloginOptions::default().external_browser_requested(flow.options.external_browser);
    let prelogin = flow
        .cancellable(prelogin(portal, &flow.params, options))
        .await
        .map_err(|error| error.or(ErrorKind::Portal))?;
    let signed_in = flow.sign_in(portal, &prelogin).await?;
    let request = flow
        .finish(portal, prelogin.region(), signed_in, gateway)
        .await?;
    start(state, attempt, request).await
}

/// Change gateway without signing in. The new gateway has to accept the
/// session before the current tunnel is taken down.
pub async fn switch_gateway(state: &AppState, attempt: &Attempt, gateway: &str) -> ApiResult<()> {
    let cached = state
        .cached_auth()
        .ok_or_else(|| ApiError::new(ErrorKind::SignIn, "No saved session"))?;
    let options = cached.options.clone();
    let request = authenticate_cached(state, attempt, cached, Some(gateway), options).await?;

    info!("Switching gateway: disconnecting the current tunnel");
    let mut changes = state.vpn_changes();
    state
        .client()?
        .request(WsRequest::Disconnect(DisconnectRequest))
        .await?;
    let down = async {
        // A closed or lagging channel means the state is unknown; ask the service then.
        while let Ok(VpnState::Connected(_) | VpnState::Connecting(_) | VpnState::Disconnecting) =
            changes.recv().await
        {}
    };
    if tokio::time::timeout(Duration::from_secs(15), down)
        .await
        .is_err()
    {
        log::warn!("The service did not report the old tunnel as closed");
    }
    start(state, attempt, request).await
}

async fn reconnect(
    state: &AppState,
    attempt: &Attempt,
    cached: CachedAuth,
    gateway: Option<&str>,
    options: ConnectOptions,
) -> ApiResult<()> {
    info!("Using the saved portal session");
    let request = authenticate_cached(state, attempt, cached, gateway, options).await?;
    start(state, attempt, request).await
}

async fn authenticate_cached(
    state: &AppState,
    attempt: &Attempt,
    cached: CachedAuth,
    gateway: Option<&str>,
    options: ConnectOptions,
) -> ApiResult<ConnectRequest> {
    let flow = Flow::new(state, attempt, options, false).await?;
    attempt.step(Step::Contacting);
    let credential = Credential::from(&cached.credential);
    let config = discover(&cached.portal, &credential, &flow.params, &attempt.token)
        .await
        .map_err(|error| flow.failed(error, ErrorKind::SignIn))?;
    let cookie = config.auth_cookie().clone();
    let signed_in = SignedIn {
        config,
        cookie,
        password: None,
    };
    flow.finish(&cached.portal, &cached.region, signed_in, gateway)
        .await
}

async fn start(state: &AppState, attempt: &Attempt, request: ConnectRequest) -> ApiResult<()> {
    attempt.check()?;
    attempt.step(Step::Starting);
    let mut changes = state.vpn_changes();
    state
        .client()?
        .request(WsRequest::Connect(Box::new(request)))
        .await?;
    // Hold on until the service reports the attempt as its own. Otherwise the
    // window would show "not connected" for a moment in between.
    let _ = tokio::time::timeout(Duration::from_secs(5), changes.recv()).await;
    Ok(())
}

impl<'a> Flow<'a> {
    async fn new(
        state: &'a AppState,
        attempt: &'a Attempt,
        options: ConnectOptions,
        clean: bool,
    ) -> ApiResult<Self> {
        let identity = state.env().map(|env| env.host_info.host_identity);
        let params = options.params(options.os_profile(identity).await?);
        Ok(Self {
            state,
            attempt,
            options,
            params,
            clean,
        })
    }

    /// For calls that take no cancellation token of their own.
    async fn cancellable<T>(&self, work: impl Future<Output = anyhow::Result<T>>) -> ApiResult<T> {
        tokio::select! {
          biased;
          _ = self.attempt.token.cancelled() => Err(ApiError::cancelled()),
          result = work => result.map_err(ApiError::from),
        }
    }

    /// Several libraries report a cancellation as a plain message.
    fn failed(&self, error: anyhow::Error, step: ErrorKind) -> ApiError {
        if self.attempt.token.is_cancelled() {
            ApiError::cancelled()
        } else {
            ApiError::from(error).or(step)
        }
    }

    async fn sign_in(&self, portal: &str, prelogin: &Prelogin) -> ApiResult<SignedIn> {
        let mut rejected = None;
        loop {
            let (credential, password) = match prelogin {
                Prelogin::Saml(saml) => (
                    self.browser(portal, saml.saml_request(), false).await?,
                    None,
                ),
                Prelogin::Standard(_) => {
                    let password = self.ask_password(portal, prelogin, rejected.take()).await?;
                    (Credential::Password(clone(&password)), Some(password))
                }
            };
            self.attempt.step(Step::SignIn);
            let error = match discover(portal, &credential, &self.params, &self.attempt.token).await
            {
                Ok(config) => {
                    let mut cookie = config.auth_cookie().clone();
                    if let Some(password) = &password {
                        // Portals that issue no cookie expect the password again.
                        cookie = cookie.with_password(password.password());
                    }
                    return Ok(SignedIn {
                        config,
                        cookie,
                        password,
                    });
                }
                Err(error) => self.failed(error, ErrorKind::SignIn),
            };
            if password.is_none() || error.is_not_about_credentials() {
                return Err(error);
            }
            rejected = Some(error.detail);
        }
    }

    async fn finish(
        &self,
        portal: &str,
        region: &str,
        signed_in: SignedIn,
        preferred: Option<&str>,
    ) -> ApiResult<ConnectRequest> {
        let SignedIn {
            mut config,
            cookie,
            password,
        } = signed_in;
        config.sort_gateways(region);
        let gateway = self.pick_gateway(&config, preferred).await?;
        self.attempt.step(Step::Gateway);
        info!("Signing in to gateway {}", gateway.name());

        let credential = Credential::from(&cookie);
        let authentication = match self.gateway_login(&gateway, &credential, false).await {
            Ok(authentication) => authentication,
            Err(error) if error.kind != ErrorKind::SignIn => return Err(error),
            Err(error) => {
                info!("The gateway did not accept the portal session ({error}); signing in there");
                self.gateway_sign_in(&gateway, password).await?
            }
        };

        // The password must not outlive this attempt.
        let cookie = config.auth_cookie().clone();
        self.state
            .cache_auth(cookie.can_authenticate_gateway().then(|| CachedAuth {
                portal: portal.to_owned(),
                region: region.to_owned(),
                credential: cookie,
                options: self.options.clone(),
            }));
        self.request(portal, &config, gateway, authentication)
    }

    async fn pick_gateway(
        &self,
        config: &PortalConfig,
        preferred: Option<&str>,
    ) -> ApiResult<Gateway> {
        let gateways = config.gateways();
        let first = *gateways
            .first()
            .ok_or_else(|| ApiError::new(ErrorKind::Portal, "The portal listed no gateways"))?;
        if let Some(gateway) = preferred.and_then(|name| config.find_gateway(name)) {
            return Ok(gateway.clone());
        }
        if gateways.len() == 1 {
            return Ok(first.clone());
        }
        let prompt = Prompt::Gateway {
            gateways: gateways.iter().map(|gateway| (*gateway).clone()).collect(),
        };
        match self.attempt.ask(prompt).await? {
            Answer::Gateway { name: None } => Ok(first.clone()),
            Answer::Gateway { name: Some(name) } => {
                config.find_gateway(&name).cloned().ok_or_else(|| {
                    ApiError::new(ErrorKind::Portal, format!("Gateway not found: {name}"))
                })
            }
            _ => Err(ApiError::cancelled()),
        }
    }

    async fn gateway_login(
        &self,
        gateway: &Gateway,
        credential: &Credential,
        as_gateway: bool,
    ) -> ApiResult<GatewayAuthentication> {
        let mut params = self.params.clone();
        params.set_is_gateway(as_gateway);
        let mut client = GatewayLoginClient::new(gateway.server(), params)?;
        let mut asked = false;
        loop {
            let login = client
                .login(credential, None, &self.attempt.token)
                .await
                .map_err(|error| self.failed(error, ErrorKind::SignIn))?;
            match login {
                GatewayLogin::Authenticated(authentication) => return Ok(authentication),
                GatewayLogin::Mfa(message, input) => {
                    let prompt = Prompt::Code {
                        message,
                        rejected: asked,
                    };
                    let Answer::Code { code } = self.attempt.ask(prompt).await? else {
                        return Err(ApiError::cancelled());
                    };
                    asked = true;
                    self.attempt.step(Step::Gateway);
                    client.respond_mfa(&input, code.trim());
                }
            }
        }
    }

    /// Some gateways run their own sign-in, whatever the portal accepted.
    async fn gateway_sign_in(
        &self,
        gateway: &Gateway,
        mut password: Option<PasswordCredential>,
    ) -> ApiResult<GatewayAuthentication> {
        let mut params = self.params.clone();
        params.set_is_gateway(true);
        let options =
            PreloginOptions::default().external_browser_requested(self.options.external_browser);
        let prelogin = self
            .cancellable(prelogin(gateway.server(), &params, options))
            .await
            .map_err(|error| error.or(ErrorKind::Portal))?;
        if let Prelogin::Saml(saml) = &prelogin {
            let credential = self
                .browser(gateway.server(), saml.saml_request(), true)
                .await?;
            self.attempt.step(Step::Gateway);
            return self.gateway_login(gateway, &credential, true).await;
        }
        let mut rejected = None;
        loop {
            // The portal password usually works here too; ask only if it does not.
            let password = match password.take() {
                Some(password) => password,
                None => {
                    self.ask_password(gateway.name(), &prelogin, rejected.take())
                        .await?
                }
            };
            self.attempt.step(Step::Gateway);
            match self
                .gateway_login(gateway, &Credential::Password(password), true)
                .await
            {
                Err(error) if error.kind == ErrorKind::SignIn => rejected = Some(error.detail),
                result => return result,
            }
        }
    }

    async fn ask_password(
        &self,
        server: &str,
        prelogin: &Prelogin,
        rejected: Option<String>,
    ) -> ApiResult<PasswordCredential> {
        let Prelogin::Standard(form) = prelogin else {
            return Err(ApiError::new(
                ErrorKind::SignIn,
                "The server expects a browser sign-in",
            ));
        };
        let prompt = Prompt::Password {
            server: server.to_owned(),
            message: form.auth_message().to_owned(),
            username_label: form.label_username().to_owned(),
            password_label: form.label_password().to_owned(),
            rejected,
        };
        match self.attempt.ask(prompt).await? {
            Answer::Password { username, password } => {
                let password = Zeroizing::new(password);
                Ok(PasswordCredential::new(username.trim(), &password))
            }
            _ => Err(ApiError::cancelled()),
        }
    }

    async fn browser(
        &self,
        server: &str,
        saml_request: &str,
        as_gateway: bool,
    ) -> ApiResult<Credential> {
        self.attempt.step(Step::Browser);
        // The authenticator that was installed with this app matches it.
        let bundled = common::binary_paths::gpauth();
        let executable = if bundled.is_file() {
            bundled
        } else {
            PathBuf::from(
                self.state
                    .env()
                    .map(|env| env.auth_executable)
                    .unwrap_or_default(),
            )
        };
        let executable = executable.to_string_lossy();
        let browser = self
            .options
            .external_browser
            .then(browser_wrapper)
            .flatten();
        let browser = browser.as_ref().map(|path| path.to_string_lossy());
        let key_password = self
            .options
            .key_password
            .as_deref()
            .filter(|password| !password.is_empty());
        SamlAuthLauncher::new(server)
            .auth_executable(Some(&executable))
            .gateway(as_gateway)
            .saml_request(saml_request)
            .window_title("NusaProtect sign-in")
            .os_profile(self.params.os_profile())
            .certificate(set(&self.options.certificate))
            .sslkey(set(&self.options.client_key))
            .key_password(key_password)
            .hidpi(self.options.hidpi)
            .clean(self.clean)
            .browser(browser.as_deref())
            .default_browser(self.options.external_browser && browser.is_none())
            .cancellation(&self.attempt.token)
            .launch()
            .await
            .map_err(|error| self.failed(error, ErrorKind::SignIn))
    }

    fn request(
        &self,
        portal: &str,
        config: &PortalConfig,
        gateway: Gateway,
        authentication: GatewayAuthentication,
    ) -> ApiResult<ConnectRequest> {
        let options = &self.options;
        let settings = |error: String| ApiError::new(ErrorKind::Settings, error);
        let plan = ConnectionPlan::new(
            vec![AuthenticatedGateway {
                gateway: gateway.clone(),
                authentication,
                binding: None,
            }],
            vec![],
            config.internal_session_policy().unwrap_or_default(),
        )?;
        let gateways = config.gateways().into_iter().cloned().collect();
        let request =
            ConnectRequest::new(ConnectInfo::new(portal.to_owned(), gateway, gateways), plan)
                .with_os_profile(self.params.os_profile())
                .with_disable_ipv6(options.disable_ipv6)
                .with_no_dtls(options.no_dtls)
                .with_reconnect_timeout(
                    options
                        .reconnect_timeout
                        .filter(|seconds| *seconds > 0)
                        .unwrap_or(300),
                )
                .with_mtu(options.mtu.unwrap_or(0))
                .with_hip_source(options.hip_source())
                .with_allow_extend_session(config.allow_extend_session().unwrap_or(false));
        let request = options.split.apply(request).map_err(settings)?;
        self.with_identity(request).map_err(settings)
    }

    /// The Linux service reads the certificate files itself. The others take the
    /// contents, so a user cannot make them open a file they may not read.
    fn with_identity(&self, request: ConnectRequest) -> Result<ConnectRequest, String> {
        let certificate = set(&self.options.certificate);
        let key = set(&self.options.client_key);
        if certificate.is_none() {
            return Ok(request);
        }
        let request = request.with_key_password(
            self.options
                .key_password
                .clone()
                .filter(|password| !password.is_empty()),
        );
        if cfg!(target_os = "linux") {
            return Ok(request
                .with_certificate(certificate.map(str::to_owned))
                .with_sslkey(key.map(str::to_owned)));
        }
        let read = |path: Option<&str>| {
            path.map(|path| {
                std::fs::read(path).map_err(|error| format!("Cannot read {path}: {error}"))
            })
            .transpose()
        };
        Ok(request
            .with_certificate_data(read(certificate)?)
            .with_sslkey_data(read(key)?))
    }
}

fn clone(password: &PasswordCredential) -> PasswordCredential {
    PasswordCredential::new(password.username(), password.password())
}

/// On Linux a wrapper opens the sign-in in its own browser profile, so the VPN
/// account does not mix with the user's everyday one.
fn browser_wrapper() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let home =
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/bin/gp-auth-browser"));
    home.into_iter()
        .chain([PathBuf::from("/usr/libexec/npclient/gp-auth-browser")])
        .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_accept_what_the_window_sends() {
        let options: ConnectOptions = serde_json::from_value(serde_json::json!({
          "reuseSession": true,
          "clientOs": "windows",
          "osVersion": "  ",
          "vpnPrefixes": "10.0.0.0/8 192.168.9.0/24",
          "dnsRouteTtl": 60,
          "hipReport": true,
          "mtu": null
        }))
        .unwrap();
        assert!(options.reuse_session && !options.external_browser);
        assert_eq!(options.client_os(), ClientOs::Windows);
        assert_eq!(set(&options.os_version), None);
        assert!(matches!(options.hip_source(), HipSource::Generated));
        assert!(options.split.validate().is_ok());
    }

    #[test]
    fn hip_script_is_only_used_on_linux() {
        let options = ConnectOptions {
            hip_report: true,
            hip_script: Some("/opt/hip.sh".into()),
            ..Default::default()
        };
        assert_eq!(
            matches!(options.hip_source(), HipSource::UserScript { .. }),
            cfg!(target_os = "linux")
        );
    }
}
