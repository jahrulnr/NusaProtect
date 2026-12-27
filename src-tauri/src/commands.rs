use gpapi::{
    os_profile::{ClientOs, HostIdentity, OsProfile, desktop},
    service::{
        request::{DisconnectRequest, WsRequest},
        vpn_state::VpnState,
    },
};
use log::info;
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{
    connect::{self, ConnectOptions},
    error::{ApiError, ApiResult, ErrorKind},
    settings::LaunchSettings,
    state::{Answer, AppState, Status},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OsDefaults {
    os_version: String,
    client_version: String,
    user_agent: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    platform: &'static str,
    arch: &'static str,
    /// What a portal is told when Settings says nothing else.
    linux: OsDefaults,
    windows: OsDefaults,
    macos: OsDefaults,
}

fn os_defaults(client_os: ClientOs, identity: &HostIdentity) -> OsDefaults {
    let profile = desktop::collect_profile(
        OsProfile::builder(client_os).host_identity(identity.clone()),
        None,
    );
    OsDefaults {
        os_version: profile.os_version().to_owned(),
        client_version: profile.client_version().to_owned(),
        user_agent: profile.user_agent().to_owned(),
    }
}

#[tauri::command]
pub async fn get_environment() -> ApiResult<Environment> {
    // Reads the computer's name and version, which can take a moment.
    tokio::task::spawn_blocking(|| {
        let identity = desktop::collect_identity();
        Environment {
            platform: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            linux: os_defaults(ClientOs::Linux, &identity),
            windows: os_defaults(ClientOs::Windows, &identity),
            macos: os_defaults(ClientOs::Mac, &identity),
        }
    })
    .await
    .map_err(|error| ApiError::new(ErrorKind::Other, error.to_string()))
}

#[tauri::command]
pub fn get_status(state: State<'_, AppState>) -> Status {
    state.status()
}

/// Returns once the service has taken over, or with the reason it did not get
/// that far. Questions in between arrive as a prompt in the status.
#[tauri::command]
pub async fn connect(
    portal: String,
    gateway: Option<String>,
    options: ConnectOptions,
    app: AppHandle,
    state: State<'_, AppState>,
) -> ApiResult<()> {
    let portal = portal.trim();
    if portal.is_empty() {
        return Err(ApiError::new(ErrorKind::Settings, "No portal address"));
    }
    let attempt = state.begin_attempt(&app)?;
    let gateway = gateway.as_deref().filter(|name| !name.is_empty());
    let result = connect::connect(&state, &attempt, portal, gateway, options).await;
    if let Err(error) = &result {
        info!("Connection attempt ended: {error}");
    }
    result
}

#[tauri::command]
pub async fn switch_gateway(
    gateway: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> ApiResult<()> {
    let attempt = state.begin_attempt(&app)?;
    connect::switch_gateway(&state, &attempt, &gateway).await
}

#[tauri::command]
pub fn answer_prompt(id: u64, answer: Answer, state: State<'_, AppState>) -> bool {
    state.answer(id, answer)
}

/// Stop at whatever stage the attempt is, also when the service already has it.
#[tauri::command]
pub async fn cancel_connect(state: State<'_, AppState>) -> ApiResult<()> {
    state.cancel_attempt();
    if matches!(state.status().vpn, Some(VpnState::Connecting(_))) {
        return disconnect(state).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> ApiResult<()> {
    state
        .client()?
        .request(WsRequest::Disconnect(DisconnectRequest))
        .await
}

/// Drop the tunnel and forget the session, so the next connect asks for a full
/// sign-in. `disconnect` keeps the session.
#[tauri::command]
pub async fn sign_out(app: AppHandle, state: State<'_, AppState>) -> ApiResult<()> {
    state.cancel_attempt();
    state.sign_out();
    state.update(&app, |_| {});
    match state.client() {
        // The session is gone from this computer either way.
        Ok(client) => {
            client
                .request(WsRequest::Disconnect(DisconnectRequest))
                .await
        }
        Err(_) => Ok(()),
    }
}

/// Forget which names were routed through the VPN. Helps when a public site is
/// stuck behind it after one wrong DNS answer.
#[tauri::command]
pub async fn clear_dns(state: State<'_, AppState>) -> ApiResult<()> {
    state.client()?.request(WsRequest::ClearDns).await
}

#[tauri::command]
pub fn save_launch_settings(settings: LaunchSettings, app: AppHandle) -> ApiResult<()> {
    let before = LaunchSettings::load();
    if before.symbolic_tray_icon != settings.symbolic_tray_icon {
        crate::tray::set_symbolic(&app, settings.symbolic_tray_icon);
    }
    if before == settings {
        return Ok(());
    }
    settings
        .save()
        .map_err(|error| ApiError::new(ErrorKind::Other, error.to_string()))
}

#[tauri::command]
pub async fn open_url(url: String) -> ApiResult<()> {
    if !(url.starts_with("https://") || url.starts_with("mailto:")) {
        return Err(ApiError::new(ErrorKind::Other, "Unsupported link"));
    }
    #[cfg(target_os = "linux")]
    let mut command = std::process::Command::new("xdg-open");
    #[cfg(target_os = "macos")]
    let mut command = std::process::Command::new("/usr/bin/open");
    // `cmd /c start` would mangle links with "&".
    #[cfg(windows)]
    let mut command = {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    command
        .arg(&url)
        .status()
        .map(drop)
        .map_err(|error| ApiError::new(ErrorKind::Other, error.to_string()))
}

#[tauri::command]
pub fn hide_window(app: AppHandle) {
    crate::app::hide_main_window(&app);
}

#[tauri::command]
pub fn quit(app: AppHandle) {
    app.exit(0);
}
