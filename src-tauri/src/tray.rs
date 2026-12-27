//! The tray icon: state at a glance, and connect without the window.
use std::{sync::Mutex, time::Duration};

use gpapi::service::{
    request::{DisconnectRequest, WsRequest},
    vpn_state::VpnState,
};
use log::warn;
use tauri::{
    AppHandle, Emitter, Manager,
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

use crate::{
    app::{show_main_window, toggle_main_window},
    state::AppState,
};

const ID: &str = "main-tray";
/// Desktops disagree on what a click sends: KDE one Activate, many GNOME
/// setups two for a double click, Windows a DoubleClick. Events within this
/// window count as one gesture.
const CLICK_WINDOW: Duration = Duration::from_millis(400);

struct TrayItems {
    status: MenuItem<tauri::Wry>,
    toggle: MenuItem<tauri::Wry>,
}

#[derive(Default)]
struct Clicks {
    burst: u8,
    generation: u64,
}

pub fn create(app: &AppHandle, symbolic: bool) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "Starting…", false, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Connect", true, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Open NusaProtect", true, None::<&str>)?;
    let settings = MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let line = || PredefinedMenuItem::separator(app);
    let menu = Menu::with_items(
        app,
        &[
            &status,
            &toggle,
            &line()?,
            &open,
            &settings,
            &line()?,
            &quit,
        ],
    )?;
    app.manage(TrayItems { status, toggle });

    let clicks = Mutex::new(Clicks::default());
    let clicks = std::sync::Arc::new(clicks);
    let mut tray = TrayIconBuilder::with_id(ID)
        .tooltip("NusaProtect")
        .menu(&menu)
        // macOS opens the menu on a click; that is what every menu bar icon does.
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle" => toggle_vpn(app),
            "open" => show_main_window(app),
            "settings" => {
                show_main_window(app);
                let _ = app.emit("open-settings", ());
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(move |tray, event| {
            let activates = matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left | MouseButton::Middle,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if !activates || cfg!(target_os = "macos") {
                return;
            }
            let generation = {
                let mut clicks = clicks.lock().unwrap_or_else(|error| error.into_inner());
                clicks.burst = clicks.burst.saturating_add(1);
                clicks.generation += 1;
                clicks.generation
            };
            let (app, clicks) = (tray.app_handle().clone(), clicks.clone());
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(CLICK_WINDOW).await;
                let burst = {
                    let mut clicks = clicks.lock().unwrap_or_else(|error| error.into_inner());
                    if clicks.generation != generation {
                        return;
                    }
                    std::mem::take(&mut clicks.burst)
                };
                if burst > 1 {
                    show_main_window(&app);
                } else {
                    toggle_main_window(&app);
                }
            });
        });
    if let Some(icon) = icon(app, symbolic) {
        tray = tray.icon(icon);
    }
    tray.build(app)?;
    Ok(())
}

pub fn set_symbolic(app: &AppHandle, symbolic: bool) {
    if let Some(tray) = app.tray_by_id(ID) {
        let _ = tray.set_icon(icon(app, symbolic));
    }
}

fn icon(app: &AppHandle, symbolic: bool) -> Option<Image<'static>> {
    let icon = app.default_window_icon()?;
    let mut rgba = icon.rgba().to_vec();
    if symbolic {
        for pixel in rgba.as_chunks_mut::<4>().0 {
            let luma = 0.299 * f32::from(pixel[0])
                + 0.587 * f32::from(pixel[1])
                + 0.114 * f32::from(pixel[2]);
            pixel[..3].fill(luma as u8);
        }
    }
    Some(Image::new_owned(rgba, icon.width(), icon.height()))
}

fn toggle_vpn(app: &AppHandle) {
    let state = app.state::<AppState>().inner().clone();
    let running = matches!(
        state.status().vpn,
        Some(VpnState::Connected(_) | VpnState::Connecting(_))
    );
    if !running {
        // The window holds the settings, so it starts the attempt.
        let _ = app.emit("connect-requested", ());
        return;
    }
    tauri::async_runtime::spawn(async move {
        let result = match state.client() {
            Ok(client) => {
                client
                    .request(WsRequest::Disconnect(DisconnectRequest))
                    .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            warn!("Could not disconnect from the tray: {error}");
        }
    });
}

pub fn update(app: &AppHandle, state: &VpnState) {
    let (text, action) = match state {
        VpnState::Connected(info) => (
            format!("Connected to {}", info.info().gateway().name()),
            Some("Disconnect"),
        ),
        VpnState::Connecting(_) => ("Connecting…".into(), Some("Cancel")),
        VpnState::ReconnectRequired(_) => ("Sign in again to reconnect".into(), Some("Connect")),
        VpnState::Disconnecting => ("Disconnecting…".into(), None),
        VpnState::UnexpectedDisconnect { .. } | VpnState::Failed(_) => {
            ("Connection lost".into(), Some("Connect"))
        }
        VpnState::Disconnected => ("Not connected".into(), Some("Connect")),
    };
    apply(app, &text, action);
}

pub fn service_lost(app: &AppHandle) {
    apply(app, "Service not running", None);
}

fn apply(app: &AppHandle, text: &str, action: Option<&str>) {
    if let Some(items) = app.try_state::<TrayItems>() {
        let _ = items.status.set_text(text);
        let _ = items.toggle.set_enabled(action.is_some());
        if let Some(action) = action {
            let _ = items.toggle.set_text(action);
        }
    }
    if let Some(tray) = app.tray_by_id(ID) {
        let _ = tray.set_tooltip(Some(format!("NusaProtect: {text}")));
    }
}
