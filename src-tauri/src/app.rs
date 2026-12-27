use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

// generate_handler! also needs the companion macros of each command.
#[allow(unused_imports)]
use crate::commands::*;
use crate::{
    credential::CredentialSource, service, settings::LaunchSettings, state::AppState, tray,
};

/// Show the window above the others. Wayland compositors and some X11 window
/// managers ignore a plain focus request for a hidden window, so it is raised
/// by being "always on top" for a moment.
pub fn show_main_window(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    #[cfg(target_os = "macos")]
    let _ = app.set_dock_visibility(true);
    let _ = window.unminimize();
    let _ = window.show();
    if cfg!(target_os = "linux") {
        let _ = window.set_always_on_top(true);
        let _ = window.set_focus();
        let _ = window.set_always_on_top(false);
    } else {
        let _ = window.set_focus();
    }
}

pub fn hide_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    #[cfg(target_os = "macos")]
    let _ = app.set_dock_visibility(false);
}

pub fn toggle_main_window(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    if window.is_visible().unwrap_or(false) && window.is_focused().unwrap_or(false) {
        hide_main_window(app);
    } else {
        show_main_window(app);
    }
}

pub fn run(
    source: CredentialSource,
    minimized: bool,
    settings: &LaunchSettings,
) -> anyhow::Result<()> {
    let symbolic = settings.symbolic_tray_icon;
    let state = AppState::new();

    let builder = tauri::Builder::default();
    // Linux and macOS already bring up the running app themselves.
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| {
        show_main_window(app)
    }));

    let app = builder
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            get_environment,
            get_status,
            connect,
            switch_gateway,
            answer_prompt,
            cancel_connect,
            disconnect,
            sign_out,
            clear_dns,
            save_launch_settings,
            open_url,
            hide_window,
            quit,
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // The window knows whether closing means hiding or quitting.
                api.prevent_close();
                let _ = window.emit("close-requested", ());
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Err(error) = tray::create(&handle, symbolic) {
                // Without a tray a hidden window could not be opened again.
                log::warn!("No tray icon: {error}");
                show_main_window(&handle);
            } else if !minimized {
                show_main_window(&handle);
            } else {
                hide_main_window(&handle);
            }
            tauri::async_runtime::spawn(service::run(source, state, handle));
            Ok(())
        })
        .build(tauri::generate_context!())?;

    app.run(|app, event| match event {
        // The app lives in the tray, so it stays when its window is gone.
        RunEvent::ExitRequested {
            api, code: None, ..
        } => api.prevent_exit(),
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_main_window(app),
        _ => {
            let _ = app;
        }
    });
    Ok(())
}
