use std::{env, fs, io, path::PathBuf};

use serde::{Deserialize, Serialize};

/// Settings needed before the window (and its localStorage) exists. The window
/// owns them and saves a copy here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LaunchSettings {
    pub hidpi: bool,
    pub start_minimized: bool,
    pub symbolic_tray_icon: bool,
}

const DIRECTORY: &str = "io.github.jahrulnr.nusaprotect";

fn directory(variable: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Linux: `$XDG_CONFIG_HOME` or `~/.config`. macOS: `~/Library/Application
/// Support`. Windows: `%APPDATA%`.
pub fn config_dir() -> PathBuf {
    let base = if cfg!(windows) {
        directory("APPDATA")
    } else if cfg!(target_os = "macos") {
        directory("HOME").map(|home| home.join("Library/Application Support"))
    } else {
        directory("XDG_CONFIG_HOME").or_else(|| directory("HOME").map(|home| home.join(".config")))
    };
    base.unwrap_or_else(env::temp_dir).join(DIRECTORY)
}

/// Where the app writes its own log where it has no terminal or journal.
#[cfg(any(windows, target_os = "macos"))]
pub fn log_file() -> PathBuf {
    let base = if cfg!(windows) {
        directory("LOCALAPPDATA").map(|data| data.join("NusaProtect"))
    } else {
        directory("HOME").map(|home| home.join("Library/Logs/NusaProtect"))
    };
    base.unwrap_or_else(env::temp_dir).join("npgui.log")
}

impl LaunchSettings {
    fn path() -> PathBuf {
        config_dir().join("launch-settings.json")
    }

    /// A missing or damaged file means the defaults.
    pub fn load() -> Self {
        fs::read_to_string(Self::path())
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_vec_pretty(self)?)
    }
}
