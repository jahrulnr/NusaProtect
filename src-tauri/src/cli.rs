use std::io::Read;

use clap::Parser;
use gpapi::{
    clap::InfoLevelVerbosity,
    service::transport::{MAX_CREDENTIAL_FRAME, SessionCredential},
};
use log::info;

use crate::{credential::CredentialSource, settings::LaunchSettings};

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    compile_time::date_str!(),
    ")"
);

#[derive(Parser)]
#[command(name = "npgui", version = VERSION)]
struct Cli {
    /// npclient launch-gui sends a session credential this way.
    #[arg(long, help = "Read the service credential from stdin")]
    service_credential_on_stdin: bool,

    #[arg(long, help = "Start in the tray")]
    minimized: bool,

    // Sent by npclient when the desktop starts the app at login.
    #[arg(long, hide = true)]
    autostart: bool,

    #[command(flatten)]
    verbose: InfoLevelVerbosity,
}

impl Cli {
    fn credential(&self) -> anyhow::Result<CredentialSource> {
        if self.service_credential_on_stdin {
            return Ok(CredentialSource::Given(
                read_credential(&mut std::io::stdin().lock())?.into(),
            ));
        }
        anyhow::ensure!(
            cfg!(any(windows, target_os = "macos")),
            "Start NusaProtect with: npclient launch-gui"
        );
        Ok(CredentialSource::Service)
    }
}

fn read_credential(input: &mut impl Read) -> anyhow::Result<SessionCredential> {
    let mut header = [0; 2];
    input.read_exact(&mut header)?;
    let length = usize::from(u16::from_be_bytes(header));
    anyhow::ensure!(
        length != 0 && length + header.len() <= MAX_CREDENTIAL_FRAME,
        "Invalid service credential length"
    );
    let mut frame = zeroize::Zeroizing::new(vec![0; header.len() + length]);
    frame[..2].copy_from_slice(&header);
    input.read_exact(&mut frame[2..])?;
    SessionCredential::decode_frame(&frame)
        .map_err(|error| anyhow::anyhow!("Invalid service credential: {error}"))
}

/// Must run before any other thread exists: setting variables is not safe later.
#[cfg(target_os = "linux")]
fn configure_display(hidpi: bool) {
    use std::env::{set_var, var, var_os};

    if var_os("GDK_BACKEND").is_some() {
        return;
    }
    let is = |name: &str, wanted: &str| {
        var(name).is_ok_and(|value| value.to_ascii_lowercase().contains(wanted))
    };
    let kde = is("XDG_CURRENT_DESKTOP", "kde") || var_os("KDE_FULL_SESSION").is_some();
    let wayland = var_os("WAYLAND_DISPLAY").is_some() || is("XDG_SESSION_TYPE", "wayland");
    unsafe {
        if wayland && !kde {
            set_var("GDK_BACKEND", "wayland");
        } else {
            set_var("GDK_BACKEND", "x11");
            set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }
        if hidpi && var_os("GDK_SCALE").is_none() {
            set_var("GDK_SCALE", "2");
            set_var("GDK_DPI_SCALE", "1");
        }
    }
}

/// Sends the standard error stream to a file. That also keeps what a panic and
/// the sign-in window, which is a program of its own, have to say.
#[cfg(any(windows, target_os = "macos"))]
fn errors_to(file: std::fs::File) {
    #[cfg(windows)]
    {
        use std::os::windows::io::IntoRawHandle;
        use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
        // SAFETY: the handle is valid and stays open, because nothing owns it now.
        unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle()) };
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: both descriptors are open.
        unsafe { libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO) };
    }
}

fn init_logger(cli: &Cli) {
    let mut builder = env_logger::builder();
    builder.filter_level(cli.verbose.log_level_filter());
    // A desktop app has no terminal there, so problems need a file to be found in.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let path = crate::settings::log_file();
        let file = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            // One run is enough to explain a problem and cannot fill the disk.
            .and_then(|()| std::fs::File::create(&path));
        if let Ok(file) = file {
            errors_to(file);
        }
    }
    builder.init();
}

pub fn run() {
    let cli = Cli::parse();
    let settings = LaunchSettings::load();
    #[cfg(target_os = "linux")]
    configure_display(settings.hidpi);
    init_logger(&cli);
    info!("npgui started: {VERSION}");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("Failed to build the tokio runtime");
    tauri::async_runtime::set(runtime.handle().clone());
    let _guard = runtime.enter();
    let result = cli.credential().and_then(|source| {
        crate::app::run(source, cli.minimized || settings.start_minimized, &settings)
    });
    if let Err(error) = result {
        log::error!("{error:#}");
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_frames_are_bounded() {
        assert!(read_credential(&mut &[0u8, 0][..]).is_err());
        assert!(read_credential(&mut &[0xff, 0xff, 1, 2][..]).is_err());
        assert!(read_credential(&mut &[0, 4, 1][..]).is_err());
    }

    #[test]
    fn accepts_what_npclient_passes() {
        for mode in ["--minimized", "--autostart", "-v"] {
            assert!(Cli::try_parse_from(["npgui", "--service-credential-on-stdin", mode]).is_ok());
        }
    }
}
