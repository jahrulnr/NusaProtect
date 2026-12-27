#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

/// Windows and macOS run the same engine inside the VPN service.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("allowroute: this command is only used on Linux");
    std::process::exit(2);
}
