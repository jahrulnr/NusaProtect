fn main() {
    // Room for the installer to add the folder of the packaged libraries.
    #[cfg(target_os = "macos")]
    println!("cargo:rustc-link-arg=-Wl,-headerpad_max_install_names");
    tauri_build::build()
}
