<div align="center">

<img src="src-tauri/icons/icon.png" width="128" alt="NusaProtect logo">

# NusaProtect

An open-source GlobalProtect VPN client for Linux, Windows and macOS, with its own CLI and background service.

<img src="docs/interface.png" alt="The NusaProtect window: not connected, connected, settings, and connected in dark mode">

</div>

> **Disclaimer:** This is an unofficial third-party client and is not affiliated with or endorsed by Palo Alto Networks. GlobalProtect is a registered trademark of Palo Alto Networks.

## About

NusaProtect's main programs:

- **`npgui`**: the desktop app, built with [Tauri](https://tauri.app) (Rust + React).
- **`npclient`**: the command-line client.
- **`npservice`**: the background service that manages the VPN connection.

The CLI and service are built from [`router/`](router/) in this repository. Installed binaries use the `np*` prefix so they do not clash with the upstream `gp*` package, and NusaProtect does not depend on that package.

### Why?

The upstream `gpgui` binary is proprietary-- you can't study, modify, or share it. For a VPN client handling your credentials and network traffic, that matters. NusaProtect is [free software](https://www.fsf.org/about/what-is-free-software).

## Features

- **Only work traffic uses the VPN.** No default route is installed. The **address ranges** in Settings (`10.0.0.0/8` by default) go through the tunnel. Public DNS is asked first; a name that it cannot answer, or answers only with a private address, is looked up through the VPN, and the addresses it returns get their own route. Such names are checked again after a while (300 seconds by default), so a name that became public leaves the VPN. **Reset name lookups** in the menu does that at once. See [How the split tunnel works](#how-the-split-tunnel-works).
- **Sign-in:** password, multi-factor code, SSO/SAML in a window of its own or in your browser, and client certificates (`.pem`, `.p12`, `.pfx`)
- **Stay signed in** while your company still accepts the session
- **Gateways:** pick one, or let the portal recommend one, and switch while connected
- **Device report (HIP):** generated from this computer. Linux can use a script of your own.
- **Tunnel options:** IPv6, TLS instead of IPsec, packet size, how long to reconnect
- **The interface** follows light and dark mode, has its own text size, works with the keyboard alone and with screen readers
- **Tray icon**, start in the tray, connect at start, reconnect after sleep (Linux)

## Roadmap

- [x] **Manual gateway selection** — interactive `choose-gateway` picker when the portal returns multiple gateways, a "Switch gateway" dropdown while connected, and a remembered gateway
- [x] **System tray integration** — minimize to tray, tray icon menu
- [ ] **Auto-start on login** — launch with the system and connect automatically
- [x] **Resume on wake** — npservice emits a `resume-connection` event and the app re-authenticates automatically when the "Resume on Wake Up" setting is enabled (also triggered on `reconnectRequired` VPN states)

## Installation

| System | Processors | Package |
|---|---|---|
| Debian, Ubuntu 22.04 or later | amd64, arm64 | apt repository or `.deb` |
| Windows 10 1809 or later | x64 | `NusaProtect_<version>_windows-x64-setup.exe` |
| Windows 11 | arm64 | `NusaProtect_<version>_windows-arm64-setup.exe` |
| macOS 15 or later | Apple silicon | `NusaProtect_<version>_macos-arm64.pkg` |
| macOS 15 or later | Intel | `NusaProtect_<version>_macos-x86_64.pkg` |

### Windows

Download the installer for your processor from the [releases](https://github.com/jahrulnr/NusaProtect/releases) and run it. It asks for administrator rights once, to install the service that manages the tunnel. After that everyone on the computer can connect without them.

The installer is not signed yet. Windows therefore shows a "Windows protected your PC" warning, which means that Microsoft cannot tell who made the file. Compare it with `SHA256SUMS` in the same release before you choose **More info** and **Run anyway**. Smart App Control in Windows 11 does not offer that choice and blocks the installer.

The sign-in window needs the WebView2 Runtime, which Windows 11 and updated versions of Windows 10 include. `npclient` is in `C:\Program Files\NusaProtect\cli` and needs an administrator's terminal. Remove NusaProtect in Settings > Apps.

### macOS

Download the package for your processor from the [releases](https://github.com/jahrulnr/NusaProtect/releases). It is not notarized by Apple yet, so macOS refuses to open it at first, because Apple has not checked it for malware. Compare it with `SHA256SUMS` in the same release. If you trust it, open System Settings > Privacy & Security and choose **Open Anyway**.

The package installs the app, a service that starts with the Mac, and `npclient`. To remove all of it:

```bash
sudo "/Library/Application Support/NusaProtect/uninstall.sh"
```

### Debian and Ubuntu

Run the install script as a regular user (it uses `sudo` internally where root is required):

```bash
curl -fsSL https://raw.githubusercontent.com/jahrulnr/NusaProtect/master/install.sh | bash
```

The script adds the signed NusaProtect apt repository at `https://jahrulnr.github.io/NusaProtect` and installs the `nusaprotect` package, which contains the GUI and the VPN backend. It picks the suite from the system glibc. glibc 2.39 or newer (Ubuntu 24.04 and current Debian) uses `stable`, built on Ubuntu 24.04. Older glibc, including Ubuntu 22.04, uses `jammy`, built on Ubuntu 22.04. If that suite is not published yet, it installs the matching file from the newest `v*` release on [github.com/jahrulnr/NusaProtect](https://github.com/jahrulnr/NusaProtect): `nusaprotect_<version>_<arch>.deb` or `nusaprotect_<version>_ubuntu22_<arch>.deb`. In that case it does not add the apt source, so run the same command again after the repository is published.

Once the apt source is configured, later versions install with `sudo apt update && sudo apt upgrade`. To pin the GitHub release used by the fallback, set `NUSAPROTECT_RELEASE=v<version>` before `bash`:

```bash
curl -fsSL https://raw.githubusercontent.com/jahrulnr/NusaProtect/master/install.sh | NUSAPROTECT_RELEASE=v<version> bash
```

Packages exist for amd64 and arm64. The repository keeps older versions, so `sudo apt install --allow-downgrades nusaprotect=<version>` goes back to one, for example `0.1.3`.

> **Note:** NusaProtect installs `/usr/bin/npclient`, `npservice`, `npauth`, and `npgui`, so it can sit beside upstream `globalprotect-openconnect` without file conflicts.

### Other distributions

`install.sh` supports only Debian and Ubuntu. On other distributions, build and install from this tree with `make install`. See [Build from source](#build-from-source).

## Usage

After installation, launch NusaProtect through your application launcher or via:

```bash
npclient launch-gui
```

### Command line

`npclient` is the command-line client. Run `npclient --help` to see every command and option.

```bash
npclient connect vpn.example.com   # connect to a portal server
npclient disconnect                # disconnect the active session
npclient diagnostics               # collect diagnostics for a bug report
```

### Certificates and old servers

NusaProtect checks one certificate: that of the portal and of the gateway. Websites that you open through the VPN are between your browser and the site, so internal sites with self-signed certificates behave as they always did.

- **A company certificate authority** works when it is in the computer's own store. Installing it only for your user is not enough, because the service checks it too.
- **A self-signed portal or gateway** works when its certificate is in that store, names the server as a subject alternative name and is not marked as an authority (`CA:FALSE`).
- **Encryption** has to be TLS 1.3, or TLS 1.2 with ECDHE and AES-GCM or ChaCha20. Version 0.1.3 on Linux still accepted TLS 1.2 with RSA key exchange, DHE or AES-CBC. `--fix-openssl`, which earlier versions had for older servers, no longer does anything.

When a server is refused, the message names it and says what is wrong. On the command line, `npclient --ignore-tls-errors` connects despite a problem with the certificate. Anyone between you and the server can then read your password, so use it only to find out what is wrong.

### How the split tunnel works

The same engine ([`router/crates/allowroute`](router/crates/allowroute)) decides on every system. What carries it out differs:

| | Linux | Windows | macOS |
|---|---|---|---|
| Runs in | `allowroute`, started by the bundled script | the NusaProtect service | the NusaProtect service |
| Lookups reach it through | nftables, `127.0.0.1:15353` | a name resolution policy (NRPT), `127.78.80.53` | the system resolver settings, `127.0.0.1` |
| Tunnel | TUN | [Wintun](https://www.wintun.net) | utun |

Everything is removed on disconnect. If a process is killed, the next start of the service or `npclient` cleans up. On Linux, a **Network script** of your own in Settings replaces all of this.

## Build from source

### Linux

`make install` builds the backend in `router/` and the GUI in `src-tauri/`, then installs both into `/usr` with `sudo`. Install the build dependencies first. On Debian and Ubuntu:

```bash
sudo apt-get install -y build-essential pkg-config autoconf automake autopoint libtool \
  libssl-dev zlib1g-dev liblz4-dev libxml2-dev libgnutls28-dev nettle-dev libp11-kit-dev libgmp-dev \
  libgtk-3-dev libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev librsvg2-dev libsoup-3.0-dev patchelf
```

The OpenConnect build in `router/` needs the pkg-config modules `libxml-2.0`, `zlib`, `liblz4`, `gnutls`, `p11-kit-1`, `hogweed`, `nettle`, and `gmp` on Linux. The `-dev` packages above provide them on Ubuntu 24.04.

You also need Rust 1.92 or later (`router/rust-toolchain.toml` pins 1.91 for the backend alone), pnpm (the version in the `packageManager` field of `package.json`), and Node.js 22 (the version CI uses).

| Command | What it does |
|---|---|
| `make backend` | Build backend crates (`gpclient`, `gpservice`, `gpauth`, `allowroute`) in release mode |
| `make frontend` | Run `pnpm install --frozen-lockfile`, then build the GUI binary without an installer |
| `make all` | Run `make backend`, then `make frontend` |
| `make install` | Run `make all`, then install into `/usr` as `npclient` / `npservice` / `npauth` / `npgui`, libexec, NM hooks, icons, and polkit policy |
| `make check-version` | Check that `VERSION` is `x.y.z` and that `CHANGELOG.md` has a section for it |
| `make backend-dist` | Pack the backend binaries into `.build/nusaprotect-backend-linux-<arch>.tar.gz` |

`make install` copies files without a package manager. Upstream "GP Connect" (`gpgui.desktop`) can remain in the menu if that package is installed; NusaProtect uses `nusaprotect.desktop`.

### Windows and macOS

The [CI workflow](.github/workflows/ci.yml) is the reference for both: its `windows` and `macos` jobs list every tool and command. In short, on Windows build OpenConnect with `router/scripts/build-openconnect-windows.ps1` (MSYS2), then the backend and the app, then run `packaging/windows/build-installer.ps1`. On macOS install the Homebrew packages, run `make all`, then `packaging/macos/build-pkg.sh`.

### Tests

`cargo test` in `router/` and `src-tauri/` runs the unit tests. The scripts in [`tests/e2e`](tests/e2e) install NusaProtect and connect it to a fake gateway, so no real VPN is involved. `linux.sh` stays inside network namespaces. `windows.ps1` and `macos.sh` change the computer they run on, so use them only on a disposable one.

## Releases

- `VERSION` is the package version. The `version` in `src-tauri/Cargo.toml` tracks the upstream GlobalProtect client version and is not the package version.
- Each version needs a `## [<version>]` section in [CHANGELOG.md](CHANGELOG.md). `make check-version` checks it.
- A push to `master` builds, installs and tests every package. If tag `v<VERSION>` does not exist yet, CI then publishes a GitHub release with the packages and `SHA256SUMS`, and the apt suites `stable` and `jammy`. To publish again, bump `VERSION` and add its changelog section.

## Requirements

- Linux (X11 or Wayland), Windows or macOS, as in the table under [Installation](#installation)
- Debian or Ubuntu for the [one-line installer](#debian-and-ubuntu). Other distributions use `make install`, which needs the [build dependencies](#build-from-source).
- Internet access during the build for Cargo and pnpm dependencies. The router workspace also patches `tao` from GitHub.

## Credits

- NusaProtect is forked from [GP OpenUI](https://github.com/MagiShira/globalprotect-openconnect-openui) by Elane Faisal-Sage.
- [`router/`](router/) is based on [GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect) by yuezk, which is built on [OpenConnect](https://www.infradead.org/openconnect/).
- The Windows package includes [Wintun](https://www.wintun.net) by WireGuard LLC, unchanged and under its own licence for prebuilt binaries.

## License

NusaProtect (`src/`, `src-tauri/`) is GPL-3.0-or-later; see [LICENSE](LICENSE). `router/` is GPL-3.0; see [router/LICENSE](router/LICENSE). Some crates in `router/` are MIT, so check each crate's `Cargo.toml`. The combined binary is GPL-3.0-or-later.
