use std::{
  os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
  path::{Path, PathBuf},
  sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use anyhow::{Context, bail};
use log::{info, warn};
use nix::unistd::Uid;
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::{credential_lease, session_registry::SessionRegistry};

pub(crate) const CREDENTIAL_SOCKET: &str = "/var/run/io.github.jahrulnr.nusaprotect/credential.sock";

pub(crate) struct CredentialServer {
  registry: Arc<SessionRegistry>,
  access: Access,
}

/// Who may ask for a session credential.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
  /// A root helper that already identified the desktop user.
  RootBroker,
  /// Also the user sitting at this Mac, directly. The kernel names the peer,
  /// so nothing the client says about itself is trusted.
  ConsoleUser,
}

impl CredentialServer {
  pub(crate) fn new(registry: Arc<SessionRegistry>, access: Access) -> Self {
    Self { registry, access }
  }

  pub(crate) async fn start(
    self,
    cancel: CancellationToken,
    ready: tokio::sync::oneshot::Sender<()>,
  ) -> anyhow::Result<()> {
    if !Uid::effective().is_root() {
      bail!("macOS brokered mode requires root privileges");
    }

    let (directory_mode, socket_mode) = match self.access {
      Access::RootBroker => (0o700, 0o600),
      // Connecting is open; every peer is checked before it receives anything.
      Access::ConsoleUser => (0o755, 0o666),
    };
    let path = prepare_socket(Path::new(CREDENTIAL_SOCKET), 0, directory_mode)?;
    let listener = UnixListener::bind(&path)
      .with_context(|| format!("Failed to bind broker credential socket at {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode))?;
    info!("Broker credential socket listening at {}", path.display());
    let _ = ready.send(());

    loop {
      tokio::select! {
        _ = cancel.cancelled() => break,
        accepted = listener.accept() => {
          let (mut stream, _) = accepted?;
          // The peer can be gone already; that must not stop the service.
          let peer = match peer_uid(&stream) {
            Ok(peer) => peer,
            Err(err) => { warn!("Could not identify a credential client: {err}"); continue; }
          };
          let console = (self.access == Access::ConsoleUser).then(console_uid).flatten();
          if !admits(peer, console) {
            warn!("Rejected credential client with uid {peer}");
            continue;
          }
          let registry = Arc::clone(&self.registry);
          tokio::spawn(async move {
            let identity = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_u32()).await;
            let uid = match identity {
              Ok(Ok(0)) if peer == 0 => { let _ = stream.write_u8(1).await; return; }
              // Only root may speak for someone else.
              Ok(Ok(uid)) if peer == 0 || uid == peer => uid,
              _ => { warn!("Invalid desktop identity from broker"); return; }
            };
            if let Err(err) = credential_lease::serve(stream, registry, Some(uid)).await {
              warn!("Broker credential lease ended: {err}");
            }
          });
        }
      }
    }

    drop(listener);
    remove_socket(&path, 0)?;
    Ok(())
  }
}

/// The user logged in at the screen. During fast user switching this is the
/// one whose desktop is showing.
fn console_uid() -> Option<u32> {
  std::fs::metadata("/dev/console").ok().map(|metadata| metadata.uid())
}

fn admits(peer: u32, console: Option<u32>) -> bool {
  peer == 0 || console == Some(peer)
}

fn prepare_socket(path: &Path, owner_uid: u32, mode: u32) -> anyhow::Result<PathBuf> {
  let parent = path
    .parent()
    .context("Broker credential socket has no parent directory")?;
  if !parent.exists() {
    std::fs::create_dir_all(parent)?;
  }

  let metadata = std::fs::symlink_metadata(parent)?;
  if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != owner_uid {
    bail!("Broker credential directory must be a real root-owned directory");
  }
  if metadata.permissions().mode() & 0o777 != mode {
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(mode))?;
  }

  remove_socket(path, owner_uid)?;
  Ok(path.to_path_buf())
}

fn remove_socket(path: &Path, owner_uid: u32) -> anyhow::Result<()> {
  match std::fs::symlink_metadata(path) {
    Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == owner_uid => {
      std::fs::remove_file(path)?;
    }
    Ok(_) => bail!("Refusing to replace an unsafe broker credential path"),
    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
    Err(err) => return Err(err.into()),
  }
  Ok(())
}

fn peer_uid(stream: &UnixStream) -> anyhow::Result<u32> {
  let (uid, _) = nix::unistd::getpeereid(stream)?;
  Ok(uid.as_raw())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn prepares_private_owner_directory_and_removes_owned_socket_only() {
    let temp = tempfile::tempdir().unwrap();
    let owner = Uid::current().as_raw();
    let parent = temp.path().join("runtime");
    let socket = parent.join("credential.sock");

    assert_eq!(prepare_socket(&socket, owner, 0o700).unwrap(), socket);
    assert_eq!(std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777, 0o700);

    std::fs::write(&socket, "not a socket").unwrap();
    assert!(prepare_socket(&socket, owner, 0o700).is_err());
  }

  #[test]
  fn only_root_and_the_console_user_are_admitted() {
    assert!(admits(0, None));
    assert!(admits(501, Some(501)));
    assert!(!admits(502, Some(501)));
    assert!(!admits(501, None));
    // At the login window /dev/console belongs to root, not to any user.
    assert!(!admits(501, Some(0)));
  }

  #[tokio::test]
  async fn peer_uid_matches_current_process() {
    let (stream, _peer) = UnixStream::pair().unwrap();
    assert_eq!(peer_uid(&stream).unwrap(), Uid::current().as_raw());
  }
}
