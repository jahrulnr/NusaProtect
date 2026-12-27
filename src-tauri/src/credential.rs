//! How this app proves to npservice who is asking.
//!
//! On Linux `npclient launch-gui` starts the app after polkit agreed and hands
//! over one credential. On Windows and macOS the service is always running and
//! issues a credential to the user it identifies through the kernel; the
//! connection stays open as the lease of that session.
use std::sync::Arc;

#[cfg(any(windows, target_os = "macos"))]
use gpapi::service::transport::MAX_CREDENTIAL_FRAME;
use gpapi::service::transport::SessionCredential;

#[cfg(windows)]
type Stream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(target_os = "macos")]
type Stream = tokio::net::UnixStream;

#[cfg(target_os = "macos")]
const CREDENTIAL_SOCKET: &str = "/var/run/io.github.jahrulnr.nusaprotect/credential.sock";

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub enum CredentialSource {
    Given(Arc<SessionCredential>),
    Service,
}

/// The session ends when this is dropped.
pub struct Lease {
    pub credential: Arc<SessionCredential>,
    #[cfg(any(windows, target_os = "macos"))]
    _stream: Option<Stream>,
}

impl CredentialSource {
    pub async fn acquire(&self) -> anyhow::Result<Lease> {
        match self {
            Self::Given(credential) => Ok(Lease {
                credential: credential.clone(),
                #[cfg(any(windows, target_os = "macos"))]
                _stream: None,
            }),
            #[cfg(any(windows, target_os = "macos"))]
            Self::Service => {
                let deadline = std::time::Duration::from_secs(10);
                tokio::time::timeout(deadline, request())
                    .await
                    .map_err(|_| anyhow::anyhow!("The service did not answer in time"))?
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Service => anyhow::bail!("Start NusaProtect with: npclient launch-gui"),
        }
    }
}

#[cfg(any(windows, target_os = "macos"))]
async fn request() -> anyhow::Result<Lease> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = open().await?;
    #[cfg(windows)]
    stream
        .write_all(&gpapi::service::transport::WINDOWS_ADMISSION_REQUEST)
        .await?;
    #[cfg(target_os = "macos")]
    stream.write_u32(unsafe { libc::getuid() }).await?;

    let length = usize::from(stream.read_u16().await?);
    anyhow::ensure!(
        length != 0 && length + 2 <= MAX_CREDENTIAL_FRAME,
        "Invalid service credential length"
    );
    let mut frame = zeroize::Zeroizing::new(vec![0; length + 2]);
    frame[..2].copy_from_slice(&(length as u16).to_be_bytes());
    stream.read_exact(&mut frame[2..]).await?;
    let credential = SessionCredential::decode_frame(&frame)
        .map_err(|e| anyhow::anyhow!("Invalid service credential: {e}"))?;
    Ok(Lease {
        credential: Arc::new(credential),
        _stream: Some(stream),
    })
}

/// Checks that the pipe belongs to the registered service before anything is
/// sent through it.
#[cfg(windows)]
async fn open() -> anyhow::Result<Stream> {
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    loop {
        match gpapi::windows::connect_service_admission() {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            result => return Ok(result?),
        }
    }
}

/// Only root can listen at this path, so the peer must be root as well.
#[cfg(target_os = "macos")]
async fn open() -> anyhow::Result<Stream> {
    let stream = Stream::connect(CREDENTIAL_SOCKET).await?;
    anyhow::ensure!(
        stream.peer_cred()?.uid() == 0,
        "The credential socket does not belong to the NusaProtect service"
    );
    Ok(stream)
}
