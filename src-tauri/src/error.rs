//! Failures the window can explain. `detail` is for the technical details
//! line and the log; the window writes its own sentence for each kind.
use gpapi::{
    auth::AuthenticationCancelled,
    error::{PortalError, ServerTlsError, ServerTlsErrorKind},
    utils::request::RequestIdentityError,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorKind {
    /// npservice is not running or refused this app.
    Service,
    /// The address did not resolve, or nothing answered there.
    Unreachable,
    /// The server's certificate is not trusted.
    Certificate,
    /// The server only offers outdated encryption.
    OutdatedTls,
    /// The server wants a client certificate, or the configured one is unusable.
    ClientCertificate,
    /// The server answered, but it is not a usable GlobalProtect portal.
    Portal,
    /// Sign-in was refused.
    SignIn,
    /// A value in Settings cannot be used.
    Settings,
    Cancelled,
    Other,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    pub kind: ErrorKind,
    pub detail: String,
    /// The server that a certificate problem is about, and what is wrong.
    pub server: Option<String>,
    pub reason: Option<String>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            server: None,
            reason: None,
        }
    }
    pub fn service() -> Self {
        Self::new(ErrorKind::Service, "npservice is not connected")
    }
    pub fn cancelled() -> Self {
        Self::new(ErrorKind::Cancelled, "Cancelled")
    }
    /// True when asking for the password again cannot help.
    pub fn is_not_about_credentials(&self) -> bool {
        !matches!(
            self.kind,
            ErrorKind::SignIn | ErrorKind::Portal | ErrorKind::Other
        )
    }
    /// Name the step that failed where the error itself does not say.
    pub fn or(mut self, kind: ErrorKind) -> Self {
        if self.kind == ErrorKind::Other {
            self.kind = kind;
        }
        self
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        let kind = if error.downcast_ref::<AuthenticationCancelled>().is_some() {
            ErrorKind::Cancelled
        } else if let Some(kind) = ServerTlsErrorKind::from_error(&error) {
            match kind {
                ServerTlsErrorKind::ClientCertificateRequired => ErrorKind::ClientCertificate,
                ServerTlsErrorKind::Certificate => ErrorKind::Certificate,
                ServerTlsErrorKind::Outdated => ErrorKind::OutdatedTls,
                ServerTlsErrorKind::Other => ErrorKind::Unreachable,
            }
        } else if error.downcast_ref::<RequestIdentityError>().is_some() {
            ErrorKind::ClientCertificate
        } else {
            match error.downcast_ref::<PortalError>() {
                Some(PortalError::NetworkError(_)) => ErrorKind::Unreachable,
                Some(_) => ErrorKind::Portal,
                None => ErrorKind::Other,
            }
        };
        let tls = error.downcast_ref::<ServerTlsError>();
        Self {
            server: tls.map(|tls| tls.server.trim_start_matches("https://").to_owned()),
            reason: tls.and_then(|tls| tls.reason.clone()),
            ..Self::new(kind, format!("{error:#}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_failures_keep_their_kind() {
        assert_eq!(
            ApiError::from(anyhow::Error::new(AuthenticationCancelled)).kind,
            ErrorKind::Cancelled
        );
        let portal =
            anyhow::Error::new(PortalError::PreloginError("x".into())).context("while connecting");
        assert_eq!(ApiError::from(portal).kind, ErrorKind::Portal);
        assert_eq!(
            ApiError::from(anyhow::Error::new(RequestIdentityError::NoKey)).kind,
            ErrorKind::ClientCertificate
        );
        let tls = ApiError::from(anyhow::Error::new(ServerTlsError {
            server: "https://gateway.example.com".into(),
            kind: ServerTlsErrorKind::Certificate,
            reason: Some("it has expired".into()),
        }));
        assert_eq!(tls.kind, ErrorKind::Certificate);
        assert_eq!(tls.server.as_deref(), Some("gateway.example.com"));
        let other = ApiError::from(anyhow::anyhow!("odd"));
        assert_eq!(other.clone().kind, ErrorKind::Other);
        assert_eq!(other.or(ErrorKind::SignIn).kind, ErrorKind::SignIn);
    }
}
