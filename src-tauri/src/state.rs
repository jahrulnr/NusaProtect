//! What the window shows. It is kept here, so a window that loads late or
//! reloads asks once and is right, whatever events it missed.
use std::sync::{Arc, Mutex, MutexGuard};

use gpapi::{
    gateway::Gateway,
    service::{vpn_env::VpnEnv, vpn_state::VpnState},
    session::desktop::tunnel::TunnelState,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::{broadcast, oneshot};
use tokio_util::sync::CancellationToken;

use crate::{
    connect::CachedAuth,
    error::{ApiError, ApiResult},
    service::ServiceClient,
};

#[derive(Debug, Clone, Serialize, Default)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ServiceStatus {
    #[default]
    Connecting,
    Ready,
    Unavailable {
        detail: String,
    },
}

/// Where a connection attempt is before the service takes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Step {
    Contacting,
    SignIn,
    Browser,
    Gateway,
    Starting,
}

/// A question only the user can answer, asked in the middle of an attempt.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Prompt {
    Password {
        server: String,
        message: String,
        username_label: String,
        password_label: String,
        rejected: Option<String>,
    },
    Gateway {
        gateways: Vec<Gateway>,
    },
    Code {
        message: String,
        rejected: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingPrompt {
    pub id: u64,
    #[serde(flatten)]
    pub prompt: Prompt,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Answer {
    Password {
        username: String,
        password: String,
    },
    /// No name means the gateway the portal prefers.
    Gateway {
        name: Option<String>,
    },
    Code {
        code: String,
    },
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub service: ServiceStatus,
    pub vpn: Option<VpnState>,
    pub tunnel: Option<TunnelState>,
    pub step: Option<Step>,
    pub prompt: Option<PendingPrompt>,
    /// The next connect needs no sign-in.
    pub signed_in: bool,
}

#[derive(Default)]
struct Inner {
    status: Status,
    client: Option<ServiceClient>,
    env: Option<VpnEnv>,
    cached_auth: Option<CachedAuth>,
    /// Set by "Sign out": the next sign-in window starts without cookies.
    clean_next: bool,
    attempt: Option<CancellationToken>,
    answer: Option<(u64, oneshot::Sender<Answer>)>,
    prompts: u64,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Mutex<Inner>>,
    vpn_changes: broadcast::Sender<VpnState>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            inner: Arc::default(),
            vpn_changes: broadcast::channel(16).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn status(&self) -> Status {
        self.lock().status.clone()
    }

    /// Change the status and tell the window.
    pub fn update(&self, app: &AppHandle, change: impl FnOnce(&mut Status)) {
        let status = {
            let mut inner = self.lock();
            change(&mut inner.status);
            inner.status.signed_in = inner.cached_auth.is_some();
            inner.status.clone()
        };
        let _ = app.emit("status", &status);
    }

    pub fn set_vpn(&self, app: &AppHandle, state: VpnState) {
        let live = matches!(state, VpnState::Connected(_));
        self.update(app, |status| {
            if !live {
                // Tunnel details describe the live tunnel only.
                status.tunnel = None;
            }
            status.step = None;
            status.vpn = Some(state.clone());
        });
        crate::tray::update(app, &state);
        let _ = self.vpn_changes.send(state);
    }

    pub fn vpn_changes(&self) -> broadcast::Receiver<VpnState> {
        self.vpn_changes.subscribe()
    }

    pub fn set_client(&self, client: Option<ServiceClient>) {
        self.lock().client = client;
    }
    pub fn client(&self) -> ApiResult<ServiceClient> {
        self.lock().client.clone().ok_or_else(ApiError::service)
    }
    pub fn set_env(&self, env: VpnEnv) {
        self.lock().env = Some(env);
    }
    pub fn env(&self) -> Option<VpnEnv> {
        self.lock().env.clone()
    }

    pub fn cached_auth(&self) -> Option<CachedAuth> {
        self.lock().cached_auth.clone()
    }
    pub fn cache_auth(&self, auth: Option<CachedAuth>) {
        self.lock().cached_auth = auth;
    }
    pub fn sign_out(&self) {
        let mut inner = self.lock();
        inner.cached_auth = None;
        inner.clean_next = true;
    }
    pub fn take_clean(&self) -> bool {
        std::mem::take(&mut self.lock().clean_next)
    }

    /// One attempt at a time: a second one would open a second sign-in window.
    pub fn begin_attempt(&self, app: &AppHandle) -> ApiResult<Attempt> {
        let token = CancellationToken::new();
        {
            let mut inner = self.lock();
            if inner.attempt.is_some() {
                return Err(ApiError::new(
                    crate::error::ErrorKind::Other,
                    "A connection attempt is already running",
                ));
            }
            inner.attempt = Some(token.clone());
        }
        Ok(Attempt {
            state: self.clone(),
            app: app.clone(),
            token,
        })
    }

    pub fn cancel_attempt(&self) -> bool {
        match &self.lock().attempt {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    pub fn answer(&self, id: u64, answer: Answer) -> bool {
        let mut inner = self.lock();
        match inner.answer.take() {
            Some((pending, sender)) if pending == id => sender.send(answer).is_ok(),
            other => {
                inner.answer = other;
                false
            }
        }
    }
}

/// A running connection attempt. Dropping it clears its step and prompt.
pub struct Attempt {
    state: AppState,
    app: AppHandle,
    pub token: CancellationToken,
}

impl Attempt {
    pub fn step(&self, step: Step) {
        self.state
            .update(&self.app, |status| status.step = Some(step));
    }

    pub fn check(&self) -> ApiResult<()> {
        if self.token.is_cancelled() {
            Err(ApiError::cancelled())
        } else {
            Ok(())
        }
    }

    pub async fn ask(&self, prompt: Prompt) -> ApiResult<Answer> {
        let (sender, receiver) = oneshot::channel();
        let id = {
            let mut inner = self.state.lock();
            inner.prompts += 1;
            let id = inner.prompts;
            inner.answer = Some((id, sender));
            id
        };
        self.state.update(&self.app, |status| {
            status.prompt = Some(PendingPrompt { id, prompt })
        });
        // The window may be hidden in the tray, and nothing moves until this is answered.
        crate::app::show_main_window(&self.app);
        let answer = tokio::select! {
          biased;
          _ = self.token.cancelled() => Err(ApiError::cancelled()),
          answer = receiver => answer.map_err(|_| ApiError::cancelled()),
        };
        self.state.lock().answer = None;
        self.state.update(&self.app, |status| status.prompt = None);
        answer
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        {
            let mut inner = self.state.lock();
            inner.attempt = None;
            inner.answer = None;
        }
        self.state.update(&self.app, |status| {
            status.prompt = None;
            status.step = None;
        });
    }
}
