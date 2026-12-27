//! The encrypted connection to npservice.
use std::{collections::HashMap, time::Duration};

use futures_util::{SinkExt, StreamExt};
use gpapi::{
    service::{
        event::WsEvent,
        request::WsRequest,
        transport::{
            ClientMessage, ClientPrelude, HIP_PROTOCOL_VERSION, HandshakeRejection, NoiseInitiator,
            NoiseTransport, ServerMessage, ServerPrelude, ServiceResult, SessionCredential,
        },
        vpn_env::VpnEnv,
    },
    utils::endpoint::ws_endpoint,
};
use log::{info, warn};
use tauri::{AppHandle, Emitter};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::{
    credential::CredentialSource,
    error::{ApiError, ApiResult, ErrorKind},
    state::{AppState, ServiceStatus},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Pending = (WsRequest, oneshot::Sender<ServiceResult>);

#[derive(Clone)]
pub struct ServiceClient(mpsc::Sender<Pending>);

impl ServiceClient {
    /// Send a request and wait for the service's answer to it.
    pub async fn request(&self, request: WsRequest) -> ApiResult<()> {
        let (sender, receiver) = oneshot::channel();
        self.0
            .send((request, sender))
            .await
            .map_err(|_| ApiError::service())?;
        match receiver.await {
            Ok(ServiceResult::Rejected(rejection)) => {
                Err(ApiError::new(ErrorKind::Service, rejection.message()))
            }
            Ok(_) => Ok(()),
            Err(_) => Err(ApiError::service()),
        }
    }
}

/// Stay connected for the life of the app, whatever restarts in between.
pub async fn run(source: CredentialSource, state: AppState, app: AppHandle) {
    let mut delay = Duration::from_secs(1);
    loop {
        let ended = session(&source, &state, &app).await;
        let was_ready = matches!(state.status().service, ServiceStatus::Ready);
        state.set_client(None);
        let detail = match ended {
            Ok(()) => "The service closed the connection".to_owned(),
            Err(error) => format!("{error:#}"),
        };
        warn!("Not connected to npservice: {detail}");
        if was_ready {
            delay = Duration::from_secs(1);
        }
        state.update(&app, |status| {
            status.service = ServiceStatus::Unavailable { detail };
            status.vpn = None;
            status.tunnel = None;
        });
        crate::tray::service_lost(&app);
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(15));
    }
}

async fn session(
    source: &CredentialSource,
    state: &AppState,
    app: &AppHandle,
) -> anyhow::Result<()> {
    let lease = source.acquire().await?;
    let (mut socket, _) = connect_async(&ws_endpoint().await?).await?;
    let mut noise = handshake(&mut socket, &lease.credential).await?;

    let attach = noise.encrypt(&ClientMessage::Attach {
        last_event_revision: None,
    })?;
    socket.send(Message::Binary(attach.into())).await?;
    let ServerMessage::Attached { snapshot, .. } = noise.decrypt(&receive(&mut socket).await?)?
    else {
        anyhow::bail!("Unexpected answer from the service");
    };
    info!("Connected to npservice");

    let (sender, mut requests) = mpsc::channel(32);
    state.set_client(Some(ServiceClient(sender)));
    // Published first: automatic connect decides on the first known VPN state.
    apply_env(state, app, snapshot);
    state.update(app, |status| status.service = ServiceStatus::Ready);

    // One task owns the cipher state, so messages stay in order.
    let mut waiting: HashMap<Uuid, oneshot::Sender<ServiceResult>> = HashMap::new();
    loop {
        tokio::select! {
          pending = requests.recv() => {
            let Some((request, reply)) = pending else { return Ok(()) };
            let id = Uuid::new_v4();
            let message = noise.encrypt(&ClientMessage::Request { id, request })?;
            socket.send(Message::Binary(message.into())).await?;
            waiting.insert(id, reply);
          }
          message = socket.next() => match message {
            Some(Ok(Message::Binary(data))) => match noise.decrypt(&data)? {
              ServerMessage::Reply { id, result } => {
                if let Some(reply) = waiting.remove(&id) {
                  let _ = reply.send(result);
                }
              }
              ServerMessage::Event { event, .. } => handle_event(event, state, app),
              ServerMessage::Snapshot { snapshot, .. } => apply_env(state, app, snapshot),
              ServerMessage::Attached { .. } | ServerMessage::TunnelStatistics { .. } => {}
            },
            Some(Ok(Message::Close(_))) | None => return Ok(()),
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(error.into()),
          }
        }
    }
}

async fn handshake(
    socket: &mut Socket,
    credential: &SessionCredential,
) -> anyhow::Result<NoiseTransport> {
    let prelude = ClientPrelude {
        product_version: credential.product_version().to_owned(),
        hip_protocol_version: HIP_PROTOCOL_VERSION,
        service_instance_id: credential.service_instance_id(),
        session_id: credential.session_id(),
    };
    socket
        .send(Message::Binary(prelude.encode()?.into()))
        .await?;
    match ServerPrelude::decode(&receive(socket).await?)? {
        ServerPrelude::Ready => {}
        ServerPrelude::Rejected(rejection) => return Err(rejected(rejection)),
    }
    let mut initiator = NoiseInitiator::new(
        credential.product_version(),
        credential.service_instance_id(),
        credential.session_id(),
        credential.secret(),
    )?;
    socket
        .send(Message::Binary(initiator.write_first()?.into()))
        .await?;
    Ok(initiator.read_response(&receive(socket).await?)?)
}

fn rejected(rejection: HandshakeRejection) -> anyhow::Error {
    anyhow::anyhow!("The service refused the app: {rejection:?}")
}

async fn receive(socket: &mut Socket) -> anyhow::Result<Vec<u8>> {
    match socket.next().await {
        Some(Ok(Message::Binary(data))) => Ok(data.to_vec()),
        Some(Ok(_)) => anyhow::bail!("Unexpected frame from the service"),
        Some(Err(error)) => Err(error.into()),
        None => anyhow::bail!("The service closed the connection"),
    }
}

fn apply_env(state: &AppState, app: &AppHandle, env: VpnEnv) {
    let vpn = env.vpn_state.clone();
    let tunnel = env.tunnel_state.clone();
    state.set_env(env);
    state.set_vpn(app, vpn);
    state.update(app, |status| status.tunnel = tunnel);
}

fn handle_event(event: WsEvent, state: &AppState, app: &AppHandle) {
    match event {
        WsEvent::VpnState(vpn) => state.set_vpn(app, vpn),
        WsEvent::VpnEnv(env) => apply_env(state, app, env),
        WsEvent::TunnelState(tunnel) => state.update(app, |status| status.tunnel = tunnel),
        // Someone started NusaProtect again: bring up the window that is there.
        WsEvent::ActiveGui => crate::app::show_main_window(app),
        WsEvent::ResumeConnection => {
            let _ = app.emit("resume-connection", ());
        }
    }
}
