use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use hickory_proto::op::{Message, ResponseCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};

use crate::app::App;
use crate::config::ListenerConfig;
use crate::dns::{encode_response, formerr_response};

const LISTENER_NAME: &str = "dns";

pub async fn run_dns_listeners(app: Arc<App>) -> Result<()> {
    let listener = app.config.listener().clone();
    let ip: IpAddr = listener.address.parse()?;
    let semaphore = Arc::new(Semaphore::new(listener.max_concurrent.max(1)));
    let udp_enabled = listener.transports.iter().any(|t| t == "udp");
    let tcp_enabled = listener.transports.iter().any(|t| t == "tcp");
    let mut tasks = Vec::new();
    let mut addresses = Vec::new();

    for port in &listener.ports {
        let addr = SocketAddr::new(ip, *port);
        addresses.push(addr);

        if udp_enabled {
            let socket = UdpSocket::bind(addr).await?;
            let app = app.clone();
            let sem = semaphore.clone();
            let listener = listener.clone();
            tasks.push(tokio::spawn(async move {
                serve_udp(app, socket, sem, listener).await
            }));
        }

        if tcp_enabled {
            let socket = TcpListener::bind(addr).await?;
            let app = app.clone();
            let sem = semaphore.clone();
            let listener = listener.clone();
            tasks.push(tokio::spawn(async move {
                serve_tcp(app, socket, sem, listener).await
            }));
        }
    }

    tracing::info!(
        event = "dns_listener_started",
        addresses = ?addresses,
        udp = udp_enabled,
        tcp = tcp_enabled,
        read_only = true,
        "DNS listener started"
    );

    for task in tasks {
        task.await?;
    }
    Ok(())
}

async fn serve_udp(
    app: Arc<App>,
    socket: UdpSocket,
    sem: Arc<Semaphore>,
    listener: ListenerConfig,
) {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; listener.max_message_bytes.clamp(512, 65535)];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        }; // peer used only to send reply; never stored.
        let data = buf[..len].to_vec();
        let app = app.clone();
        let sem = sem.clone();
        let udp_limit = udp_limit(&data, listener.udp_buffer_bytes);
        let socket = socket.clone();
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let response = match Message::from_vec(&data) {
                Ok(query) => app.handle_query(query, LISTENER_NAME, "udp").await,
                Err(_) => formerr_response(&Message::error_msg(
                    0,
                    hickory_proto::op::OpCode::Query,
                    ResponseCode::FormErr,
                )),
            };
            let bytes = match encode_response(&response, udp_limit) {
                Ok(b) => b,
                Err(_) => return,
            };
            let _ = socket.send_to(&bytes, peer).await;
        });
    }
}

async fn serve_tcp(
    app: Arc<App>,
    listener_socket: TcpListener,
    sem: Arc<Semaphore>,
    listener: ListenerConfig,
) {
    loop {
        let Ok((mut stream, _peer)) = listener_socket.accept().await else {
            continue;
        }; // peer used only for connection handling; never stored.
        let app = app.clone();
        let sem = sem.clone();
        let max_message = listener.max_message_bytes;
        let idle = Duration::from_secs(listener.idle_timeout_seconds);
        let read_timeout = Duration::from_secs(listener.read_timeout_seconds);
        let write_timeout = Duration::from_secs(listener.write_timeout_seconds);
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let _ = tokio::time::timeout(idle, async {
                loop {
                    let mut len_buf = [0u8; 2];
                    match tokio::time::timeout(read_timeout, stream.read_exact(&mut len_buf)).await
                    {
                        Ok(Ok(_)) => {}
                        _ => return,
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > max_message {
                        return;
                    }
                    let mut data = vec![0u8; len];
                    match tokio::time::timeout(read_timeout, stream.read_exact(&mut data)).await {
                        Ok(Ok(_)) => {}
                        _ => return,
                    }
                    let response = match Message::from_vec(&data) {
                        Ok(query) => app.handle_query(query, LISTENER_NAME, "tcp").await,
                        Err(_) => formerr_response(&Message::error_msg(
                            0,
                            hickory_proto::op::OpCode::Query,
                            ResponseCode::FormErr,
                        )),
                    };
                    let bytes = match encode_response(&response, 65535) {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let mut out = Vec::with_capacity(bytes.len() + 2);
                    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                    out.extend_from_slice(&bytes);
                    if tokio::time::timeout(write_timeout, stream.write_all(&out))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            })
            .await;
        });
    }
}

fn udp_limit(data: &[u8], default: usize) -> usize {
    let requested = Message::from_vec(data)
        .ok()
        .and_then(|m| m.edns.map(|e| e.max_payload() as usize))
        .unwrap_or(default);
    requested.clamp(512, 65535)
}
