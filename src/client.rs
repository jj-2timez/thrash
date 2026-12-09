use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::time::{Duration, Instant};

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use monoio::io::Canceller;
use monoio::net::udp::UdpSocket;
use quiche::ConnectionId;
use quiche::h3::{Event, NameValue};
use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::server::{CONN_ID_LEN, MAX_DATAGRAM_SIZE, apply_h3_transport_params, flush_quic_sends};

const CLIENT_RECV_BUF_SIZE: usize = 65_535;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("QUIC error: {0}")]
    Quic(#[from] quiche::Error),
    #[error("HTTP/3 error: {0}")]
    H3(#[from] quiche::h3::Error),
    #[error("stream reset with error code {0}")]
    StreamReset(u64),
    #[error("connection closed prematurely")]
    ConnectionClosed,
    #[error("request timed out")]
    Timeout,
}

/// Decoded HTTP/3 response returned by [`H3Client`] / [`H3Session`].
#[derive(Debug)]
pub struct ClientResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl ClientResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or("")
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Persistent HTTP/3 over QUIC client session capable of sending multiple requests over one handshake.
pub struct H3Session {
    server_addr: SocketAddr,
    local_addr: SocketAddr,
    socket: UdpSocket,
    quic: quiche::Connection,
    h3: quiche::h3::Connection,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
}

impl H3Session {
    pub async fn connect(server_addr: SocketAddr) -> Result<Self, ClientError> {
        let bind_ip = match server_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
        let local_addr = socket.local_addr()?;

        let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
        cfg.verify_peer(false);
        apply_h3_transport_params(&mut cfg)?;

        let mut scid = [0u8; CONN_ID_LEN];
        boring::rand::rand_bytes(&mut scid).map_err(io::Error::other)?;
        let mut quic = quiche::connect(
            Some("localhost"),
            &ConnectionId::from_ref(&scid),
            local_addr,
            server_addr,
            &mut cfg,
        )?;

        let mut recv_buf = vec![0u8; CLIENT_RECV_BUF_SIZE];
        let mut send_buf = vec![0u8; MAX_DATAGRAM_SIZE];
        let deadline = Instant::now() + DEFAULT_IO_TIMEOUT;

        loop {
            send_buf = flush_quic_sends(&socket, &mut quic, send_buf).await;
            if quic.is_established() {
                break;
            }
            if quic.is_closed() {
                return Err(ClientError::ConnectionClosed);
            }
            recv_buf = recv_next_packet(&socket, local_addr, &mut quic, recv_buf, deadline).await?;
        }

        let h3_cfg = quiche::h3::Config::new()?;
        let h3 = quiche::h3::Connection::with_transport(&mut quic, &h3_cfg)?;
        send_buf = flush_quic_sends(&socket, &mut quic, send_buf).await;

        Ok(Self {
            server_addr,
            local_addr,
            socket,
            quic,
            h3,
            recv_buf,
            send_buf,
        })
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<ClientResponse, ClientError> {
        let authority = self.server_addr.to_string();
        let mut h3_headers = vec![
            quiche::h3::Header::new(b":method", method.as_bytes()),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", authority.as_bytes()),
            quiche::h3::Header::new(b":path", path.as_bytes()),
        ];

        let has_cl = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        if !body.is_empty() && !has_cl {
            h3_headers.push(quiche::h3::Header::new(
                b"content-length",
                body.len().to_string().as_bytes(),
            ));
        }

        for &(k, v) in headers {
            let lower = k.to_ascii_lowercase();
            h3_headers.push(quiche::h3::Header::new(lower.as_bytes(), v.as_bytes()));
        }

        if self.recv_buf.len() < CLIENT_RECV_BUF_SIZE {
            self.recv_buf.resize(CLIENT_RECV_BUF_SIZE, 0);
        }
        if self.send_buf.len() < MAX_DATAGRAM_SIZE {
            self.send_buf.resize(MAX_DATAGRAM_SIZE, 0);
        }

        let stream_id = self
            .h3
            .send_request(&mut self.quic, &h3_headers, body.is_empty())?;
        let mut body_offset = 0usize;
        let mut body_done = body.is_empty();

        let mut status: u16 = 0;
        let mut resp_headers = HeaderMap::new();
        let mut resp_body = Vec::new();
        let mut chunk_buf = vec![0u8; 16 * 1024];
        let deadline = Instant::now() + DEFAULT_IO_TIMEOUT;

        loop {
            while !body_done {
                match self
                    .h3
                    .send_body(&mut self.quic, stream_id, &body[body_offset..], true)
                {
                    Ok(written) => {
                        body_offset += written;
                        if body_offset >= body.len() {
                            body_done = true;
                        }
                    }
                    Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => break,
                    // RFC 9114 §4.1.1: server sent STOP_SENDING alongside an early HTTP response (e.g. 413).
                    Err(quiche::h3::Error::TransportError(quiche::Error::StreamStopped(_))) => {
                        body_done = true;
                        break;
                    }
                    Err(err) => return Err(ClientError::H3(err)),
                }
            }

            self.send_buf =
                flush_quic_sends(&self.socket, &mut self.quic, std::mem::take(&mut self.send_buf))
                    .await;

            loop {
                match self.h3.poll(&mut self.quic) {
                    Ok((sid, Event::Headers { list, .. })) if sid == stream_id => {
                        for h in list {
                            if h.name() == b":status" {
                                status = std::str::from_utf8(h.value())
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                            } else if let (Ok(k), Ok(v)) = (
                                HeaderName::from_bytes(h.name()),
                                HeaderValue::from_bytes(h.value()),
                            ) {
                                resp_headers.append(k, v);
                            }
                        }
                    }
                    Ok((sid, Event::Data)) if sid == stream_id => {
                        while let Ok(read) =
                            self.h3.recv_body(&mut self.quic, stream_id, &mut chunk_buf)
                        {
                            resp_body.extend_from_slice(&chunk_buf[..read]);
                        }
                    }
                    Ok((sid, Event::Finished)) if sid == stream_id => {
                        self.send_buf = flush_quic_sends(
                            &self.socket,
                            &mut self.quic,
                            std::mem::take(&mut self.send_buf),
                        )
                        .await;
                        return Ok(ClientResponse {
                            status,
                            headers: resp_headers,
                            body: resp_body,
                        });
                    }
                    Ok((sid, Event::Reset(code))) if sid == stream_id => {
                        return Err(ClientError::StreamReset(code));
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(err) => return Err(ClientError::H3(err)),
                }
            }

            if self.quic.is_closed() {
                return Err(ClientError::ConnectionClosed);
            }

            self.recv_buf = recv_next_packet(
                &self.socket,
                self.local_addr,
                &mut self.quic,
                std::mem::take(&mut self.recv_buf),
                deadline,
            )
            .await?;
        }
    }

    pub async fn close(mut self) {
        let _ = self.quic.close(true, 0x00, b"done");
        let _ = flush_quic_sends(&self.socket, &mut self.quic, self.send_buf).await;
    }
}

/// Ergonomic HTTP/3 client helper for tests and local requests.
#[derive(Clone, Copy, Debug)]
pub struct H3Client {
    server_addr: SocketAddr,
}

/// Alias for [`H3Client`].
pub type HttpClient = H3Client;

impl H3Client {
    pub fn new(server_addr: SocketAddr) -> Self {
        Self { server_addr }
    }

    /// Open a persistent [`H3Session`] for multiplexing multiple requests over one QUIC connection.
    pub async fn connect(&self) -> Result<H3Session, ClientError> {
        H3Session::connect(self.server_addr).await
    }

    pub async fn get(&self, path: &str) -> Result<ClientResponse, ClientError> {
        self.request("GET", path, &[], &[]).await
    }

    pub async fn post(&self, path: &str, body: &[u8]) -> Result<ClientResponse, ClientError> {
        self.request("POST", path, &[], body).await
    }

    pub async fn post_form(
        &self,
        path: &str,
        fields: &[(&str, &str)],
    ) -> Result<ClientResponse, ClientError> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for &(k, v) in fields {
            ser.append_pair(k, v);
        }
        let encoded = ser.finish();
        self.request(
            "POST",
            path,
            &[("content-type", "application/x-www-form-urlencoded")],
            encoded.as_bytes(),
        )
        .await
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<ClientResponse, ClientError> {
        let mut session = self.connect().await?;
        let res = session.request(method, path, headers, body).await;
        session.close().await;
        res
    }
}

async fn recv_next_packet(
    socket: &UdpSocket,
    local_addr: SocketAddr,
    quic: &mut quiche::Connection,
    buf: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ClientError> {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(ClientError::Timeout);
    };
    let wait = quic.timeout().map_or(remaining, |t| t.min(remaining));

    if wait.is_zero() {
        if Instant::now() >= deadline {
            return Err(ClientError::Timeout);
        }
        quic.on_timeout();
        return Ok(buf);
    }

    let canceller = Canceller::new();
    let mut recv = pin!(socket.cancelable_recv_from(buf, canceller.handle()));
    let mut timer = pin!(monoio::time::sleep(wait));

    monoio::select! {
        (res, returned) = &mut recv => {
            let mut returned = returned;
            let (len, from) = res?;
            let _ = quic.recv(&mut returned[..len], quiche::RecvInfo { to: local_addr, from });
            Ok(returned)
        }
        _ = &mut timer => {
            let _ = canceller.cancel();
            let (res, mut returned) = recv.await;
            match res {
                Ok((len, from)) => {
                    let _ = quic.recv(&mut returned[..len], quiche::RecvInfo { to: local_addr, from });
                    Ok(returned)
                }
                Err(_) => {
                    if Instant::now() >= deadline {
                        Err(ClientError::Timeout)
                    } else {
                        quic.on_timeout();
                        Ok(returned)
                    }
                }
            }
        }
    }
}
