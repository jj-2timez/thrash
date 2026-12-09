use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use atomic_waker::AtomicWaker;
use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::ssl::{SslContextBuilder, SslMethod};
use boring::x509::extension::{BasicConstraints, SubjectAlternativeName};
use boring::x509::{X509Builder, X509NameBuilder};
use local_sync::mpsc::unbounded;
use monoio::buf::IoBuf;
use monoio::io::Canceller;
use monoio::net::udp::UdpSocket;
use quiche::ConnectionId;
use quiche::h3::{Event, NameValue};

use crate::request::{Method, Request};
use crate::response::Response;
use crate::router::{Handler, Middleware, Router};

const MAX_DATAGRAM_SIZE: usize = 1350;
const CONN_ID_LEN: usize = quiche::MAX_CONN_ID_LEN;
const UDP_RECV_BUF_SIZE: usize = 65_535;
const DEFAULT_MAX_BODY_SIZE: usize = 16 * 1024 * 1024;
const MAX_ACTIVE_CONNS: usize = 4096;
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:4433";

type ConnKey = [u8; CONN_ID_LEN];
type CompletedResp = (ConnKey, u64, Response);

// ---------------------------------------------------------------------------
// Thread-safe shutdown signal + server handle
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SignalInner {
    flag: AtomicBool,
    waker: AtomicWaker,
}

/// Lock-free shutdown handle usable inside `monoio` or across OS threads.
#[derive(Clone, Default)]
pub struct ShutdownHandle(Arc<SignalInner>);

impl ShutdownHandle {
    pub fn shutdown(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.waker.wake();
    }

    pub fn is_triggered(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    pub async fn wait(&self) {
        poll_fn(|cx| {
            if self.is_triggered() {
                return Poll::Ready(());
            }
            self.0.waker.register(cx.waker());
            if self.is_triggered() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// Handle returned by [`App::start`].
pub struct ServerHandle {
    pub local_addr: SocketAddr,
    shutdown: ShutdownHandle,
    drained: ShutdownHandle,
}

impl ServerHandle {
    /// Signal the server to stop accepting new QUIC connections and drain active streams.
    pub fn shutdown(&self) {
        self.shutdown.shutdown();
    }

    /// Signal shutdown and wait until all in-flight HTTP/3 requests finish sending responses.
    pub async fn shutdown_gracefully(&self) {
        self.shutdown.shutdown();
        self.drained.wait().await;
    }
}

// ---------------------------------------------------------------------------
// App builder
// ---------------------------------------------------------------------------

/// HTTP/3 over QUIC application builder and server powered by `monoio` + `quiche`.
pub struct App {
    router: Router,
    addr: String,
    tls_paths: Option<(PathBuf, PathBuf)>,
    max_body_size: usize,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            router: Router::new(),
            addr: std::env::var("THRASH_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned()),
            tls_paths: None,
            max_body_size: DEFAULT_MAX_BODY_SIZE,
        }
    }

    /// Set the UDP listen address (default: `127.0.0.1:4433`, or `THRASH_ADDR`).
    pub fn bind(mut self, addr: impl Into<String>) -> Self {
        self.addr = addr.into();
        self
    }

    /// Load a PEM TLS certificate chain and private key from disk (otherwise an ephemeral
    /// in-memory ECDSA P-256 self-signed certificate is generated automatically).
    pub fn tls(mut self, cert_pem: impl Into<PathBuf>, key_pem: impl Into<PathBuf>) -> Self {
        self.tls_paths = Some((cert_pem.into(), key_pem.into()));
        self
    }

    /// Configure maximum allowed request body size in bytes (default: 16 MiB).
    pub fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body_size = bytes;
        self
    }

    /// Serve static files from `dir` at `/` (Vial `asset_dir!` equivalent),
    /// with automatic MIME detection, `ETag` / `304 Not Modified`, and traversal/symlink protection.
    pub fn asset_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.router.add_asset_dir("/", dir.into());
        self
    }

    /// Serve static files from `dir` mounted under `url_prefix` (e.g. `"/static"`).
    pub fn asset_prefix(mut self, url_prefix: &str, dir: impl Into<PathBuf>) -> Self {
        self.router.add_asset_dir(url_prefix, dir.into());
        self
    }

    /// Attach shared application state accessible in handlers via `req.state::<T>()`.
    pub fn state<T: 'static>(mut self, value: T) -> Self {
        self.router.insert_state(value);
        self
    }

    /// Attach global middleware executed around every request (including static files & 404/405).
    pub fn middleware<M: Middleware>(mut self, mw: M) -> Self {
        self.router.add_global_middleware(mw);
        self
    }

    pub fn route<H: Handler>(&mut self, method: Method, path: &str, handler: H) -> &mut Self {
        self.router.add_route(method, path, Vec::new(), handler);
        self
    }

    pub fn route_with_middleware<H: Handler>(
        &mut self,
        method: Method,
        path: &str,
        middlewares: Vec<Rc<dyn Middleware>>,
        handler: H,
    ) -> &mut Self {
        self.router.add_route(method, path, middlewares, handler);
        self
    }

    /// Dispatch a [`Request`] directly through the router (bypassing UDP/QUIC).
    pub async fn handle(&self, req: Request) -> Response {
        self.router.dispatch(req).await
    }

    /// Build a `monoio` runtime (`io_uring` with automatic `epoll` fallback) and serve HTTP/3.
    pub fn serve(self) {
        let mut rt = monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
            .enable_timer()
            .build()
            .expect("failed to build monoio runtime");

        rt.block_on(async move {
            if let Err(err) = self.serve_until(ShutdownHandle::default()).await {
                eprintln!("[thrash] server error: {err}");
            }
        });
    }

    /// Bind the UDP socket immediately and spawn the HTTP/3 event loop onto the active `monoio` runtime.
    pub fn start(self) -> io::Result<ServerHandle> {
        let (socket, local_addr, ctx) = self.prepare_server()?;
        let shutdown = ShutdownHandle::default();
        let drained = ShutdownHandle::default();
        let shutdown_bg = shutdown.clone();
        let drained_bg = drained.clone();

        monoio::spawn(async move {
            run_server_loop(socket, local_addr, ctx, shutdown_bg).await;
            drained_bg.shutdown();
        });

        Ok(ServerHandle {
            local_addr,
            shutdown,
            drained,
        })
    }

    /// Run the HTTP/3 server on the current `monoio` runtime until `shutdown` triggers and streams drain.
    pub async fn serve_until(self, shutdown: ShutdownHandle) -> io::Result<()> {
        let (socket, local_addr, ctx) = self.prepare_server()?;
        eprintln!("[thrash] HTTP/3 (QUIC) listening on https://{local_addr}");
        run_server_loop(socket, local_addr, ctx, shutdown).await;
        Ok(())
    }

    fn prepare_server(self) -> io::Result<(UdpSocket, SocketAddr, ServerCtx)> {
        let socket = UdpSocket::bind(&self.addr)?;
        let local_addr = socket.local_addr()?;
        let quic_cfg = build_server_quic_config(self.tls_paths.as_ref())?;
        let h3_cfg = quiche::h3::Config::new().map_err(io::Error::other)?;
        let ctx = ServerCtx {
            quic_cfg,
            h3_cfg,
            router: Rc::new(self.router),
            max_body_size: self.max_body_size,
        };
        Ok((socket, local_addr, ctx))
    }
}

// ---------------------------------------------------------------------------
// QUIC + HTTP/3 single-threaded event loop on `monoio`
// ---------------------------------------------------------------------------

struct ServerCtx {
    quic_cfg: quiche::Config,
    h3_cfg: quiche::h3::Config,
    router: Rc<Router>,
    max_body_size: usize,
}

struct PendingReq {
    headers: Vec<quiche::h3::Header>,
    body: Vec<u8>,
}

struct OutStream {
    stream_id: u64,
    headers: Option<Vec<quiche::h3::Header>>,
    body: Vec<u8>,
    offset: usize,
}

struct ClientConn {
    quic: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
    peer_addr: SocketAddr,
    pending_reqs: HashMap<u64, PendingReq>,
    out_streams: VecDeque<OutStream>,
    next_goaway_id: u64,
    goaway_sent: bool,
}

impl ClientConn {
    fn new(quic: quiche::Connection, peer_addr: SocketAddr) -> Self {
        Self {
            quic,
            h3: None,
            peer_addr,
            pending_reqs: HashMap::new(),
            out_streams: VecDeque::new(),
            next_goaway_id: 0,
            goaway_sent: false,
        }
    }

    fn enqueue_response(&mut self, stream_id: u64, resp: Response) {
        let (headers, body) = resp.into_h3_parts();
        self.out_streams.push_back(OutStream {
            stream_id,
            headers: Some(headers),
            body,
            offset: 0,
        });
        self.flush_out_streams();
    }

    fn flush_out_streams(&mut self) {
        let Some(h3) = self.h3.as_mut() else { return };
        let count = self.out_streams.len();
        for _ in 0..count {
            let Some(mut item) = self.out_streams.pop_front() else {
                break;
            };

            if let Some(hdrs) = item.headers.take() {
                match h3.send_response(&mut self.quic, item.stream_id, &hdrs, item.body.is_empty())
                {
                    Ok(()) if item.body.is_empty() => continue,
                    Ok(()) => {}
                    Err(quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done) => {
                        item.headers = Some(hdrs);
                        self.out_streams.push_back(item);
                        continue;
                    }
                    Err(_) => continue,
                }
            }

            loop {
                let remaining = &item.body[item.offset..];
                match h3.send_body(&mut self.quic, item.stream_id, remaining, true) {
                    Ok(written) => {
                        item.offset += written;
                        if item.offset >= item.body.len() {
                            break;
                        }
                    }
                    Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                        self.out_streams.push_back(item);
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn flush_quic_sends(
    socket: &UdpSocket,
    conn: &mut quiche::Connection,
    mut buf: Vec<u8>,
) -> Vec<u8> {
    while let Ok((len, send_info)) = conn.send(&mut buf) {
        let (_, returned) = socket.send_to(buf.slice(..len), send_info.to).await;
        buf = returned.into_inner();
    }
    buf
}

async fn run_server_loop(
    socket: UdpSocket,
    local_addr: SocketAddr,
    mut ctx: ServerCtx,
    shutdown: ShutdownHandle,
) {
    let mut conns: HashMap<ConnKey, ClientConn> = HashMap::new();
    let (resp_tx, mut resp_rx) = unbounded::channel::<CompletedResp>();
    let mut recv_buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let mut send_buf = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut body_buf = vec![0u8; 16 * 1024];
    let mut canceller = Canceller::new();
    let mut in_flight = 0usize;
    let mut draining = false;
    let mut drain_deadline: Option<Instant> = None;

    loop {
        if !draining && shutdown.is_triggered() {
            draining = true;
        }

        let work_done = in_flight == 0
            && conns
                .values()
                .all(|c| c.pending_reqs.is_empty() && c.out_streams.is_empty());

        if draining && work_done {
            if conns.is_empty() {
                break;
            }
            let deadline =
                *drain_deadline.get_or_insert_with(|| Instant::now() + Duration::from_millis(100));
            if Instant::now() >= deadline {
                break;
            }
        } else {
            drain_deadline = None;
        }

        let mut pkt: Option<(usize, SocketAddr)> = None;
        let mut first_resp: Option<CompletedResp> = resp_rx.try_recv().ok();
        let quic_timeout = conns.values().filter_map(|c| c.quic.timeout()).min();
        let drain_timeout =
            drain_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
        let next_timeout = match (quic_timeout, drain_timeout) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        if first_resp.is_none() && !next_timeout.is_some_and(|d| d.is_zero()) {
            let mut recv = pin!(socket.cancelable_recv_from(recv_buf, canceller.handle()));
            let mut timer = pin!(async {
                match next_timeout {
                    Some(t) => monoio::time::sleep(t).await,
                    None => std::future::pending().await,
                }
            });
            let is_draining = draining;
            let shutdown_ref = &shutdown;
            let mut stop = pin!(async move {
                if is_draining {
                    std::future::pending().await
                } else {
                    shutdown_ref.wait().await;
                }
            });

            monoio::select! {
                (res, buf) = &mut recv => { recv_buf = buf; pkt = res.ok(); }
                msg = resp_rx.recv() => {
                    first_resp = msg;
                    canceller = canceller.cancel();
                    let (res, buf) = recv.await;
                    recv_buf = buf;
                    pkt = res.ok();
                }
                () = &mut timer => {
                    canceller = canceller.cancel();
                    let (res, buf) = recv.await;
                    recv_buf = buf;
                    pkt = res.ok();
                }
                () = &mut stop => {
                    draining = true;
                    canceller = canceller.cancel();
                    let (res, buf) = recv.await;
                    recv_buf = buf;
                    pkt = res.ok();
                }
            }
        }

        if let Some((len, peer_addr)) = pkt {
            send_buf = process_inbound_datagram(
                &socket,
                local_addr,
                peer_addr,
                &mut recv_buf[..len],
                send_buf,
                &mut body_buf,
                &mut ctx,
                &mut conns,
                &resp_tx,
                draining,
                &mut in_flight,
            )
            .await;
        }

        for (scid, stream_id, resp) in
            first_resp.into_iter().chain(std::iter::from_fn(|| resp_rx.try_recv().ok()))
        {
            in_flight = in_flight.saturating_sub(1);
            if let Some(conn) = conns.get_mut(&scid) {
                conn.enqueue_response(stream_id, resp);
            }
        }

        for conn in conns.values_mut() {
            if draining
                && !conn.goaway_sent
                && let Some(h3) = conn.h3.as_mut()
                && h3.send_goaway(&mut conn.quic, conn.next_goaway_id).is_ok()
            {
                conn.goaway_sent = true;
            }
            if conn.quic.timeout().is_some_and(|d| d.is_zero()) {
                conn.quic.on_timeout();
            }
            if !conn.out_streams.is_empty() {
                conn.flush_out_streams();
            }
            send_buf = flush_quic_sends(&socket, &mut conn.quic, send_buf).await;
        }

        conns.retain(|_, c| !c.quic.is_closed());
    }

    for conn in conns.values_mut() {
        let _ = conn.quic.close(true, 0x00, b"shutdown");
        send_buf = flush_quic_sends(&socket, &mut conn.quic, send_buf).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_inbound_datagram(
    socket: &UdpSocket,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    pkt: &mut [u8],
    mut send_buf: Vec<u8>,
    body_buf: &mut [u8],
    ctx: &mut ServerCtx,
    conns: &mut HashMap<ConnKey, ClientConn>,
    resp_tx: &unbounded::Tx<CompletedResp>,
    draining: bool,
    in_flight: &mut usize,
) -> Vec<u8> {
    let Ok(hdr) = quiche::Header::from_slice(pkt, CONN_ID_LEN) else {
        return send_buf;
    };

    let key: ConnKey = if let Ok(dcid) = ConnKey::try_from(hdr.dcid.as_ref())
        && conns.contains_key(&dcid)
    {
        dcid
    } else if hdr.ty == quiche::Type::Initial && !draining && conns.len() < MAX_ACTIVE_CONNS {
        if !quiche::version_is_supported(hdr.version) {
            if let Ok(len) = quiche::negotiate_version(&hdr.scid, &hdr.dcid, &mut send_buf) {
                let (_, returned) = socket.send_to(send_buf.slice(..len), peer_addr).await;
                send_buf = returned.into_inner();
            }
            return send_buf;
        }

        let mut scid = [0u8; CONN_ID_LEN];
        if boring::rand::rand_bytes(&mut scid).is_err() {
            return send_buf;
        }
        let Ok(quic) = quiche::accept(
            &ConnectionId::from_ref(&scid),
            None,
            local_addr,
            peer_addr,
            &mut ctx.quic_cfg,
        ) else {
            return send_buf;
        };
        conns.insert(scid, ClientConn::new(quic, peer_addr));
        scid
    } else {
        return send_buf;
    };

    let Some(conn) = conns.get_mut(&key) else {
        return send_buf;
    };
    conn.peer_addr = peer_addr;

    if conn
        .quic
        .recv(
            pkt,
            quiche::RecvInfo {
                to: local_addr,
                from: peer_addr,
            },
        )
        .is_err()
    {
        return send_buf;
    }

    if (conn.quic.is_in_early_data() || conn.quic.is_established()) && conn.h3.is_none() {
        conn.h3 = quiche::h3::Connection::with_transport(&mut conn.quic, &ctx.h3_cfg).ok();
    }

    conn.flush_out_streams();

    let mut ready_streams = Vec::new();
    let mut overflow_streams = Vec::new();

    if let Some(h3) = conn.h3.as_mut() {
        loop {
            match h3.poll(&mut conn.quic) {
                Ok((stream_id, Event::Headers { list, .. })) => {
                    if stream_id.is_multiple_of(4) {
                        conn.next_goaway_id =
                            conn.next_goaway_id.max(stream_id.saturating_add(4));
                    }
                    let declared_overflow = list
                        .iter()
                        .find(|h| h.name().eq_ignore_ascii_case(b"content-length"))
                        .and_then(|h| std::str::from_utf8(h.value()).ok())
                        .and_then(|s| s.parse::<usize>().ok())
                        .is_some_and(|cl| cl > ctx.max_body_size);

                    if declared_overflow {
                        overflow_streams.push(stream_id);
                    } else {
                        conn.pending_reqs.insert(
                            stream_id,
                            PendingReq {
                                headers: list,
                                body: Vec::new(),
                            },
                        );
                    }
                }
                Ok((stream_id, Event::Data)) => {
                    while let Ok(read) = h3.recv_body(&mut conn.quic, stream_id, body_buf) {
                        if let Some(req) = conn.pending_reqs.get_mut(&stream_id) {
                            if req.body.len() + read > ctx.max_body_size {
                                conn.pending_reqs.remove(&stream_id);
                                overflow_streams.push(stream_id);
                                break;
                            }
                            req.body.extend_from_slice(&body_buf[..read]);
                        }
                    }
                }
                Ok((stream_id, Event::Finished)) => {
                    if let Some(pending) = conn.pending_reqs.remove(&stream_id) {
                        ready_streams.push((stream_id, pending));
                    }
                }
                Ok((stream_id, Event::Reset(_))) => {
                    conn.pending_reqs.remove(&stream_id);
                    conn.out_streams.retain(|s| s.stream_id != stream_id);
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(_) => break,
            }
        }
    }

    for stream_id in overflow_streams {
        // RFC 9114 §4.1.1: tell peer to stop uploading remaining body with H3_NO_ERROR (0x0100).
        let _ = conn
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, 0x0100);
        conn.enqueue_response(stream_id, Response::new(413, "Payload Too Large"));
    }

    for (stream_id, pending) in ready_streams {
        let req = Request::from_h3(&pending.headers, pending.body, Some(conn.peer_addr));
        let router = ctx.router.clone();
        let resp_tx = resp_tx.clone();
        *in_flight += 1;
        monoio::spawn(async move {
            let resp = router.dispatch(req).await;
            let _ = resp_tx.send((key, stream_id, resp));
        });
    }

    send_buf
}

// ---------------------------------------------------------------------------
// Server TLS configuration (PEM files OR zero-disk in-memory self-signed ECDSA)
// ---------------------------------------------------------------------------

fn build_server_quic_config(tls_paths: Option<&(PathBuf, PathBuf)>) -> io::Result<quiche::Config> {
    let mut cfg = match tls_paths {
        Some((cert, key)) => {
            let cert_str = cert
                .to_str()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 cert path"))?;
            let key_str = key
                .to_str()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 key path"))?;
            let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION).map_err(io::Error::other)?;
            c.load_cert_chain_from_pem_file(cert_str)
                .map_err(io::Error::other)?;
            c.load_priv_key_from_pem_file(key_str)
                .map_err(io::Error::other)?;
            c
        }
        None => {
            let ssl_ctx = build_ephemeral_ssl_ctx().map_err(io::Error::other)?;
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl_ctx)
                .map_err(io::Error::other)?
        }
    };

    cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .map_err(io::Error::other)?;
    cfg.set_max_idle_timeout(30_000);
    cfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    cfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    cfg.set_initial_max_data(16 * 1024 * 1024);
    cfg.set_initial_max_stream_data_bidi_local(4 * 1024 * 1024);
    cfg.set_initial_max_stream_data_bidi_remote(4 * 1024 * 1024);
    cfg.set_initial_max_stream_data_uni(2 * 1024 * 1024);
    cfg.set_initial_max_streams_bidi(128);
    cfg.set_initial_max_streams_uni(128);
    cfg.set_disable_active_migration(true);
    Ok(cfg)
}

fn build_ephemeral_ssl_ctx() -> Result<SslContextBuilder, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let pkey = PKey::from_ec_key(EcKey::generate(&group)?)?;

    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost")?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&pkey)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(365)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    let bc = BasicConstraints::new().build()?;
    builder.append_extension(&bc)?;
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .ip("::1")
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(&san)?;
    builder.sign(&pkey, MessageDigest::sha256())?;

    let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
    ctx.set_certificate(&builder.build())?;
    ctx.set_private_key(&pkey)?;
    ctx.check_private_key()?;
    Ok(ctx)
}
