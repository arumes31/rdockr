//! Edge reverse tunnel: a chisel-compatible server (SSH over websocket, subprotocol `chisel-v3`).
//! When a proxy request targets an Edge environment, a tunnel is
//! opened: the next status poll answers `REQUIRED` with a port and per-environment credentials
//! (encrypted with the agent's Edge ID), the agent dials this server and asks for the reverse
//! remote `R:<port>:<agent api>`, and requests to `127.0.0.1:<port>` reach the agent API.
use crate::agentsign::hex;
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use axum::{
    Router,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use md5::{Digest, Md5};
use p256::elliptic_curve::sec1::ToSec1Point;
use russh::keys::ssh_key::private::{EcdsaKeypair, KeypairData};
use russh::server::{Auth, Handle, Session};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

/// Default `--tunnel-port`.
pub const PORT: u16 = 8000;
/// A tunnel closes after this long without proxy activity.
const ACTIVE_TIMEOUT: Duration = Duration::from_secs(270);

struct Tunnel {
    port: u16,
    user: String,
    pass: String,
    /// Encrypted once: the nonce is random, a new one per poll would change the poll ETag.
    credentials: String,
    last: Instant,
    /// Proxied streams open right now: a tunnel in use never idles out.
    active: Arc<AtomicUsize>,
    /// Pre-bound loopback listener held from `open()` until the first agent session converts it,
    /// preventing TOCTOU port theft.
    pending_listener: Option<std::net::TcpListener>,
    /// Shared across reconnects so rebinding never hits EADDRINUSE.
    bound_listener: Option<Arc<tokio::net::TcpListener>>,
    ready: Arc<AtomicBool>,
    notify: Arc<Notify>,
    /// The agent session (and its reverse-port listener), ended when the tunnel goes away.
    session: Option<(Handle, tokio::task::AbortHandle)>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        stop_session(self.session.take());
    }
}

fn stop_session(session: Option<(Handle, tokio::task::AbortHandle)>) {
    if let Some((h, l)) = session {
        l.abort();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = h
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "tunnel closed".into(),
                        "".into(),
                    )
                    .await;
            });
        }
    }
}

/// Decrements `active` even if the spawned copy task panics.
struct ActiveGuard(Arc<AtomicUsize>);
impl ActiveGuard {
    fn new(a: Arc<AtomicUsize>) -> Self {
        a.fetch_add(1, Ordering::SeqCst);
        Self(a)
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Drops the tunnel of a deleted environment: its credentials stop working and its listener stops.
pub fn close(id: i64) {
    TUNNELS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
}

impl Tunnel {
    fn expired(&self) -> bool {
        self.last.elapsed() >= ACTIVE_TIMEOUT && self.active.load(Ordering::SeqCst) == 0
    }
}

struct Keys {
    ssh: russh::keys::PrivateKey,
    fingerprint: String,
}

static TUNNELS: LazyLock<Mutex<HashMap<i64, Tunnel>>> = LazyLock::new(Default::default);
static KEYS: LazyLock<Keys> = LazyLock::new(load_keys);

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("os random");
    b
}

/// A P-256 key stored as a hex scalar under the data directory, created on first use.
fn p256_key(name: &str) -> p256::SecretKey {
    let path = crate::api::common::data_dir().join(name);
    match std::fs::read_to_string(&path) {
        Ok(s) => {
            let trimmed = s.trim();
            if !trimmed.len().is_multiple_of(2) {
                panic!("tunnel key {} is corrupt", path.display());
            }
            (0..trimmed.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(trimmed.get(i..i + 2)?, 16).ok())
                .collect::<Option<Vec<u8>>>()
                .and_then(|b| p256::SecretKey::from_slice(&b).ok())
                .unwrap_or_else(|| panic!("tunnel key {} is invalid", path.display()))
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            panic!("cannot read tunnel key {}: {e}", path.display())
        }
        Err(_) => {
            let k = loop {
                if let Ok(k) = p256::SecretKey::from_slice(&random::<32>()) {
                    break k;
                }
            };
            let _ = std::fs::create_dir_all(path.parent().unwrap());
            write_private(&path, &hex(&k.to_bytes()))
                .unwrap_or_else(|e| panic!("write tunnel key {}: {e}", path.display()));
            k
        }
    }
}

/// Atomically writes `s` to `path` with mode `0600` (on Unix) via temp file + sync + rename.
pub(crate) fn write_private(path: &std::path::Path, s: &str) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        uuid::Uuid::new_v4().simple()
    ));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let res = (|| {
        let mut f = o.open(&tmp)?;
        f.write_all(s.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn load_keys() -> Keys {
    let sk = p256_key("chisel_private_key");
    let kp = EcdsaKeypair::NistP256 {
        public: sk.public_key().to_sec1_point(false),
        private: sk.into(),
    };
    let ssh = russh::keys::PrivateKey::new(KeypairData::Ecdsa(kp), "").expect("ssh key");
    let fingerprint = base64::engine::general_purpose::STANDARD
        .encode(sha256(&ssh.public_key().to_bytes().expect("public key")));
    Keys { ssh, fingerprint }
}

fn sha256(b: &[u8]) -> Vec<u8> {
    <sha2::Sha256 as sha2::Digest>::digest(b).to_vec()
}

/// The tunnel server fingerprint put into Edge keys (chisel: base64 of the SHA-256 of the key).
pub fn fingerprint() -> &'static str {
    &KEYS.fingerprint
}

/// AES-256-GCM keyed by hex(md5(key)), nonce||ciphertext||tag.
fn encrypt(data: &[u8], key: &str) -> Vec<u8> {
    let k = hex(&Md5::digest(key));
    let nonce = random::<12>();
    let mut out = nonce.to_vec();
    out.extend(
        Aes256Gcm::new_from_slice(k.as_bytes())
            .expect("32 byte key")
            .encrypt(&nonce.into(), data)
            .expect("encrypt"),
    );
    out
}

/// Status poll answer for an environment: (status, port, credentials).
pub fn status(id: i64) -> (&'static str, u16, String) {
    let mut t = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    match t.get(&id) {
        Some(x) if !x.expired() => ("REQUIRED", x.port, x.credentials.clone()),
        Some(_) => {
            t.remove(&id);
            ("IDLE", 0, String::new())
        }
        None => ("IDLE", 0, String::new()),
    }
}

/// Opens (or keeps) the tunnel of an Edge environment and returns its port plus readiness signals.
fn open(s: &crate::AppState, e: &Value) -> Result<(u16, Arc<AtomicBool>, Arc<Notify>), String> {
    let id = e["Id"].as_i64().unwrap_or(0);
    let mut t = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    // Re-read under the lock: a revoke or delete that lands before `close` runs is seen here,
    // so a stale copy of the environment cannot reopen its tunnel.
    let e = crate::db::get(
        &s.db.lock().unwrap_or_else(|e| e.into_inner()),
        crate::api::endpoints::BUCKET,
        id,
    )
    .ok()
    .flatten()
    .unwrap_or_default();
    let edge_id = e["EdgeID"].as_str().unwrap_or("");
    if id == 0 || edge_id.is_empty() || e["UserTrusted"] != true {
        return Err("cannot open a tunnel for an invalid environment".into());
    }
    t.retain(|_, x| !x.expired());
    if let Some(x) = t.get_mut(&id) {
        x.last = Instant::now();
        return Ok((x.port, x.ready.clone(), x.notify.clone()));
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("bind loopback tunnel port: {err}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("configure loopback tunnel port: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("read loopback tunnel port: {err}"))?
        .port();
    let (user, pass) = (hex(&random::<8>()), hex(&random::<16>()));
    let credentials = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode(encrypt(format!("{user}:{pass}").as_bytes(), edge_id));
    let ready = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    t.insert(
        id,
        Tunnel {
            port,
            user,
            pass,
            credentials,
            last: Instant::now(),
            active: Default::default(),
            pending_listener: Some(listener),
            bound_listener: None,
            ready: ready.clone(),
            notify: notify.clone(),
            session: None,
        },
    );
    Ok((port, ready, notify))
}

/// Opens the tunnel and waits (up to two check-in intervals) until the agent registers its reverse
/// session. Does not probe the loopback port with TCP so it avoids creating dummy SSH channels.
pub async fn addr(s: &crate::AppState, e: &Value) -> Result<String, String> {
    let (port, ready, notify) = open(s, e)?;
    if ready.load(Ordering::Acquire) {
        return Ok(format!("127.0.0.1:{port}"));
    }
    let checkin = e["EdgeCheckinInterval"]
        .as_i64()
        .filter(|&i| i > 0)
        .unwrap_or(5)
        .clamp(1, 300) as u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2 * checkin);
    loop {
        let notified = notify.notified();
        if ready.load(Ordering::Acquire) {
            return Ok(format!("127.0.0.1:{port}"));
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            if ready.load(Ordering::Acquire) {
                return Ok(format!("127.0.0.1:{port}"));
            }
            return Err("unable to open the tunnel".into());
        }
    }
}

/// The chisel tunnel listener (default port 8000).
pub fn router() -> Router {
    Router::new().fallback(ws)
}

async fn ws(
    h: HeaderMap,
    up: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let proto = h
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match up {
        Ok(up) if proto.split(',').any(|p| p.trim() == "chisel-v3") => {
            up.protocols(["chisel-v3"]).on_upgrade(session)
        }
        _ => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

static CONFIG: LazyLock<Arc<russh::server::Config>> = LazyLock::new(|| {
    Arc::new(russh::server::Config {
        server_id: russh::SshId::Standard("SSH-chisel-v3-server".into()),
        keys: vec![KEYS.ssh.clone()],
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    })
});

/// Runs one SSH session over the websocket's binary messages using independent read/write pumps
/// so sustained bidirectional traffic cannot deadlock the 64 KiB duplex buffer.
async fn session(ws: WebSocket) {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (ws_tx, ws_rx) = ws.split();
    let (mut rd, mut wr) = tokio::io::split(ours);
    let inbound = async move {
        let mut ws_rx = ws_rx;
        while let Some(m) = ws_rx.next().await {
            match m {
                Ok(Message::Binary(b)) => {
                    if wr.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        let _ = wr.shutdown().await;
    };
    let outbound = async move {
        let mut ws_tx = ws_tx;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    };
    // run_stream reads the client's SSH id before returning, so it must run beside the pumps.
    let running = async {
        let r = match russh::server::run_stream(CONFIG.clone(), theirs, Agent::default()).await {
            Ok(r) => r.await,
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            eprintln!("tunnel: session ended: {e}");
        }
    };
    tokio::join!(running, inbound, outbound);
}

/// One agent connection: authenticated against an open tunnel, then allowed exactly its reverse port.
#[derive(Default)]
struct Agent {
    port: u16,
    listener: Option<tokio::task::AbortHandle>,
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(l) = &self.listener {
            l.abort();
        }
    }
}

/// The agent's remote target (`host:port` of its API) if the chisel config asks exactly for
/// the reverse port `port`.
fn check_config(data: &[u8], port: u16) -> Option<String> {
    // The agent sends the JSON payload as is (no SSH string length).
    let c: Value = serde_json::from_slice(data).ok()?;
    let [r] = c["Remotes"].as_array()?.as_slice() else {
        return None;
    };
    let ok = r["Reverse"] == true
        && r["LocalPort"].as_str()? == port.to_string()
        && r["Socks"] != true
        && r["Stdio"] != true
        && r["RemoteProto"].as_str().unwrap_or("tcp") == "tcp";
    let target = format!(
        "{}:{}",
        r["RemoteHost"].as_str()?,
        r["RemotePort"].as_str()?
    );
    ok.then_some(target)
}

impl russh::server::Handler for Agent {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let t = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
        match t.values().find(|x| {
            !x.expired() && {
                let u = crate::api::auth::constant_time_eq(x.user.as_bytes(), user.as_bytes());
                u & crate::api::auth::constant_time_eq(x.pass.as_bytes(), password.as_bytes())
            }
        }) {
            Some(x) => {
                self.port = x.port;
                Ok(Auth::Accept)
            }
            None => Ok(Auth::reject()),
        }
    }

    async fn global_request(
        &mut self,
        name: &str,
        data: &[u8],
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        match name {
            "ping" => Ok(true),
            "config" if self.listener.is_none() && self.port != 0 => {
                let Some(remote) = check_config(data, self.port) else {
                    return Ok(false);
                };
                let (l, active, ready, notify, old_session) = {
                    let mut t = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
                    // The tunnel closed while the agent connected.
                    let Some(x) = t.values_mut().find(|x| x.port == self.port && !x.expired())
                    else {
                        return Ok(false);
                    };
                    let l = match &x.bound_listener {
                        Some(existing) => existing.clone(),
                        None => {
                            let std_l = match x.pending_listener.take() {
                                Some(std_l) => std_l,
                                None => return Ok(false),
                            };
                            let Ok(tokio_l) = tokio::net::TcpListener::from_std(std_l) else {
                                return Ok(false);
                            };
                            let arc_l = Arc::new(tokio_l);
                            x.bound_listener = Some(arc_l.clone());
                            arc_l
                        }
                    };
                    // Abort and disconnect any previous zombie session before installing the new one.
                    let old = x.session.take();
                    x.last = Instant::now();
                    (l, x.active.clone(), x.ready.clone(), x.notify.clone(), old)
                };
                stop_session(old_session);
                let handle = session.handle();
                let task = tokio::spawn(serve(l, handle.clone(), remote, active));
                let task = task.abort_handle();
                {
                    let mut t = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(x) = t.values_mut().find(|x| x.port == self.port) else {
                        task.abort();
                        return Ok(false);
                    };
                    x.session = Some((handle, task.clone()));
                    ready.store(true, Ordering::Release);
                    notify.notify_waiters();
                }
                self.listener = Some(task);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

async fn serve(
    l: Arc<tokio::net::TcpListener>,
    handle: Handle,
    remote: String,
    active: Arc<AtomicUsize>,
) {
    loop {
        let (mut tcp, _) = match l.accept().await {
            Ok(conn) => conn,
            Err(_) => {
                // Back off on transient accept errors (e.g. EMFILE) instead of killing the tunnel.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (handle, remote, active) = (handle.clone(), remote.clone(), active.clone());
        tokio::spawn(async move {
            if let Ok(ch) = handle
                .channel_open_custom("chisel".into(), remote.into_bytes())
                .await
            {
                let mut s = ch.into_stream();
                let _guard = ActiveGuard::new(active);
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut s).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_stream_keeps_tunnel_alive() {
        let x = Tunnel {
            port: 1,
            user: String::new(),
            pass: String::new(),
            credentials: String::new(),
            last: Instant::now() - ACTIVE_TIMEOUT,
            active: Default::default(),
            pending_listener: None,
            bound_listener: None,
            ready: Default::default(),
            notify: Default::default(),
            session: None,
        };
        assert!(x.expired());
        {
            let _g = ActiveGuard::new(x.active.clone());
            assert!(!x.expired());
        }
        assert!(x.expired());
    }

    #[test]
    fn credentials_decrypt_like_the_agent() {
        let raw = encrypt(b"u:p", "edge-1");
        let k = hex(&Md5::digest("edge-1"));
        let c = Aes256Gcm::new_from_slice(k.as_bytes()).unwrap();
        let (n, ct) = raw.split_at(12);
        let n = &aes_gcm::Nonce::try_from(n).unwrap();
        assert_eq!(c.decrypt(n, ct).unwrap(), b"u:p");
        assert!(c.decrypt(n, &raw[..raw.len() - 1][12..]).is_err());
    }

    #[test]
    fn signature_verifies() {
        let [(_, pk), (_, sig)] = crate::agentsign::legacy_headers();
        assert!(pk.starts_with("3059301306072a8648ce3d0201"));
        let sig = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(sig)
            .unwrap();
        assert_eq!(sig.len(), 64);
        // 32 bytes of SHA-256, standard padded base64.
        assert_eq!(fingerprint().len(), 44);
    }

    #[test]
    fn config_only_for_the_allocated_reverse_port() {
        let cfg = |s: &str| s.as_bytes().to_vec();
        let c = cfg(
            r#"{"Version":"1.11.6","Remotes":[{"LocalHost":"0.0.0.0","LocalPort":"50000","LocalProto":"tcp","RemoteHost":"172.18.0.3","RemotePort":"9001","RemoteProto":"tcp","Socks":false,"Reverse":true,"Stdio":false}]}"#,
        );
        assert_eq!(check_config(&c, 50000).as_deref(), Some("172.18.0.3:9001"));
        assert_eq!(check_config(&c, 50001), None);
        let fwd = cfg(
            r#"{"Remotes":[{"LocalPort":"50000","RemoteHost":"x","RemotePort":"1","Reverse":false}]}"#,
        );
        assert_eq!(check_config(&fwd, 50000), None);
    }

    #[test]
    fn open_needs_a_bound_agent() {
        let s = crate::api::testutil::state(None);
        let put = |e: serde_json::Value| {
            crate::db::put(&s.db.lock().unwrap(), crate::api::endpoints::BUCKET, 77, &e).unwrap()
        };
        let trusted = serde_json::json!({"Id": 77, "EdgeID": "a", "UserTrusted": true});
        put(serde_json::json!({"Id": 77, "EdgeID": ""}));
        assert!(
            open(&s, &trusted).is_err(),
            "stale copy must not win over the stored one"
        );
        put(trusted.clone());
        let (p, _, _) = open(&s, &trusted).unwrap();
        let (st, port, cred) = status(77);
        assert_eq!((st, port), ("REQUIRED", p));
        assert!(!cred.contains(':'));
        assert_eq!(status(78).0, "IDLE");
        close(77);
    }
}
