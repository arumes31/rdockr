//! Edge reverse tunnel: a chisel-compatible server (SSH over websocket, subprotocol `chisel-v3`).
//! When a proxy request targets an Edge environment, a tunnel is
//! opened: the next status poll answers `REQUIRED` with a port and per-environment credentials
//! (encrypted with the agent's Edge ID), the agent dials this server and asks for the reverse
//! remote `R:<port>:<agent api>`, and requests to `127.0.0.1:<port>` reach the agent API.
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use axum::{
    Router,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::Engine;
use md5::{Digest, Md5};
use p256::elliptic_curve::sec1::ToSec1Point;
use russh::keys::ssh_key::private::{EcdsaKeypair, KeypairData};
use russh::server::{Auth, Handle, Session};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    /// The agent session (and its reverse-port listener), ended when the tunnel goes away.
    session: Option<(Handle, tokio::task::AbortHandle)>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some((h, l)) = self.session.take() {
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
}

/// Drops the tunnel of a deleted environment: its credentials stop working and its listener stops.
pub fn close(id: i64) {
    TUNNELS.lock().unwrap().remove(&id);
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A P-256 key stored as a hex scalar under the data directory, created on first use.
fn p256_key(name: &str) -> p256::SecretKey {
    let path = crate::api::common::data_dir().join(name);
    if let Ok(s) = std::fs::read_to_string(&path)
        && let Some(k) = (0..s.trim().len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.trim().get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()
            .and_then(|b| p256::SecretKey::from_slice(&b).ok())
    {
        return k;
    }
    let k = loop {
        if let Ok(k) = p256::SecretKey::from_slice(&random::<32>()) {
            break k;
        }
    };
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    if let Err(e) = write_private(&path, &hex(&k.to_bytes())) {
        eprintln!("tunnel: cannot store {}: {e}", path.display());
    }
    k
}

pub(crate) fn write_private(path: &std::path::Path, s: &str) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(path)?, s.as_bytes())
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

/// `X-RdockrAgent-PublicKey` / `X-RdockrAgent-Signature`, signed with rdockr's one key
/// every agent (Edge or not) pins on first contact.
pub fn agent_headers() -> [(&'static str, String); 2] {
    crate::agentsign::legacy_headers()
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
    let mut t = TUNNELS.lock().unwrap();
    match t.get(&id) {
        Some(x) if !x.expired() => ("REQUIRED", x.port, x.credentials.clone()),
        Some(_) => {
            t.remove(&id);
            ("IDLE", 0, String::new())
        }
        None => ("IDLE", 0, String::new()),
    }
}

/// A random port in 49152..65535, not used by another tunnel and free.
fn unused_port(t: &HashMap<i64, Tunnel>) -> u16 {
    loop {
        let p = 49152 + (u16::from_le_bytes(random::<2>()) % (65535 - 49152));
        if !t.values().any(|x| x.port == p) && std::net::TcpListener::bind(("127.0.0.1", p)).is_ok()
        {
            return p;
        }
    }
}

/// Opens (or keeps) the tunnel of an Edge environment and returns its port.
fn open(s: &crate::AppState, e: &Value) -> Result<u16, String> {
    let id = e["Id"].as_i64().unwrap_or(0);
    let mut t = TUNNELS.lock().unwrap();
    // Re-read under the lock: a revoke or delete that lands before `close` runs is seen here,
    // so a stale copy of the environment cannot reopen its tunnel.
    let e = crate::db::get(&s.db.lock().unwrap(), crate::api::endpoints::BUCKET, id)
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
        return Ok(x.port);
    }
    let (user, pass) = (hex(&random::<8>()), hex(&random::<16>()));
    let credentials = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode(encrypt(format!("{user}:{pass}").as_bytes(), edge_id));
    let port = unused_port(&t);
    t.insert(
        id,
        Tunnel {
            port,
            user,
            pass,
            credentials,
            last: Instant::now(),
            active: Default::default(),
            session: None,
        },
    );
    Ok(port)
}

/// Opens the tunnel and waits (up to two check-in intervals) until
/// the agent's reverse port accepts connections.
pub async fn addr(s: &crate::AppState, e: &Value) -> Result<String, String> {
    let port = open(s, e)?;
    let checkin = e["EdgeCheckinInterval"]
        .as_u64()
        .filter(|&i| i > 0)
        .unwrap_or(5);
    let deadline = Instant::now() + Duration::from_secs(2 * checkin);
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        if Instant::now() > deadline {
            return Err("unable to open the tunnel".into());
        }
        tokio::time::sleep(Duration::from_millis(checkin * 10)).await;
    }
    Ok(format!("127.0.0.1:{port}"))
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
        ..Default::default()
    })
});

/// Runs one SSH session over the websocket's binary messages.
async fn session(mut ws: WebSocket) {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    // run_stream reads the client's SSH id before returning, so it must run beside the pump.
    let running = async {
        let r = match russh::server::run_stream(CONFIG.clone(), theirs, Agent::default()).await {
            Ok(r) => r.await,
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            eprintln!("tunnel: session ended: {e}");
        }
    };
    let (mut rd, mut wr) = tokio::io::split(ours);
    let mut buf = vec![0u8; 32 * 1024];
    let pump = async {
        loop {
            tokio::select! {
                m = ws.recv() => match m {
                    Some(Ok(Message::Binary(b))) => { if wr.write_all(&b).await.is_err() { break } }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                },
                n = rd.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => if ws.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break },
                },
            }
        }
    };
    tokio::select! {
        _ = pump => {}
        _ = running => {}
    }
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
        let t = TUNNELS.lock().unwrap();
        match t.values().find(|x| {
            let u = crate::api::auth::constant_time_eq(x.user.as_bytes(), user.as_bytes());
            u & crate::api::auth::constant_time_eq(x.pass.as_bytes(), password.as_bytes())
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
                // Bound to loopback only, whatever the agent asked for.
                let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", self.port)).await else {
                    return Ok(false);
                };
                let mut t = TUNNELS.lock().unwrap();
                // The tunnel closed while the agent connected.
                let Some(x) = t.values_mut().find(|x| x.port == self.port) else {
                    return Ok(false);
                };
                let handle = session.handle();
                let task = tokio::spawn(serve(l, handle.clone(), remote, x.active.clone()));
                let task = task.abort_handle();
                self.listener = Some(task.clone());
                x.session = Some((handle, task));
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

async fn serve(
    l: tokio::net::TcpListener,
    handle: Handle,
    remote: String,
    active: Arc<AtomicUsize>,
) {
    while let Ok((mut tcp, _)) = l.accept().await {
        let (handle, remote, active) = (handle.clone(), remote.clone(), active.clone());
        tokio::spawn(async move {
            if let Ok(ch) = handle
                .channel_open_custom("chisel".into(), remote.into_bytes())
                .await
            {
                let mut s = ch.into_stream();
                active.fetch_add(1, Ordering::SeqCst);
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut s).await;
                active.fetch_sub(1, Ordering::SeqCst);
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
            session: None,
        };
        assert!(x.expired());
        x.active.fetch_add(1, Ordering::SeqCst);
        assert!(!x.expired());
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
        let [(_, pk), (_, sig)] = agent_headers();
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
        let p = open(&s, &trusted).unwrap();
        let (st, port, cred) = status(77);
        assert_eq!((st, port), ("REQUIRED", p));
        assert!(!cred.contains(':'));
        assert_eq!(status(78).0, "IDLE");
    }
}
