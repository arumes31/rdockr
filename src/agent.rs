//! `rdockr agent`: serves the local Docker socket over mutual TLS so an rdockr server can add the
//! host as an ordinary `tcp://` environment (TLS + client certificate), stacks included.
//! Only clients from Tailscale and private networks may connect (AGENT_ALLOW overrides), and the
//! first client certificate that connects is pinned: from then on only that master is served.
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};

/// Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48), RFC 1918, loopback and IPv6 ULA.
const DEFAULT_ALLOW: &str = "100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,fd7a:115c:a1e0::/48,fc00::/7,::1/128";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Net(IpAddr, u8);

pub fn parse_nets(s: &str) -> Result<Vec<Net>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (ip, len) = p.split_once('/').unwrap_or((p, ""));
            let ip: IpAddr = ip.parse().map_err(|_| format!("bad address {p}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = if len.is_empty() {
                max
            } else {
                len.parse().map_err(|_| format!("bad prefix {p}"))?
            };
            if len > max {
                return Err(format!("bad prefix {p}"));
            }
            Ok(Net(ip, len))
        })
        .collect()
}

pub fn allowed(nets: &[Net], ip: IpAddr) -> bool {
    // IPv4 clients on a dual-stack socket arrive as ::ffff:a.b.c.d.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(a) => (u32::from(a) as u128) << 96,
        IpAddr::V6(a) => u128::from(a),
    };
    nets.iter().any(|Net(n, len)| {
        n.is_ipv4() == ip.is_ipv4() && {
            let mask = if *len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(*len))
            };
            bits(*n) & mask == bits(ip) & mask
        }
    })
}

pub fn fingerprint(cert: &[u8]) -> String {
    crate::agentsign::hex(&Sha256::digest(cert))
}

/// Normalizes and validates a SHA-256 certificate fingerprint (optional `sha256:` prefix and
/// colons stripped, lowercase, exactly 64 ASCII hex chars).
pub fn normalize_fingerprint(s: &str) -> Result<String, String> {
    let s = s.trim();
    let s = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s);
    let hex: String = s.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a 64-character SHA-256 hex fingerprint".into());
    }
    Ok(hex.to_ascii_lowercase())
}

/// Asks every client for a certificate and checks it proves the key; who it is gets decided by
/// the pin after the handshake.
#[derive(Debug)]
struct AnyClient(Arc<rustls::crypto::CryptoProvider>);

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// In-memory + atomic on-disk master certificate pin (no TOCTOU race or per-connection disk read).
pub struct Pin {
    file: PathBuf,
    current: Mutex<Option<String>>,
}

impl Pin {
    pub fn load(file: PathBuf) -> Self {
        let initial = match std::fs::read_to_string(&file) {
            Ok(s) => {
                let t = s.trim().to_ascii_lowercase();
                if t.is_empty() {
                    panic!("pin file {} is empty", file.display());
                }
                Some(t)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("cannot read pin file {}: {e}", file.display()),
        };
        Self {
            file,
            current: Mutex::new(initial),
        }
    }

    pub fn check(&self, fp: &str) -> bool {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pinned) = guard.as_deref() {
            return crate::api::auth::constant_time_eq(pinned.as_bytes(), fp.as_bytes());
        }
        if let Err(e) = crate::tunnel::write_private(&self.file, fp) {
            eprintln!("agent: cannot write pin {}: {e}", self.file.display());
            return false;
        }
        println!("agent: locked to master {fp}");
        *guard = Some(fp.to_string());
        true
    }

    pub fn is_pinned(&self) -> bool {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

fn load_or_create_cert(dir: &Path) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let (c, k) = (dir.join("agent-cert.pem"), dir.join("agent-key.pem"));
    if !c.exists() || !k.exists() {
        // The names and IPs rdockr dials; it trusts this certificate as the agent's CA.
        let san = std::env::var("AGENT_SAN").unwrap_or_else(|_| "rdockr-agent,localhost".into());
        let names = san
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let ck = rcgen::generate_simple_self_signed(names.collect::<Vec<_>>())
            .expect("generate agent certificate");
        crate::tunnel::write_private(&k, &ck.signing_key.serialize_pem()).expect("write agent key");
        std::fs::write(&c, ck.cert.pem()).expect("write agent cert");
    }
    let certs = CertificateDer::pem_file_iter(&c)
        .expect("read agent cert")
        .collect::<Result<Vec<_>, _>>()
        .expect("parse agent cert");
    let key = PrivateKeyDer::from_pem_file(&k).expect("read agent key");
    (certs, key)
}

pub async fn run() {
    let dir = PathBuf::from(std::env::var("RDOCKR_DATA").unwrap_or_else(|_| "./data".into()));
    std::fs::create_dir_all(&dir).expect("create data dir");
    let nets = parse_nets(&std::env::var("AGENT_ALLOW").unwrap_or_else(|_| DEFAULT_ALLOW.into()))
        .expect("AGENT_ALLOW");
    let listen = std::env::var("AGENT_LISTEN").unwrap_or_else(|_| "[::]:9001".into());
    let sock = std::env::var("AGENT_DOCKER_SOCK").unwrap_or_else(|_| "/var/run/docker.sock".into());
    let pin_path = dir.join("master.pin");
    let pin = Arc::new(Pin::load(pin_path.clone()));
    // Pre-pin from the environment so nobody can race the master to the first connection.
    match std::env::var("AGENT_MASTER_FINGERPRINT") {
        Ok(fp) if !fp.trim().is_empty() => {
            let norm = normalize_fingerprint(&fp)
                .unwrap_or_else(|e| panic!("AGENT_MASTER_FINGERPRINT: {e}"));
            if !pin.check(&norm) {
                panic!(
                    "AGENT_MASTER_FINGERPRINT differs from the pinned master in {}",
                    pin_path.display()
                );
            }
        }
        _ if !pin.is_pinned() => eprintln!(
            "agent: WARNING no AGENT_MASTER_FINGERPRINT; the first allowed client to connect becomes the master"
        ),
        _ => {}
    }
    let l = bind(&listen).await;
    println!(
        "agent: serving {sock} on {}, allowed: {nets:?}",
        l.local_addr().unwrap()
    );
    serve(l, nets, acceptor(&dir), sock, pin).await
}

/// `[::]` fails where IPv6 is disabled; fall back to IPv4 on the same port.
async fn bind(listen: &str) -> tokio::net::TcpListener {
    match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => match listen.strip_prefix("[::]:") {
            Some(port) => tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
                .await
                .unwrap_or_else(|e4| {
                    panic!("bind agent on {listen}: {e}; on 0.0.0.0:{port}: {e4}")
                }),
            None => panic!("bind agent on {listen}: {e}"),
        },
    }
}

fn acceptor(dir: &Path) -> tokio_rustls::TlsAcceptor {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (certs, key) = load_or_create_cert(dir);
    let cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_client_cert_verifier(Arc::new(AnyClient(provider)))
        .with_single_cert(certs, key)
        .expect("tls config");
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

async fn serve(
    l: tokio::net::TcpListener,
    nets: Vec<Net>,
    tls: tokio_rustls::TlsAcceptor,
    sock: String,
    pin: Arc<Pin>,
) {
    loop {
        let (tcp, peer) = match l.accept().await {
            Ok(a) => a,
            Err(_) => {
                // e.g. out of file handles: don't spin the CPU while it lasts.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        if !allowed(&nets, peer.ip()) {
            eprintln!("agent: refused {peer}: address not allowed");
            continue;
        }
        let (tls, sock, pin) = (tls.clone(), sock.clone(), pin.clone());
        tokio::spawn(async move {
            let hs =
                tokio::time::timeout(std::time::Duration::from_secs(10), tls.accept(tcp)).await;
            let Ok(Ok(mut stream)) = hs else { return };
            let fp = match stream.get_ref().1.peer_certificates() {
                Some([c, ..]) => fingerprint(c),
                _ => return,
            };
            if !pin.check(&fp) {
                eprintln!("agent: refused {peer}: not the pinned master");
                return;
            }
            // Raw byte splice: exec, attach and log streams work as on the socket itself.
            match tokio::net::UnixStream::connect(&sock).await {
                Ok(mut docker) => {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut docker).await;
                }
                Err(e) => eprintln!("agent: cannot connect to {sock}: {e}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allow_list_admits_tailscale_and_private_only() {
        let n = parse_nets(DEFAULT_ALLOW).unwrap();
        for ok in [
            "100.113.20.124",
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.5",
            "fd7a:115c:a1e0::1",
            "::ffff:100.64.0.1",
        ] {
            assert!(allowed(&n, ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "2001:db8::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!allowed(&n, bad.parse().unwrap()), "{bad}");
        }
        assert!(parse_nets("10.0.0.0/33").is_err());
    }

    #[test]
    fn fingerprint_normalization() {
        let raw = "4A:C9:E3:DC:37:BA:63:6C:2E:5A:2B:46:B4:81:D3:5C:05:89:94:C9:C2:2F:9D:55:F5:D9:15:C4:01:86:01:A5";
        let want = "4ac9e3dc37ba636c2e5a2b46b481d35c058994c9c22f9d55f5d915c4018601a5";
        assert_eq!(normalize_fingerprint(raw).unwrap(), want);
        assert_eq!(
            normalize_fingerprint(&format!("sha256:{raw}")).unwrap(),
            want
        );
        assert!(normalize_fingerprint("short").is_err());
        assert!(normalize_fingerprint(&format!("{}z", &want[..63])).is_err());
    }

    #[test]
    fn first_master_is_pinned() {
        let d = std::env::temp_dir().join(format!("pin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let pin = Pin::load(d.join("master.pin"));
        assert!(pin.check("aa"));
        assert!(pin.check("aa"));
        assert!(!pin.check("bb"));
        let reloaded = Pin::load(d.join("master.pin"));
        assert!(reloaded.check("aa"));
        assert!(!reloaded.check("bb"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn serves_only_the_pinned_master() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = std::env::temp_dir().join(format!("agent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        // Fake engine: echoes what it gets.
        let sock = d.join("docker.sock");
        let ul = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ul.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let nets = parse_nets("127.0.0.0/8").unwrap();
        let tls = acceptor(&d);
        let ca = std::fs::read(d.join("agent-cert.pem")).unwrap();
        let pin = Arc::new(Pin::load(d.join("master.pin")));
        tokio::spawn(serve(l, nets, tls, sock.to_string_lossy().into(), pin));
        let client = |name: &str| {
            let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
            crate::kube::tls_connector(&crate::kube::Creds {
                token: None,
                ca: Some(ca.clone()),
                cert: Some(ck.cert.pem().into_bytes()),
                key: Some(ck.signing_key.serialize_pem().into_bytes()),
                insecure: false,
            })
            .unwrap()
        };
        let echo = |c: tokio_rustls::TlsConnector| async move {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut s = c.connect(name, tcp).await.ok()?;
            s.write_all(b"ping").await.ok()?;
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.ok()?;
            Some(b)
        };
        let master = client("master");
        assert_eq!(
            echo(master.clone()).await,
            Some(*b"ping"),
            "first client is pinned and served"
        );
        assert_eq!(
            echo(master).await,
            Some(*b"ping"),
            "pinned master is served again"
        );
        assert_eq!(
            echo(client("intruder")).await,
            None,
            "another certificate is refused"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
