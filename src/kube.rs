//! Kubernetes API client. A local environment (type 5) reaches the cluster API with the
//! in-cluster service account, or with the kubeconfig at `RDOCKR_KUBECONFIG` when rdockr runs
//! outside the cluster. An agent environment (type 6) reaches `https://{URL}/kubernetes` on the
//! agent, with rdockr's agent signature headers.
use axum::{
    body::Body,
    http::{HeaderMap, Request, Response, StatusCode},
};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REQ_BODY: usize = 10 << 20;
const MAX_RES_BODY: usize = 64 << 20;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Default, Debug, PartialEq, Eq, Hash, Clone)]
pub struct Creds {
    pub token: Option<String>,
    pub ca: Option<Vec<u8>>,
    pub cert: Option<Vec<u8>>,
    pub key: Option<Vec<u8>>,
    pub insecure: bool,
}

#[derive(Clone)]
pub enum Target {
    /// Cluster API base URL and the credentials rdockr itself uses.
    Local { base: String, creds: Creds },
    /// `https://host:port` of an agent; `user_token` makes the agent act as that
    /// service account instead of its own. `fingerprint` pins the agent's leaf TLS certificate
    /// SHA-256 hex unless `insecure` is explicitly enabled (or Edge tunnel uses plain HTTP).
    Agent {
        base: String,
        user_token: Option<String>,
        fingerprint: Option<String>,
        insecure: bool,
    },
}

impl Target {
    /// The same cluster acting as the service account whose bearer token is `token`.
    pub fn as_user(&self, token: &str) -> Target {
        match self {
            // The client certificate must go too: the API server prefers it to the token.
            Target::Local { base, creds } => Target::Local {
                base: base.clone(),
                creds: Creds {
                    token: Some(token.to_string()),
                    ca: creds.ca.clone(),
                    insecure: creds.insecure,
                    ..Default::default()
                },
            },
            Target::Agent {
                base,
                fingerprint,
                insecure,
                ..
            } => Target::Agent {
                base: base.clone(),
                user_token: Some(token.to_string()),
                fingerprint: fingerprint.clone(),
                insecure: *insecure,
            },
        }
    }
}

/// Directory holding `token` and `ca.crt`; the in-cluster default, overridable for tests.
fn sa_dir() -> String {
    std::env::var("RDOCKR_KUBE_SA_DIR")
        .unwrap_or_else(|_| "/var/run/secrets/kubernetes.io/serviceaccount".into())
}

/// The target of a local environment whose stored URL is `url`.
pub fn local(url: &str) -> Result<Target, BoxError> {
    if let Ok(path) = std::env::var("RDOCKR_KUBECONFIG") {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("kubeconfig {path}: {e}"))?;
        let (base, creds) = parse_kubeconfig(&text)?;
        return Ok(Target::Local { base, creds });
    }
    let dir = sa_dir();
    let token = std::fs::read_to_string(format!("{dir}/token"))
        .map_err(|e| format!("service account token: {e}"))?;
    let ca_path = format!("{dir}/ca.crt");
    let ca = match std::fs::read(&ca_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("service account ca.crt: {e}").into()),
    };
    Ok(Target::Local {
        base: url.to_string(),
        creds: Creds {
            token: Some(token.trim().to_string()),
            ca,
            ..Default::default()
        },
    })
}

pub fn agent(url: &str, fingerprint: Option<String>, insecure: bool) -> Target {
    let host = url
        .trim_start_matches("tcp://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    Target::Agent {
        base: format!("https://{host}"),
        user_token: None,
        fingerprint: fingerprint.filter(|s| !s.is_empty()),
        insecure,
    }
}

/// Reads the server and credentials of a kubeconfig's first cluster and user.
/// shortcut: scans flat `key: value` lines (what k3s, kind and `kubectl config view --raw
/// --minify` write) instead of parsing YAML; file-path variants (`certificate-authority:`) and
/// exec plugins are not supported.
pub fn parse_kubeconfig(text: &str) -> Result<(String, Creds), BoxError> {
    use base64::Engine;
    let field = |k: &str| {
        text.lines().find_map(|l| {
            let l = l.trim().trim_start_matches("- ");
            l.strip_prefix(k)
                .and_then(|r| r.strip_prefix(':'))
                .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
        })
    };
    let b64 = |k: &str| -> Result<Option<Vec<u8>>, BoxError> {
        field(k)
            .map(|v| base64::engine::general_purpose::STANDARD.decode(v))
            .transpose()
            .map_err(|e| format!("kubeconfig {k}: {e}").into())
    };
    let server = field("server").ok_or("kubeconfig has no cluster server")?;
    Ok((
        server,
        Creds {
            token: field("token"),
            ca: b64("certificate-authority-data")?,
            cert: b64("client-certificate-data")?,
            key: b64("client-key-data")?,
            insecure: field("insecure-skip-tls-verify").as_deref() == Some("true"),
        },
    ))
}

fn error_response(status: StatusCode, msg: String) -> Response<Body> {
    let body = serde_json::json!({ "message": msg }).to_string();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// Forwards one request (as an administrator) to the cluster API path and streams the answer.
pub async fn forward(t: &Target, path_and_query: &str, req: Request<Body>) -> Response<Body> {
    match try_forward(t, path_and_query, req, "admin").await {
        Ok(r) => r,
        Err(e) => error_response(StatusCode::BAD_GATEWAY, format!("kubernetes proxy: {e}")),
    }
}

/// GETs a cluster API path as rdockr itself and parses the JSON answer; non-2xx is an error.
pub async fn get_json(t: &Target, path: &str) -> Result<serde_json::Value, BoxError> {
    tokio::time::timeout(REQ_TIMEOUT, async {
        let res = try_forward(t, path, Request::new(Body::empty()), "rdockr").await?;
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), MAX_RES_BODY).await?;
        if !status.is_success() {
            return Err(format!("{path}: {status}: {}", String::from_utf8_lossy(&bytes)).into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    })
    .await
    .map_err(|_| -> BoxError { format!("{path}: request timed out").into() })?
}

/// GETs a path as rdockr and returns the status and raw body (for non-JSON answers like `/metrics`).
pub async fn get_raw(t: &Target, path: &str) -> Result<(StatusCode, axum::body::Bytes), BoxError> {
    tokio::time::timeout(REQ_TIMEOUT, async {
        let res = try_forward(t, path, Request::new(Body::empty()), "rdockr").await?;
        let status = res.status();
        Ok((
            status,
            axum::body::to_bytes(res.into_body(), MAX_RES_BODY).await?,
        ))
    })
    .await
    .map_err(|_| -> BoxError { format!("{path}: request timed out").into() })?
}

/// Sends one JSON request as `reason` (agents only) and returns the status and parsed body
/// (Null when empty or not JSON).
pub async fn send(
    t: &Target,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    reason: &str,
) -> Result<(StatusCode, serde_json::Value), BoxError> {
    tokio::time::timeout(REQ_TIMEOUT, async {
        let mut req = Request::builder().method(method);
        if body.is_some() {
            let ct = if method == "PATCH" {
                "application/strategic-merge-patch+json"
            } else {
                "application/json"
            };
            req = req.header("content-type", ct);
        }
        let req = req.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))?;
        let res = try_forward(t, path, req, reason).await?;
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), MAX_RES_BODY).await?;
        Ok((status, serde_json::from_slice(&bytes).unwrap_or_default()))
    })
    .await
    .map_err(|_| -> BoxError { format!("{path}: request timed out").into() })?
}

/// PEM bundle that direct remote agents must chain to; replaces pinning and `TLSSkipVerify`.
pub fn agent_ca_file() -> Option<std::ffi::OsString> {
    std::env::var_os("RDOCKR_KUBE_AGENT_CA_FILE").filter(|p| !p.is_empty())
}

/// Reads the operator's agent roots, fresh each time so the bundle can be rotated in place.
pub fn agent_ca(path: Option<std::ffi::OsString>) -> Result<Option<Creds>, BoxError> {
    let Some(path) = path else { return Ok(None) };
    let ca =
        std::fs::read(path).map_err(|e| format!("cannot read Kubernetes agent CA bundle: {e}"))?;
    Ok(Some(Creds {
        ca: Some(ca),
        ..Default::default()
    }))
}

/// Opens a (TLS) connection to the target; returns the stream, the host header value and the
/// path prefix requests need on that target.
pub async fn connect(t: &Target) -> Result<(Box<dyn Io>, String, String), BoxError> {
    connect_with_agent_ca(t, agent_ca_file()).await
}

async fn connect_with_agent_ca(
    t: &Target,
    ca_file: Option<std::ffi::OsString>,
) -> Result<(Box<dyn Io>, String, String), BoxError> {
    let (base, creds, pin, agent_insecure, base_prefix) = match t {
        Target::Local { base, creds } => (base, Some(creds), None, false, ""),
        Target::Agent {
            base,
            fingerprint,
            insecure,
            ..
        } => (base, None, fingerprint.as_deref(), *insecure, "/kubernetes"),
    };
    let uri: hyper::Uri = base.parse()?;
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("cluster URL must be http:// or https://".into()),
    };
    let host = uri.host().ok_or("cluster URL has no host")?.to_string();
    let bare_host = host.trim_matches(['[', ']']).to_string();
    let is_agent = matches!(t, Target::Agent { .. });
    // Plain HTTP agents exist only behind the Edge tunnel, which listens on loopback.
    if is_agent
        && !tls
        && !bare_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback())
    {
        return Err("unencrypted Kubernetes agents require a local Edge tunnel".into());
    }
    let agent_ca = if is_agent && tls {
        agent_ca(ca_file)?
    } else {
        None
    };
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let prefix = format!("{}{base_prefix}", uri.path().trim_end_matches('/'));
    let authority = format!("{host}:{port}");
    let stream: Box<dyn Io> = tokio::time::timeout(CONNECT_TIMEOUT, async {
        let tcp = tokio::net::TcpStream::connect((bare_host.as_str(), port)).await?;
        if !tls {
            return Ok::<Box<dyn Io>, BoxError>(Box::new(tcp));
        }
        let connector = match creds.or(agent_ca.as_ref()) {
            Some(c) => tls_connector_cached(c, None)?,
            None if agent_insecure => tls_connector_cached(
                &Creds {
                    insecure: true,
                    ..Default::default()
                },
                None,
            )?,
            None => {
                let fp = pin
                    .ok_or("Kubernetes agent has no pinned TLS fingerprint (re-add or enable TLSSkipVerify)")?;
                tls_connector_cached(&Creds::default(), Some(fp))?
            }
        };
        let stream = connector
            .connect(rustls::pki_types::ServerName::try_from(bare_host)?, tcp)
            .await?;
        Ok(Box::new(stream))
    })
    .await
    .map_err(|_| -> BoxError { "timed out connecting to Kubernetes API".into() })??;
    Ok((stream, authority, prefix))
}

/// Sets the request's target credentials: the bearer token for a cluster, the signature
/// headers for an agent. `body` is the exact body sent (agents sign it).
pub fn authorize(
    t: &Target,
    h: &mut HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    reason: &str,
) -> Result<(), BoxError> {
    match t {
        Target::Local { creds, .. } => {
            if let Some(tok) = &creds.token {
                h.insert("authorization", format!("Bearer {tok}").parse()?);
            }
        }
        Target::Agent {
            user_token: Some(tok),
            ..
        } => {
            // The agent acts as this service account, unsigned.
            for (k, v) in crate::agentsign::legacy_headers() {
                h.insert(k, v.parse()?);
            }
            h.insert("X-RdockrAgent-SA-Token", tok.parse()?);
        }
        Target::Agent { .. } => {
            let (path, query) = path_and_query
                .split_once('?')
                .unwrap_or((path_and_query, ""));
            for (k, v) in crate::agentsign::legacy_headers().into_iter().chain(
                crate::agentsign::request_headers(method, path, query, body, reason),
            ) {
                h.insert(k, v.parse()?);
            }
        }
    }
    Ok(())
}

/// Strips hop-by-hop headers (plus any named in `Connection`) and any client-supplied
/// `X-RdockrAgent-*` headers so callers cannot smuggle headers to agents or break framing.
pub fn strip_proxy_headers(h: &mut HeaderMap) {
    let conn_extra: Vec<String> = h
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for k in [
        "cookie",
        "connection",
        "keep-alive",
        "proxy-connection",
        "authorization",
        "upgrade",
        "transfer-encoding",
        "content-length",
        "te",
        "trailer",
    ] {
        h.remove(k);
    }
    for k in conn_extra {
        h.remove(k.as_str());
    }
    for k in h
        .keys()
        .filter(|k| k.as_str().starts_with("x-rdockragent-"))
        .cloned()
        .collect::<Vec<_>>()
    {
        h.remove(k);
    }
}

async fn try_forward(
    t: &Target,
    path_and_query: &str,
    req: Request<Body>,
    reason: &str,
) -> Result<Response<Body>, BoxError> {
    let (mut parts, body) = req.into_parts();
    let (io, authority, prefix) = connect(t).await?;
    let full = format!("{prefix}{path_and_query}");
    // Agents sign the body, so buffer it; kube API request bodies are small manifests.
    let body = axum::body::to_bytes(body, MAX_REQ_BODY).await?;
    parts.uri = full.parse()?;
    let h = &mut parts.headers;
    strip_proxy_headers(h);
    h.insert("host", authority.parse()?);
    authorize(t, h, parts.method.as_str(), &full, &body, reason)?;
    let req = Request::from_parts(parts, Body::from(body));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    Ok(sender.send_request(req).await?.map(Body::new))
}

#[derive(Hash, PartialEq, Eq)]
struct CacheKey {
    creds: Creds,
    pin: Option<String>,
}

static TLS_CACHE: LazyLock<Mutex<HashMap<CacheKey, tokio_rustls::TlsConnector>>> =
    LazyLock::new(Default::default);

fn tls_connector_cached(
    c: &Creds,
    pin: Option<&str>,
) -> Result<tokio_rustls::TlsConnector, BoxError> {
    let key = CacheKey {
        creds: c.clone(),
        pin: pin.map(str::to_ascii_lowercase),
    };
    if let Some(conn) = TLS_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Ok(conn);
    }
    let conn = build_tls_connector(c, key.pin.as_deref())?;
    let mut cache = TLS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= 128 {
        cache.clear();
    }
    cache.insert(key, conn.clone());
    Ok(conn)
}

pub fn tls_connector(c: &Creds) -> Result<tokio_rustls::TlsConnector, BoxError> {
    build_tls_connector(c, None)
}

fn load_system_roots(roots: &mut rustls::RootCertStore) -> Result<(), BoxError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut paths: Vec<String> = Vec::new();
    if let Ok(env) = std::env::var("SSL_CERT_FILE")
        && !env.is_empty()
    {
        paths.push(env);
    }
    paths.extend(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
        .into_iter()
        .map(str::to_string),
    );
    for p in paths {
        if let Ok(bytes) = std::fs::read(&p) {
            for cert in CertificateDer::pem_slice_iter(&bytes) {
                let _ = roots.add(cert?);
            }
            if !roots.is_empty() {
                return Ok(());
            }
        }
    }
    Err("no system root CA bundle found".into())
}

fn build_tls_connector(
    c: &Creds,
    pin: Option<&str>,
) -> Result<tokio_rustls::TlsConnector, BoxError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if c.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
    } else if let Some(fp) = pin {
        let fp = crate::agent::normalize_fingerprint(fp)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerify(provider, fp)))
    } else {
        let mut roots = rustls::RootCertStore::empty();
        if let Some(ca) = &c.ca {
            for cert in CertificateDer::pem_slice_iter(ca) {
                roots.add(cert?)?;
            }
        } else {
            load_system_roots(&mut roots)?;
        }
        if roots.is_empty() {
            return Err("no trusted Kubernetes CA certificates".into());
        }
        builder.with_root_certificates(roots)
    };
    let config = match (&c.cert, &c.key) {
        (Some(cert), Some(key)) => builder.with_client_auth_cert(
            CertificateDer::pem_slice_iter(cert).collect::<Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(key)?,
        )?,
        _ => builder.with_no_client_auth(),
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Pins a Kubernetes agent's leaf certificate SHA-256 fingerprint while still checking signatures.
#[derive(Debug)]
struct PinVerify(Arc<rustls::crypto::CryptoProvider>, String);

impl rustls::client::danger::ServerCertVerifier for PinVerify {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let got = crate::agentsign::hex(&Sha256::digest(end_entity.as_ref()));
        if crate::api::auth::constant_time_eq(got.as_bytes(), self.1.as_bytes()) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "agent certificate fingerprint mismatch: got {got}"
            )))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Accepts any server certificate (`insecure-skip-tls-verify` clusters) while
/// still checking the handshake signatures.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn agent_rejects_unreadable_ca_and_remote_http() {
        let target = agent("127.0.0.1:1234", None, true);
        let missing = Some("/nonexistent/ca.pem".into());
        assert!(connect_with_agent_ca(&target, missing).await.is_err());
        let http = Target::Agent {
            base: "http://192.0.2.1:9001".into(),
            user_token: None,
            fingerprint: None,
            insecure: true,
        };
        assert!(connect_with_agent_ca(&http, None).await.is_err());
    }

    #[tokio::test]
    async fn direct_agent_tls_checks_the_peer() {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::{ffi::OsString, sync::Arc};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let other_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let paths = (
            std::env::temp_dir().join(format!("rdockr-test-{}.pem", uuid::Uuid::new_v4())),
            std::env::temp_dir().join(format!("rdockr-test-{}.pem", uuid::Uuid::new_v4())),
        );
        std::fs::write(&paths.0, cert.cert.pem()).unwrap();
        std::fs::write(&paths.1, other_cert.cert.pem()).unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let peer = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let _ = acceptor.accept(stream).await;
            }
        });
        let result = async {
            let target = agent(&format!("127.0.0.1:{port}"), None, true);
            let trusted = connect_with_agent_ca(&target, Some(OsString::from(&paths.0)))
                .await
                .is_ok();
            let unrelated = connect_with_agent_ca(&target, Some(OsString::from(&paths.1)))
                .await
                .is_ok();
            (trusted, unrelated)
        };
        let observed = tokio::time::timeout(std::time::Duration::from_secs(5), result).await;
        peer.abort();
        let _ = std::fs::remove_file(paths.0);
        let _ = std::fs::remove_file(paths.1);
        assert_eq!(observed.unwrap(), (true, false));
    }

    use super::*;

    #[test]
    fn kubeconfig_fields() {
        let k = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: Q0E=\n    server: https://k3s:6443\n  name: default\nusers:\n- name: default\n  user:\n    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ\n";
        let (server, c) = parse_kubeconfig(k).unwrap();
        assert_eq!(server, "https://k3s:6443");
        assert_eq!(c.ca.as_deref(), Some(&b"CA"[..]));
        assert_eq!(c.cert.as_deref(), Some(&b"CERT"[..]));
        assert_eq!(c.key.as_deref(), Some(&b"KEY"[..]));
        assert_eq!((c.token, c.insecure), (None, false));
        let (_, c) =
            parse_kubeconfig("server: \"https://x\"\ninsecure-skip-tls-verify: true\ntoken: abc\n")
                .unwrap();
        assert_eq!((c.token.as_deref(), c.insecure), (Some("abc"), true));
        assert!(parse_kubeconfig("users: []").is_err());
    }

    #[test]
    fn user_identity() {
        let admin = Target::Local {
            base: "https://k".into(),
            creds: Creds {
                token: Some("admin".into()),
                ca: Some(b"CA".to_vec()),
                cert: Some(b"C".to_vec()),
                key: Some(b"K".to_vec()),
                insecure: false,
            },
        };
        let Target::Local { creds, .. } = admin.as_user("user") else {
            panic!()
        };
        // The client certificate would override the token, so it must go.
        assert_eq!((creds.cert, creds.key), (None, None));
        assert_eq!(
            (creds.token.as_deref(), creds.ca.as_deref()),
            (Some("user"), Some(&b"CA"[..]))
        );
        let mut h = HeaderMap::new();
        authorize(
            &agent("https://10.0.0.1:9001/", None, true).as_user("sa"),
            &mut h,
            "GET",
            "/kubernetes/api",
            b"",
            "admin",
        )
        .unwrap();
        assert_eq!(h["X-RdockrAgent-SA-Token"], "sa");
        assert!(h.contains_key("X-RdockrAgent-Signature"));
        assert!(!h.contains_key("X-RdockrAgent-Privileged-Reason"));
        assert!(!h.contains_key("X-RdockrAgent-Request-Signature"));
        assert!(matches!(
            agent("https://10.0.0.1:9001/", None, true),
            Target::Agent { base, .. } if base == "https://10.0.0.1:9001"
        ));
    }

    #[test]
    fn strip_proxy_headers_removes_agent_and_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert("x-rdockragent-target", "evil".parse().unwrap());
        h.insert("x-rdockragent-sa-token", "spoof".parse().unwrap());
        h.insert("transfer-encoding", "chunked".parse().unwrap());
        h.insert("content-length", "42".parse().unwrap());
        h.insert("connection", "x-custom-hop".parse().unwrap());
        h.insert("x-custom-hop", "gone".parse().unwrap());
        h.insert("accept", "application/json".parse().unwrap());
        strip_proxy_headers(&mut h);
        assert!(!h.contains_key("x-rdockragent-target"));
        assert!(!h.contains_key("x-rdockragent-sa-token"));
        assert!(!h.contains_key("transfer-encoding"));
        assert!(!h.contains_key("content-length"));
        assert!(!h.contains_key("x-custom-hop"));
        assert_eq!(h["accept"], "application/json");
    }

    #[tokio::test]
    async fn connect_preserves_base_path_and_handles_ipv6() {
        use axum::{Router, routing::get};
        let app = Router::new().route("/k8s/clusters/c1/ping", get(|| async { "ok" }));
        let Ok(l) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let t = Target::Local {
            base: format!("http://[::1]:{port}/k8s/clusters/c1/"),
            creds: Creds::default(),
        };
        let (status, body) = get_raw(&t, "/ping").await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn agent_pin_verifies_cert_fingerprint() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let fp = crate::agent::fingerprint(ck.cert.der().as_ref());
        let ok_conn = build_tls_connector(&Creds::default(), Some(&fp)).unwrap();
        let bad_conn = build_tls_connector(&Creds::default(), Some(&"00".repeat(32))).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![ck.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((s, _)) = l.accept().await {
                    let _ = acceptor.accept(s).await;
                }
            }
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let s1 = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        assert!(ok_conn.connect(name.clone(), s1).await.is_ok());
        let s2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        assert!(bad_conn.connect(name, s2).await.is_err());
    }
}
