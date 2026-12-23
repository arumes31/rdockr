//! Agent request signing: one ECDSA P-256
//! key pair, kept as `rdockr.key` under RDOCKR_DATA so agents that trusted it keep doing so.
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

struct Keys {
    key: SigningKey,
    /// Hex of the SPKI DER public key, as `X-RdockrAgent-PublicKey` carries it.
    public_hex: String,
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load_or_create(path: &std::path::Path) -> Keys {
    // Only a missing file creates a key: a new key silently breaks every agent that pinned the old one.
    let secret = match std::fs::read_to_string(path) {
        Ok(p) => p256::SecretKey::from_sec1_pem(&p)
            .unwrap_or_else(|e| panic!("agent signing key {} is invalid: {e}", path.display())),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            panic!("cannot read agent signing key {}: {e}", path.display())
        }
        Err(_) => {
            let k = loop {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed).expect("os random");
                if let Ok(k) = p256::SecretKey::from_slice(&seed) {
                    break k;
                }
            };
            let pem = k
                .to_sec1_pem(Default::default())
                .expect("encode agent signing key");
            let _ = std::fs::create_dir_all(path.parent().unwrap());
            crate::tunnel::write_private(path, &pem)
                .unwrap_or_else(|e| panic!("write agent signing key: {e}"));
            k
        }
    };
    let public_hex = hex(secret
        .public_key()
        .to_public_key_der()
        .expect("encode public key")
        .as_bytes());
    Keys {
        key: SigningKey::from(secret),
        public_hex,
    }
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| load_or_create(&crate::api::data_dir().join("rdockr.key")))
}

/// md5("Rdockr-App"), checked with `printf Rdockr-App | md5sum`.
const DIGEST: [u8; 16] = [
    0xbe, 0x55, 0xc3, 0x30, 0x82, 0x38, 0x1b, 0xed, 0x2d, 0x92, 0x63, 0xb1, 0x00, 0xe3, 0x63, 0x74,
];

/// The legacy `X-RdockrAgent-PublicKey` / `X-RdockrAgent-Signature` pair: raw r||s,
/// unpadded base64, over MD5("Rdockr-App") used directly as the prehash (no AGENT_SECRET).
pub fn legacy_headers() -> [(&'static str, String); 2] {
    use base64::Engine;
    let k = keys();
    let sig: Signature = k.key.sign_prehash(&DIGEST).expect("sign");
    [
        ("X-RdockrAgent-PublicKey", k.public_hex.clone()),
        (
            "X-RdockrAgent-Signature",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(sig.to_bytes()),
        ),
    ]
}

/// ASN.1 signature over SHA-256 of the request line, body hash, reason
/// ("admin" for proxied admin calls, "rdockr" for rdockr's own) and Unix timestamp.
pub fn request_headers(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    reason: &str,
) -> [(&'static str, String); 3] {
    use base64::Engine;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let msg = format!(
        "{method}\n{path}\n{query}\n{}\n{reason}\n{ts}",
        hex(&Sha256::digest(body))
    );
    let sig: p256::ecdsa::DerSignature = keys()
        .key
        .sign_prehash(&Sha256::digest(msg.as_bytes()))
        .expect("sign");
    [
        ("X-RdockrAgent-Privileged-Reason", reason.to_string()),
        (
            "X-RdockrAgent-Request-Signature",
            base64::engine::general_purpose::STANDARD.encode(sig.as_bytes()),
        ),
        ("X-RdockrAgent-Request-Timestamp", ts),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::hazmat::PrehashVerifier};

    #[test]
    fn signatures_verify() {
        use base64::Engine;
        let dir = std::env::temp_dir().join(format!("rdockr-key-{}", uuid::Uuid::new_v4()));
        let path = dir.join("rdockr.key");
        let k = load_or_create(&path);
        // Reloading keeps the same key.
        assert_eq!(load_or_create(&path).public_hex, k.public_hex);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        // A corrupt key is an error, not a reason to replace it.
        std::fs::write(&path, "garbage").unwrap();
        assert!(std::panic::catch_unwind(|| load_or_create(&path)).is_err());
        // SPKI DER of a P-256 key is 91 bytes.
        assert_eq!(k.public_hex.len(), 182);
        let vk = VerifyingKey::from(&k.key);
        let sig: Signature = k.key.sign_prehash(&DIGEST).unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD_NO_PAD
                .encode(sig.to_bytes())
                .len(),
            86
        );
        vk.verify_prehash(&DIGEST, &sig).unwrap();
        let h = request_headers("GET", "/kubernetes/api", "a=1", b"body", "admin");
        assert_eq!(h[0].1, "admin");
        let der = base64::engine::general_purpose::STANDARD
            .decode(&h[1].1)
            .unwrap();
        let req_sig = p256::ecdsa::DerSignature::try_from(der.as_slice()).unwrap();
        let msg = format!(
            "GET\n/kubernetes/api\na=1\n{}\nadmin\n{}",
            hex(&Sha256::digest(b"body")),
            h[2].1
        );
        VerifyingKey::from(&keys().key)
            .verify_prehash(&Sha256::digest(msg.as_bytes()), &req_sig)
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
