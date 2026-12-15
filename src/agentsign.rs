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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load_or_create(path: &std::path::Path) -> Keys {
    let secret = match std::fs::read_to_string(path)
        .ok()
        .and_then(|p| p256::SecretKey::from_sec1_pem(&p).ok())
    {
        Some(k) => k,
        None => {
            let mut seed = [0u8; 32];
            // shortcut: Linux-only entropy source (rdockr ships as a Linux image).
            std::io::Read::read_exact(
                &mut std::fs::File::open("/dev/urandom").expect("urandom"),
                &mut seed,
            )
            .expect("urandom");
            let k = p256::SecretKey::from_slice(&seed).expect("P-256 key");
            let pem = k
                .to_sec1_pem(Default::default())
                .expect("encode agent signing key");
            let _ = std::fs::create_dir_all(path.parent().unwrap());
            std::fs::write(path, pem.as_bytes()).expect("write agent signing key");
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
        let h = request_headers("GET", "/kubernetes/api", "a=1", b"", "admin");
        assert_eq!(h[0].1, "admin");
    }
}
