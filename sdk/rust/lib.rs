//! DCP Protocol SDK — 9-layer zero-knowledge AES-256-GCM encryption for Rust.
//!
//! # Example
//! ```
//! use dcp_sdk::{encrypt, decrypt, generate_master_key};
//!
//! let key = generate_master_key();
//! let aad = serde_json::json!({"collection": "notes"});
//! let envelope = encrypt("secret data", &key, &aad).unwrap();
//! let plaintext = decrypt(&envelope, &key, &aad).unwrap();
//! assert_eq!(plaintext, "secret data");
//! ```

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use hmac::Hmac;
use hmac::Mac as HmacMac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;

const VERSION: &str = "dcp-v1";
const ROUNDS: usize = 9;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Layer {
    pub layer: usize,
    pub salt: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub version: String,
    pub alg: String,
    pub rounds: usize,
    pub ciphertext: String,
    pub layers: Vec<Layer>,
    pub aad: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hmac: Option<String>,
}

/// Generate a random 256-bit master key (64 hex chars).
pub fn generate_master_key() -> String {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    hex::encode(key)
}

/// Generate a random 128-bit salt (32 hex chars).
pub fn generate_salt() -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    hex::encode(salt)
}

/// Derive a 256-bit key from password using PBKDF2-SHA256.
pub fn derive_key_from_password(password: &str, salt: &str, iterations: u32) -> Result<String, String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters".into());
    }
    if salt.len() < 16 {
        return Err("Salt must be at least 16 characters".into());
    }
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut key);
    Ok(hex::encode(key))
}

fn hkdf_derive(master: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut key = [0u8; 32];
    hk.expand(info, &mut key).map_err(|e| format!("HKDF: {}", e))?;
    Ok(key)
}

fn sorted_json(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map.iter().collect();
            let mut s = String::from("{");
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 { s.push(','); }
                s.push_str(&format!("\"{}\":{}", k, sorted_json(v)));
            }
            s.push('}');
            s
        }
        _ => val.to_string(),
    }
}

/// Encrypt plaintext through 9 layers of AES-256-GCM with HMAC envelope.
pub fn encrypt(plaintext: &str, master_key_hex: &str, aad: &serde_json::Value) -> Result<Envelope, String> {
    if master_key_hex.len() != 64 {
        return Err("Master key must be 64 hex characters".into());
    }
    let master = hex::decode(master_key_hex).map_err(|e| format!("hex: {}", e))?;

    let aad_json = sorted_json(aad);
    let aad_bytes = aad_json.as_bytes();
    let mut current = plaintext.as_bytes().to_vec();
    let mut layers = Vec::with_capacity(ROUNDS);

    for i in 1..=ROUNDS {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let info = format!("dcp-adv9-layer-{}", i);
        let layer_aad_suffix = format!("|layer={}", i);
        let mut layer_aad = aad_bytes.to_vec();
        layer_aad.extend_from_slice(layer_aad_suffix.as_bytes());

        let key = hkdf_derive(&master, &salt, info.as_bytes())?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("AES: {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        current = cipher.encrypt(nonce, aes_gcm::aead::Payload { msg: &current, aad: &layer_aad })
            .map_err(|e| format!("encrypt layer {}: {}", i, e))?;

        layers.push(Layer {
            layer: i,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce_bytes),
        });
    }

    let now = chrono_lite_now();
    let mut envelope = Envelope {
        version: VERSION.into(),
        alg: "AES-256-GCM".into(),
        rounds: ROUNDS,
        ciphertext: B64.encode(&current),
        layers,
        aad: B64.encode(aad_bytes),
        created_at: now,
        hmac: None,
    };

    // HMAC
    let hmac_key = hkdf_derive(&master, b"dcp-hmac-salt", b"dcp-hmac-v1")?;
    let env_val: serde_json::Value = serde_json::to_value(&envelope).unwrap();
    let env_json = sorted_json(&env_val);
    let mut mac = <HmacSha256 as HmacMac>::new_from_slice(&hmac_key).unwrap();
    mac.update(env_json.as_bytes());
    envelope.hmac = Some(B64.encode(mac.finalize().into_bytes()));

    Ok(envelope)
}

/// Decrypt a DCP envelope through 9 layers.
pub fn decrypt(envelope: &Envelope, master_key_hex: &str, aad: &serde_json::Value) -> Result<String, String> {
    if envelope.version != VERSION {
        return Err(format!("Unsupported version: {}", envelope.version));
    }
    if envelope.rounds != ROUNDS || envelope.layers.len() != ROUNDS {
        return Err(format!("Expected {} rounds/layers", ROUNDS));
    }

    let master = hex::decode(master_key_hex).map_err(|e| format!("hex: {}", e))?;

    // Verify HMAC
    if let Some(ref hmac_b64) = envelope.hmac {
        let hmac_key = hkdf_derive(&master, b"dcp-hmac-salt", b"dcp-hmac-v1")?;
        let mut unsigned = envelope.clone();
        unsigned.hmac = None;
        let env_val: serde_json::Value = serde_json::to_value(&unsigned).unwrap();
        let env_json = sorted_json(&env_val);
        let mut mac = <HmacSha256 as HmacMac>::new_from_slice(&hmac_key).unwrap();
        mac.update(env_json.as_bytes());
        let expected = mac.finalize().into_bytes();
        let actual = B64.decode(hmac_b64).map_err(|e| format!("b64: {}", e))?;
        if expected.as_slice() != actual.as_slice() {
            return Err("HMAC verification failed — envelope tampered".into());
        }
    }

    let aad_json = sorted_json(aad);
    let aad_bytes = aad_json.as_bytes();
    let mut current = B64.decode(&envelope.ciphertext).map_err(|e| format!("b64: {}", e))?;

    for i in (1..=ROUNDS).rev() {
        let layer = &envelope.layers[i - 1];
        let salt = B64.decode(&layer.salt).map_err(|e| format!("b64: {}", e))?;
        let nonce_bytes = B64.decode(&layer.nonce).map_err(|e| format!("b64: {}", e))?;
        let info = format!("dcp-adv9-layer-{}", i);
        let layer_aad_suffix = format!("|layer={}", i);
        let mut layer_aad = aad_bytes.to_vec();
        layer_aad.extend_from_slice(layer_aad_suffix.as_bytes());

        let key = hkdf_derive(&master, &salt, info.as_bytes())?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("AES: {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        current = cipher.decrypt(nonce, aes_gcm::aead::Payload { msg: &current, aad: &layer_aad })
            .map_err(|e| format!("decrypt layer {}: {}", i, e))?;
    }

    String::from_utf8(current).map_err(|e| format!("utf8: {}", e))
}

fn chrono_lite_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let secs = d.as_secs();
    // Simple ISO format without chrono dependency
    let days = secs / 86400;
    let time_secs = secs % 86400;
    let h = time_secs / 3600;
    let m = (time_secs % 3600) / 60;
    let s = time_secs % 60;
    // Days since 1970-01-01
    let mut y = 1970i64;
    let mut remaining = days as i64;
    loop {
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let yd = if leap { 366 } else { 365 };
        if remaining < yd { break; }
        remaining -= yd;
        y += 1;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mdays = [31, if leap {29} else {28}, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mo = 0usize;
    for md in &mdays {
        if remaining < *md as i64 { break; }
        remaining -= *md as i64;
        mo += 1;
    }
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo + 1, remaining + 1, h, m, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_encrypt_decrypt() {
        let key = generate_master_key();
        let aad = json!({"collection": "test"});
        let envelope = encrypt(r#"{"name":"John","ssn":"123-45-6789"}"#, &key, &aad).unwrap();
        assert_eq!(envelope.version, "dcp-v1");
        assert_eq!(envelope.layers.len(), 9);
        assert!(envelope.hmac.is_some());

        let plain = decrypt(&envelope, &key, &aad).unwrap();
        assert!(plain.contains("John"));
        assert!(plain.contains("123-45-6789"));
    }

    #[test]
    fn test_tamper_detection() {
        let key = generate_master_key();
        let aad = json!({"collection": "test"});
        let mut envelope = encrypt("secret", &key, &aad).unwrap();
        let ct = envelope.ciphertext.clone();
        envelope.ciphertext = format!("{}XXXX", &ct[..ct.len()-4]);
        assert!(decrypt(&envelope, &key, &aad).is_err());
    }

    #[test]
    fn test_wrong_key() {
        let key = generate_master_key();
        let aad = json!({"collection": "test"});
        let envelope = encrypt("secret", &key, &aad).unwrap();
        let wrong = "a".repeat(64);
        assert!(decrypt(&envelope, &wrong, &aad).is_err());
    }

    #[test]
    fn test_pbkdf2() {
        let salt = generate_salt();
        let k1 = derive_key_from_password("correct horse battery staple", &salt, 1000).unwrap();
        let k2 = derive_key_from_password("correct horse battery staple", &salt, 1000).unwrap();
        assert_eq!(k1, k2);
        let k3 = derive_key_from_password("wrong password!!", &salt, 1000).unwrap();
        assert_ne!(k1, k3);
    }
}
