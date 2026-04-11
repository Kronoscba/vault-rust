mod config;
mod session;

use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use crate::crypto::{EncryptedItem, VaultItem};

pub use config::VaultConfig;
pub use session::Session;

pub fn save_encrypted(path: &PathBuf, entries: &[VaultItem], key: &[u8; 32]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_string(entries)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Key: {}", e)))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0..8].copy_from_slice(&now.to_be_bytes());
    nonce_bytes[8..12].copy_from_slice(&0u32.to_be_bytes());

    let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, json.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Encrypt: {}", e)))?;

    let tag_len = 16;
    let ct_len = ciphertext.len();

    let enc = EncryptedItem {
        version: 0x01,
        nonce: nonce_bytes,
        ciphertext: ciphertext[..ct_len - tag_len].to_vec(),
        tag: ciphertext[ct_len - tag_len..]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "tag"))?,
    };

    let final_json =
        serde_json::to_vec(&enc).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut file = fs::File::create(path)?;
    file.write_all(&final_json)?;
    Ok(())
}

pub fn load_encrypted(path: &PathBuf, key: &[u8; 32]) -> io::Result<Vec<VaultItem>> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let mut file = fs::File::open(path)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;

    if contents.is_empty() {
        return Ok(Vec::new());
    }

    let enc: EncryptedItem = serde_json::from_slice(&contents)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm,
    };
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Key: {}", e)))?;

    let nonce = aes_gcm::Nonce::from_slice(&enc.nonce);
    let mut ct = enc.ciphertext.clone();
    ct.extend_from_slice(&enc.tag);

    let decrypted = cipher
        .decrypt(nonce, ct.as_ref())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Decrypt: {}", e)))?;

    let json_str =
        String::from_utf8(decrypted).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let entries: Vec<VaultItem> = serde_json::from_str(&json_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    Ok(entries)
}
