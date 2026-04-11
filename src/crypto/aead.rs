use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce as AesGcmNonce,
};

use super::{AesKey, EncryptedItem, NONCE_LEN, TAG_LEN};

pub struct NonceState {
    last_timestamp: u64,
    counter: u32,
}

impl NonceState {
    pub fn new() -> Self {
        Self {
            last_timestamp: 0,
            counter: 0,
        }
    }
    pub fn generate(&mut self) -> [u8; NONCE_LEN] {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        if now != self.last_timestamp {
            self.last_timestamp = now;
            self.counter = 0;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..8].copy_from_slice(&now.to_be_bytes());
        nonce[8..12].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        nonce
    }
}

impl Default for NonceState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct AeadCipher;

impl AeadCipher {
    pub fn encrypt(
        key: &AesKey,
        plaintext: &[u8],
        nonce_bytes: &[u8; NONCE_LEN],
        _aad: Option<&[u8]>,
    ) -> Result<EncryptedItem, String> {
        let cipher = Aes256Gcm::new_from_slice(&key.0).map_err(|e| format!("Key init: {}", e))?;
        let nonce = AesGcmNonce::from_slice(nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| format!("Encrypt: {}", e))?;
        let ct_len = ciphertext.len();
        let enc = EncryptedItem {
            version: 0x01,
            nonce: *nonce_bytes,
            ciphertext: ciphertext[..ct_len - TAG_LEN].to_vec(),
            tag: ciphertext[ct_len - TAG_LEN..]
                .try_into()
                .map_err(|_| "Tag copy")?,
        };
        Ok(enc)
    }

    pub fn decrypt(
        key: &AesKey,
        encrypted: &EncryptedItem,
        _aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let cipher = Aes256Gcm::new_from_slice(&key.0).map_err(|e| format!("Key init: {}", e))?;
        let nonce = AesGcmNonce::from_slice(&encrypted.nonce);
        let mut ct = encrypted.ciphertext.clone();
        ct.extend_from_slice(&encrypted.tag);
        cipher
            .decrypt(nonce, ct.as_ref())
            .map_err(|e| format!("Decrypt: {}", e))
    }
}
