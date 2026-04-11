use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

mod aead;
mod argon2;
mod hkdf;
pub(crate) mod merkle;
pub(crate) mod opaque;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const AES_KEY_LEN: usize = 32;
pub const HMAC_KEY_LEN: usize = 32;
pub const MASTER_KEY_LEN: usize = 64;
pub const SESSION_KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    pub fn new(data: [u8; MASTER_KEY_LEN]) -> Self {
        Self(data)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AesKey(#[zeroize(skip)] pub [u8; AES_KEY_LEN]);

impl AesKey {
    pub fn new(data: [u8; AES_KEY_LEN]) -> Self {
        Self(data)
    }
    pub fn key(&self) -> [u8; 32] {
        self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HmacKey(#[zeroize(skip)] pub [u8; HMAC_KEY_LEN]);

impl HmacKey {
    pub fn new(data: [u8; HMAC_KEY_LEN]) -> Self {
        Self(data)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey(#[zeroize(skip)] pub [u8; SESSION_KEY_LEN]);

impl SessionKey {
    pub fn new(data: [u8; SESSION_KEY_LEN]) -> Self {
        Self(data)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncKey(#[zeroize(skip)] pub [u8; AES_KEY_LEN]);

impl SyncKey {
    pub fn new(data: [u8; AES_KEY_LEN]) -> Self {
        Self(data)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultItem {
    pub id: uuid::Uuid,
    pub site: String,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub created: chrono::DateTime<chrono::Utc>,
    pub modified: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct EncryptedItem {
    pub version: u8,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_LEN],
}

pub struct Crypto;

impl Crypto {
    pub fn new() -> Self {
        Self
    }

    pub fn derive_master_key(
        &self,
        password: &str,
        salt: [u8; SALT_LEN],
    ) -> Result<MasterKey, String> {
        argon2::Argon2Kdf::derive(password, salt)
    }

    pub fn derive_keys(&self, master: &MasterKey) -> (AesKey, HmacKey, SessionKey, SyncKey) {
        let enc = hkdf::HkdfDerive::derive(
            master.as_bytes(),
            b"vault-rust:vault-encryption:v1",
            AES_KEY_LEN,
        );
        let hmac =
            hkdf::HkdfDerive::derive(master.as_bytes(), b"vault-rust:vault-hmac:v1", HMAC_KEY_LEN);
        let session = hkdf::HkdfDerive::derive(
            master.as_bytes(),
            b"vault-rust:session-token:v1",
            SESSION_KEY_LEN,
        );
        let sync =
            hkdf::HkdfDerive::derive(master.as_bytes(), b"vault-rust:sync-master:v1", AES_KEY_LEN);
        (
            AesKey::new(enc),
            HmacKey::new(hmac),
            SessionKey::new(session),
            SyncKey::new(sync),
        )
    }

    pub fn generate_salt() -> [u8; SALT_LEN] {
        use rand::RngCore;
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        salt
    }

    pub fn encrypt(&self, key: &AesKey, plaintext: &[u8]) -> Result<EncryptedItem, String> {
        let nonce = self.generate_nonce();
        aead::AeadCipher::encrypt(key, plaintext, &nonce, None)
    }

    pub fn decrypt(&self, key: &AesKey, encrypted: &EncryptedItem) -> Result<Vec<u8>, String> {
        aead::AeadCipher::decrypt(key, encrypted, None)
    }

    fn generate_nonce(&self) -> [u8; NONCE_LEN] {
        use rand::RngCore;
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        nonce
    }
}

impl Default for Crypto {
    fn default() -> Self {
        Self::new()
    }
}

pub use aead::{AeadCipher, NonceState};
pub use argon2::Argon2Kdf;
pub use hkdf::HkdfDerive;
pub use merkle::{MerkleTree, SyncState};
pub use opaque::{OpaqueClient, OpaqueEnvelope, OpaqueServer};
