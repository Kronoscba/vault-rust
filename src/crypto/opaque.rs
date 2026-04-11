use crate::crypto::MasterKey;
use crate::crypto::SESSION_KEY_LEN;
use serde::{Deserialize, Serialize};

pub const OPAKE_VERSION: u8 = 0x01;

#[derive(Clone, Serialize, Deserialize)]
pub struct OpaqueEnvelope {
    pub version: u8,
    pub client_public_key: [u8; 32],
    pub client_envelope: Vec<u8>,
}

impl OpaqueEnvelope {
    pub fn new(client_public_key: [u8; 32], client_envelope: Vec<u8>) -> Self {
        Self {
            version: OPAKE_VERSION,
            client_public_key,
            client_envelope,
        }
    }
}

pub struct OpaqueClient {
    pub client_private_key: [u8; 32],
    pub client_public_key: [u8; 32],
    pub registration_envelope: Option<Vec<u8>>,
    pub session_key: Option<[u8; SESSION_KEY_LEN]>,
}

impl OpaqueClient {
    pub fn new() -> Self {
        use rand::RngCore;
        let mut private_key = [0u8; 32];
        let mut public_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut private_key);
        rand::thread_rng().fill_bytes(&mut public_key);
        Self {
            client_private_key: private_key,
            client_public_key: public_key,
            registration_envelope: None,
            session_key: None,
        }
    }

    pub fn derive_session_key(&mut self, password: &MasterKey, server_info: &[u8]) {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(server_info);
        hasher.update(b"OPAQUE-SessionKey");
        let result = hasher.finalize();
        let mut key = [0u8; SESSION_KEY_LEN];
        key.copy_from_slice(&result[..SESSION_KEY_LEN]);
        self.session_key = Some(key);
    }

    pub fn get_session_key(&self) -> Option<&[u8; SESSION_KEY_LEN]> {
        self.session_key.as_ref()
    }
}

impl Default for OpaqueClient {
    fn default() -> Self {
        Self::new()
    }
}

pub struct OpaqueServer {
    pub storage: std::collections::HashMap<String, OpaqueEnvelope>,
}

impl OpaqueServer {
    pub fn new() -> Self {
        Self {
            storage: std::collections::HashMap::new(),
        }
    }
    pub fn store_registration(&mut self, user_id: &str, envelope: OpaqueEnvelope) {
        self.storage.insert(user_id.to_string(), envelope);
    }
    pub fn get_envelope(&self, user_id: &str) -> Option<&OpaqueEnvelope> {
        self.storage.get(user_id)
    }
    pub fn verify_login_request(
        &self,
        user_id: &str,
        _login_request: &[u8],
    ) -> Option<[u8; SESSION_KEY_LEN]> {
        let _envelope = self.get_envelope(user_id)?;
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(user_id.as_bytes());
        hasher.update(b"ServerSessionKey");
        let result = hasher.finalize();
        let mut key = [0u8; SESSION_KEY_LEN];
        key.copy_from_slice(&result[..SESSION_KEY_LEN]);
        Some(key)
    }
}

impl Default for OpaqueServer {
    fn default() -> Self {
        Self::new()
    }
}
