use crate::crypto::{AesKey, Crypto, MasterKey};
use base64::Engine;
use std::path::PathBuf;

const SESSION_FILE: &str = "/tmp/vault-session";

pub struct Session {
    pub master_key: Option<MasterKey>,
    pub aes_key: Option<AesKey>,
    pub vault_path: PathBuf,
    pub is_unlocked: bool,
}

impl Session {
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            master_key: None,
            aes_key: None,
            vault_path,
            is_unlocked: false,
        }
    }

    pub fn unlock(&mut self, master_key: MasterKey, crypto: &Crypto) {
        let (aes_key, _, _, _) = crypto.derive_keys(&master_key);
        let key_bytes = aes_key.0;
        self.master_key = Some(master_key);
        self.aes_key = Some(AesKey::new(key_bytes));
        self.is_unlocked = true;
    }

    pub fn lock(&mut self) {
        use zeroize::Zeroize;
        if let Some(ref mut key) = self.master_key {
            key.zeroize();
        }
        if let Some(ref mut key) = self.aes_key {
            key.zeroize();
        }
        self.master_key = None;
        self.aes_key = None;
        self.is_unlocked = false;
    }

    pub fn is_unlocked(&self) -> bool {
        self.is_unlocked
    }

    pub fn get_key_bytes(&self) -> Option<[u8; 32]> {
        self.aes_key.as_ref().map(|k| k.key())
    }

    pub fn save_to_file(&self) -> Result<(), String> {
        let key_bytes = self.get_key_bytes().ok_or("Not unlocked")?;
        let data = serde_json::json!({
            "key": base64::engine::general_purpose::STANDARD.encode(key_bytes),
            "vault_path": self.vault_path.to_string_lossy(),
        });
        std::fs::write(SESSION_FILE, data.to_string()).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_from_file(vault_path: PathBuf) -> Result<Self, String> {
        let data = std::fs::read_to_string(SESSION_FILE).map_err(|e| e.to_string())?;
        let json: serde_json::Value = serde_json::from_str(&data).map_err(|e| e.to_string())?;
        let key_b64 = json["key"].as_str().ok_or("Invalid session file")?;
        let key_bytes: Vec<u8> = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .map_err(|e| e.to_string())?
            .into_iter()
            .collect();
        let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| "Invalid key length")?;

        let mut session = Session::new(vault_path);
        session.aes_key = Some(AesKey::new(key_array));
        session.is_unlocked = true;
        Ok(session)
    }

    pub fn remove_file() {
        let _ = std::fs::remove_file(SESSION_FILE);
    }

    pub fn is_session_file_valid() -> bool {
        std::path::Path::new(SESSION_FILE).exists()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.lock();
    }
}
