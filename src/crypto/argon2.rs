use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2, Params,
};
use base64::Engine;

use super::{MasterKey, MASTER_KEY_LEN, SALT_LEN};

pub struct Argon2Kdf;

impl Argon2Kdf {
    pub fn derive(password: &str, salt: [u8; SALT_LEN]) -> Result<MasterKey, String> {
        let params = Params::new(65536, 3, 4, Some(MASTER_KEY_LEN))
            .map_err(|e| format!("Argon2 params: {}", e))?;
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(&salt);
        let salt_clean = salt_b64.replace('=', "");
        let salt = SaltString::from_b64(&salt_clean).map_err(|e| format!("Salt parse: {}", e))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| format!("Hash: {}", e))?;
        let output = hash.hash.ok_or("No hash output")?;
        let bytes = output.as_bytes();
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(bytes);
        Ok(MasterKey::new(key))
    }
}
