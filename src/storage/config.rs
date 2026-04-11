use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::crypto::SALT_LEN;

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub salt: [u8; SALT_LEN],
}

impl VaultConfig {
    pub fn new(salt: [u8; SALT_LEN]) -> Self {
        Self { salt }
    }

    pub fn load(path: &PathBuf) -> Option<Self> {
        let config_path = path.join("config.json");
        if !config_path.exists() {
            return None;
        }
        let contents = std::fs::read_to_string(&config_path).ok()?;
        serde_json::from_str(&contents).ok()
    }

    pub fn save(&self, path: &PathBuf) -> std::io::Result<()> {
        let config_path = path.join("config.json");
        let contents = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&config_path, contents)
    }
}
