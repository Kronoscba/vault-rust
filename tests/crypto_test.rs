use vault_core::crypto::{Crypto, VaultItem};
use vault_core::storage::{load_encrypted, save_encrypted};

#[test]
fn test_derive_master_key() {
    let crypto = Crypto::new();
    let salt = Crypto::generate_salt();
    let master_key = crypto.derive_master_key("testpassword", salt).unwrap();
    assert_eq!(master_key.as_bytes().len(), 64);
}

#[test]
fn test_derive_keys() {
    let crypto = Crypto::new();
    let salt = Crypto::generate_salt();
    let master_key = crypto.derive_master_key("testpassword", salt).unwrap();
    let (aes_key, hmac_key, session_key, sync_key) = crypto.derive_keys(&master_key);
    assert_eq!(aes_key.key().len(), 32);
    assert_eq!(hmac_key.0.len(), 32);
    assert_eq!(session_key.0.len(), 32);
    assert_eq!(sync_key.0.len(), 32);
}

#[test]
fn test_encrypt_decrypt() {
    let crypto = Crypto::new();
    let salt = Crypto::generate_salt();
    let master_key = crypto.derive_master_key("testpassword", salt).unwrap();
    let (aes_key, _, _, _) = crypto.derive_keys(&master_key);

    let items = vec![VaultItem {
        id: uuid::Uuid::new_v4(),
        site: "test.com".to_string(),
        username: "testuser".to_string(),
        password: Some("testpass".to_string()),
        notes: None,
        created: chrono::Utc::now(),
        modified: chrono::Utc::now(),
    }];

    let path = std::path::PathBuf::from("/tmp/vault-test.json");
    save_encrypted(&path, &items, &aes_key.key()).unwrap();

    let loaded = load_encrypted(&path, &aes_key.key()).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].site, "test.com");

    std::fs::remove_file(path).ok();
}

#[test]
fn test_generate_salt() {
    let salt = Crypto::generate_salt();
    assert_eq!(salt.len(), 16);
}
