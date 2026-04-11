use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::crypto::MerkleTree;

#[derive(Clone)]
pub struct UserData {
    pub user_id: String,
    pub salt: Vec<u8>,
    pub opaque_envelope: Option<Vec<u8>>,
    pub session_token: Option<String>,
    pub session_expires: i64,
    pub merkle_tree: MerkleTree,
    pub local_version: u64,
    pub server_version: u64,
}

impl UserData {
    pub fn new(user_id: String, salt: Vec<u8>) -> Self {
        Self { 
            user_id, 
            salt, 
            opaque_envelope: None,
            session_token: None, 
            session_expires: 0, 
            merkle_tree: MerkleTree::new(), 
            local_version: 0, 
            server_version: 0 
        }
    }
    pub fn has_valid_session(&self) -> bool {
        if let Some(token) = &self.session_token { 
            !token.is_empty() && chrono::Utc::now().timestamp() < self.session_expires 
        } else { 
            false 
        }
    }
    pub fn invalidate_session(&mut self) { self.session_token = None; self.session_expires = 0; }
}

#[derive(Clone)]
pub struct ServerState { pub users: Arc<RwLock<HashMap<String, UserData>>> }

impl ServerState {
    pub fn new() -> Self { Self { users: Arc::new(RwLock::new(HashMap::new())) } }
    pub async fn register_user(&self, user_id: String, salt: Vec<u8>, opaque_envelope: Option<Vec<u8>>) -> Result<(), String> {
        let mut users = self.users.write().await;
        if users.contains_key(&user_id) { return Err("User already exists".to_string()); }
        let mut user = UserData::new(user_id.clone(), salt);
        user.opaque_envelope = opaque_envelope;
        users.insert(user_id.clone(), user);
        Ok(())
    }
    pub async fn get_user(&self, user_id: &str) -> Option<UserData> { let users = self.users.read().await; users.get(user_id).cloned() }
    pub async fn create_session(&self, user_id: &str, token: String, expires: i64) -> Result<(), String> {
        let mut users = self.users.write().await;
        if let Some(user) = users.get_mut(user_id) { user.session_token = Some(token); user.session_expires = expires; Ok(()) } else { Err("User not found".to_string()) }
    }
    pub async fn invalidate_session(&self, user_id: &str) -> Result<(), String> {
        let mut users = self.users.write().await;
        if let Some(user) = users.get_mut(user_id) { user.invalidate_session(); Ok(()) } else { Err("User not found".to_string()) }
    }
    pub async fn invalidate_all_sessions(&self, user_id: &str) -> Result<(), String> { self.invalidate_session(user_id).await }
}

impl Default for ServerState { fn default() -> Self { Self::new() } }
