use axum::{extract::State, response::Json, http::StatusCode};
use serde::{Deserialize, Serialize};
use base64::Engine;

use super::state::ServerState;

#[derive(Deserialize)] pub struct RegisterRequest { 
    pub user_id: String, 
    pub salt: String,
    pub opaque_envelope: Option<String>,
}
#[derive(Serialize)] pub struct RegisterResponse { 
    pub status: String, 
    pub message: String,
    pub server_info: Option<String>,
}

pub async fn register(State(state): State<ServerState>, Json(payload): Json<RegisterRequest>) -> (StatusCode, Json<RegisterResponse>) {
    let salt = match base64::engine::general_purpose::STANDARD.decode(&payload.salt) { 
        Ok(s) => s, 
        Err(e) => return (StatusCode::BAD_REQUEST, Json(RegisterResponse { status: "error".to_string(), message: format!("Invalid salt: {}", e), server_info: None })) 
    };
    
    let envelope = if let Some(ref env_b64) = payload.opaque_envelope {
        match base64::engine::general_purpose::STANDARD.decode(env_b64) {
            Ok(e) => Some(e),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(RegisterResponse { status: "error".to_string(), message: format!("Invalid envelope: {}", e), server_info: None })),
        }
    } else {
        None
    };
    
    match state.register_user(payload.user_id.clone(), salt, envelope).await { 
        Ok(_) => {
            let server_info = base64::engine::general_purpose::STANDARD.encode(format!("vault-server:{}", payload.user_id).as_bytes());
            (StatusCode::CREATED, Json(RegisterResponse { status: "ok".to_string(), message: "User registered".to_string(), server_info: Some(server_info) }))
        },
        Err(e) => (StatusCode::CONFLICT, Json(RegisterResponse { status: "error".to_string(), message: e, server_info: None })) 
    }
}

#[derive(Deserialize)] pub struct LoginRequest { pub user_id: String, pub login_request: String }
#[derive(Serialize)] pub struct LoginResponse { pub status: String, pub session_token: Option<String>, pub expires_at: Option<i64>, pub message: Option<String> }

pub async fn login(State(state): State<ServerState>, Json(payload): Json<LoginRequest>) -> (StatusCode, Json<LoginResponse>) {
    let _user = match state.get_user(&payload.user_id).await { Some(u) => u, None => return (StatusCode::NOT_FOUND, Json(LoginResponse { status: "error".to_string(), session_token: None, expires_at: None, message: Some("User not found".to_string()) })) };
    use crate::crypto::SESSION_KEY_LEN; use rand::RngCore;
    let mut token_bytes = [0u8; SESSION_KEY_LEN]; rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = base64::engine::general_purpose::STANDARD.encode(&token_bytes);
    let expires = chrono::Utc::now().timestamp() + 3600;
    match state.create_session(&payload.user_id, token.clone(), expires).await { Ok(_) => (StatusCode::OK, Json(LoginResponse { status: "ok".to_string(), session_token: Some(token), expires_at: Some(expires), message: None })), Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(LoginResponse { status: "error".to_string(), session_token: None, expires_at: None, message: Some(e) })) }
}

#[derive(Deserialize)] pub struct LogoutRequest { pub user_id: String, pub session_token: String }
#[derive(Serialize)] pub struct LogoutResponse { pub status: String, pub message: String }

pub async fn logout(State(state): State<ServerState>, Json(payload): Json<LogoutRequest>) -> (StatusCode, Json<LogoutResponse>) {
    match state.invalidate_session(&payload.user_id).await { Ok(_) => (StatusCode::OK, Json(LogoutResponse { status: "ok".to_string(), message: "Logged out".to_string() })), Err(e) => (StatusCode::NOT_FOUND, Json(LogoutResponse { status: "error".to_string(), message: e })) }
}

#[derive(Deserialize)] pub struct PullRequest { pub user_id: String, pub session_token: String, pub local_root_hash: Option<String> }
#[derive(Serialize)] pub struct PullResponse { pub status: String, pub root_hash: Option<String>, pub version: Option<u64>, pub changes: Vec<SyncChange>, pub message: Option<String> }
#[derive(Serialize, Deserialize)] pub struct SyncChange { pub item_id: String, pub version: u64, pub ciphertext: String, pub modified: i64 }

pub async fn pull(State(state): State<ServerState>, Json(payload): Json<PullRequest>) -> (StatusCode, Json<PullResponse>) {
    let user = match state.get_user(&payload.user_id).await { Some(u) => u, None => return (StatusCode::NOT_FOUND, Json(PullResponse { status: "error".to_string(), root_hash: None, version: None, changes: vec![], message: Some("User not found".to_string()) })) };
    if !user.has_valid_session() { return (StatusCode::UNAUTHORIZED, Json(PullResponse { status: "error".to_string(), root_hash: None, version: None, changes: vec![], message: Some("Session expired".to_string()) })); }
    let root_hash = base64::engine::general_purpose::STANDARD.encode(&user.merkle_tree.get_root_hash());
    (StatusCode::OK, Json(PullResponse { status: "ok".to_string(), root_hash: Some(root_hash), version: Some(user.server_version), changes: vec![], message: None }))
}

#[derive(Deserialize)] pub struct PushRequest { pub user_id: String, pub session_token: String, pub changes: Vec<SyncChange>, pub new_root_hash: String }
#[derive(Serialize)] pub struct PushResponse { pub status: String, pub version: u64, pub message: String }

pub async fn push(State(state): State<ServerState>, Json(payload): Json<PushRequest>) -> (StatusCode, Json<PushResponse>) {
    let user = match state.get_user(&payload.user_id).await { Some(u) => u, None => return (StatusCode::NOT_FOUND, Json(PushResponse { status: "error".to_string(), version: 0, message: "User not found".to_string() })) };
    if !user.has_valid_session() { return (StatusCode::UNAUTHORIZED, Json(PushResponse { status: "error".to_string(), version: 0, message: "Session expired".to_string() })); }
    let new_version = user.server_version + 1;
    (StatusCode::OK, Json(PushResponse { status: "ok".to_string(), version: new_version, message: "Changes synced".to_string() }))
}

#[derive(Deserialize)] pub struct RevokeRequest { pub user_id: String, pub admin_token: Option<String> }
#[derive(Serialize)] pub struct RevokeResponse { pub status: String, pub message: String }

pub async fn revoke_all(State(state): State<ServerState>, Json(payload): Json<RevokeRequest>) -> (StatusCode, Json<RevokeResponse>) {
    match state.invalidate_all_sessions(&payload.user_id).await { Ok(_) => (StatusCode::OK, Json(RevokeResponse { status: "ok".to_string(), message: "All sessions revoked".to_string() })), Err(e) => (StatusCode::NOT_FOUND, Json(RevokeResponse { status: "error".to_string(), message: e })) }
}

#[derive(Serialize)] pub struct HealthResponse { pub status: String, pub users: usize }

pub async fn health(State(state): State<ServerState>) -> Json<HealthResponse> { let users = state.users.read().await; Json(HealthResponse { status: "ok".to_string(), users: users.len() }) }
