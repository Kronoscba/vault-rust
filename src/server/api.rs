use axum::{routing, Router};

use super::handlers::{health, login, logout, pull, push, register, revoke_all};
use super::state::ServerState;

pub fn create_router(state: ServerState) -> Router {
    Router::new()
        .route("/health", routing::get(health))
        .route("/api/v1/register", routing::post(register))
        .route("/api/v1/login", routing::post(login))
        .route("/api/v1/logout", routing::post(logout))
        .route("/api/v1/pull", routing::post(pull))
        .route("/api/v1/push", routing::post(push))
        .route("/api/v1/revoke", routing::post(revoke_all))
        .with_state(state)
}
