use vault_core::server::{create_router, ServerState};

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    
    let state = ServerState::new();
    let app = create_router(state);
    
    let addr = "127.0.0.1:8080";
    log::info!("Starting server on {}", addr);
    
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}