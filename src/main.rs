mod agent;
mod agentsign;
mod api;
mod db;
mod docker;
mod kube;
mod tunnel;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<db::Db>>,
    pub secret: Arc<Vec<u8>>,
    pub instance_id: Arc<String>,
    /// Required by `POST /api/users/admin/init` until an admin exists (printed at startup).
    pub setup_token: Option<Arc<String>>,
    /// Token ids revoked at logout, with their expiry. shortcut: in memory, so a restart forgets them; tokens still expire.
    pub revoked: Arc<Mutex<HashMap<String, u64>>>,
}

fn random_hex() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("agent") {
        return agent::run().await;
    }
    let data = std::env::var("RDOCKR_DATA").unwrap_or_else(|_| "./data".into());
    std::fs::create_dir_all(&data).expect("create data dir");
    let conn = db::open(&format!("{data}/rdockr.db")).expect("open database");
    let instance_id = db::meta_or_init(&conn, "instance_id", || uuid::Uuid::new_v4().to_string())
        .expect("instance id");
    let secret = db::meta_or_init(&conn, "jwt_secret", random_hex).expect("jwt secret");
    let sock = "/var/run/docker.sock";
    if db::list(&conn, api::endpoints::BUCKET)
        .expect("endpoints")
        .is_empty()
        && std::path::Path::new(sock).exists()
    {
        let mut e = api::endpoints::new_endpoint("local", 1, &format!("unix://{sock}"));
        db::insert(&conn, api::endpoints::BUCKET, &mut e).expect("create local endpoint");
    }
    let setup_token = (!api::users::admin_exists(&conn).expect("users")).then(|| {
        let t = random_hex();
        println!("No administrator yet. Create one with this setup token (X-Setup-Token header):\nsetup_token={t}");
        Arc::new(t)
    });
    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        secret: Arc::new(secret.into_bytes()),
        instance_id: Arc::new(instance_id),
        setup_token,
        revoked: Default::default(),
    };
    let bg = state.clone();
    // Default SnapshotInterval is 5m.
    tokio::spawn(async move {
        loop {
            let _ = api::swarm::snapshot_every_endpoint(&bg).await;
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        }
    });
    let tunnel_addr = format!("0.0.0.0:{}", tunnel::PORT);
    let tl = tokio::net::TcpListener::bind(&tunnel_addr)
        .await
        .expect("bind tunnel");
    println!("tunnel server listening on {tunnel_addr}");
    tokio::spawn(async move { axum::serve(tl, tunnel::router()).await });
    let public = std::env::var("RDOCKR_PUBLIC").unwrap_or_else(|_| "./public".into());
    let app = api::router(state, &public);
    let addr = std::env::var("RDOCKR_ADDR").unwrap_or_else(|_| "0.0.0.0:9000".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("rdockr listening on {addr}");
    axum::serve(listener, app).await.expect("serve");
}
