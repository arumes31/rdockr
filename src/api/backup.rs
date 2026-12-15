//! `POST /api/backup` (admin): a tar.gz of the data directory with a consistent copy of the
//! database. `POST /api/restore` (public, setup token, only before the first admin exists).
//! shortcut: password-encrypted archives (`Password`) are refused with 501, not
//! silently written in clear text; add AES encryption if needed.
use super::{ApiResult, Claims, auth, bad_request, err, internal, require_admin, users};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Multipart, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::post,
};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde_json::Value;
use std::path::Path;

const DB_FILE: &str = "rdockr.db";

/// Routes behind the login.
pub fn routes() -> Router<AppState> {
    Router::new().route("/api/backup", post(backup))
}

/// Routes without a login (restore runs before any user exists).
pub fn open_routes() -> Router<AppState> {
    // Backups can far exceed axum's 2 MB default body limit.
    Router::new().route(
        "/api/restore",
        post(restore).layer(axum::extract::DefaultBodyLimit::max(1 << 30)),
    )
}

fn no_encryption() -> super::ApiError {
    err(
        StatusCode::NOT_IMPLEMENTED,
        "Password-protected backups are not supported",
        "Send an empty Password",
    )
}

async fn backup(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    body: Option<Json<Value>>,
) -> ApiResult<Response> {
    require_admin(&c)?;
    if body.is_some_and(|Json(p)| !p["Password"].as_str().unwrap_or("").is_empty()) {
        return Err(no_encryption());
    }
    let data = super::data_dir();
    std::fs::create_dir_all(&data).map_err(internal)?;
    let snapshot = data.join(format!(".backup-{}.db", uuid::Uuid::new_v4().simple()));
    // VACUUM INTO writes a consistent copy while holding the connection.
    s.db.lock()
        .unwrap()
        .execute("VACUUM INTO ?1", [snapshot.to_string_lossy()])?;
    let snap = snapshot.clone();
    let archive = tokio::task::spawn_blocking(move || archive(&data, &snap))
        .await
        .map_err(internal)?;
    let _ = std::fs::remove_file(&snapshot);
    let archive = archive.map_err(internal)?;
    let name = format!("rdockr-backup_{}.tar.gz", super::now_secs());
    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-gzip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename={name}"),
        )
        .body(Body::from(archive))
        .map_err(internal)
}

/// Archives `data` with `snapshot` as the database, skipping the live database files.
fn archive(data: &Path, snapshot: &Path) -> std::io::Result<Vec<u8>> {
    let mut t = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    t.append_path_with_name(snapshot, DB_FILE)?;
    for e in std::fs::read_dir(data)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with(DB_FILE) || name.starts_with('.') {
            continue;
        }
        if e.file_type()?.is_dir() {
            t.append_dir_all(&name, e.path())?;
        } else {
            t.append_path_with_name(e.path(), &name)?;
        }
    }
    t.into_inner()?.finish()
}

async fn restore(
    State(s): State<AppState>,
    headers: HeaderMap,
    form: Multipart,
) -> ApiResult<StatusCode> {
    auth::check_setup_token(&s, &headers)?;
    let initialized = || -> ApiResult<()> {
        if users::admin_exists(&s.db.lock().unwrap())? {
            return Err(bad_request("Cannot restore already initialized instance"));
        }
        Ok(())
    };
    initialized()?;
    let f = super::read_form(form).await?;
    if f.get("password")
        .or(f.get("Password"))
        .is_some_and(|p| !p.is_empty())
    {
        return Err(no_encryption());
    }
    let file = f
        .get("file")
        .filter(|b| !b.is_empty())
        .ok_or_else(|| bad_request("Invalid backup file"))?;
    let data = super::data_dir();
    let tmp = data.join(format!(".restore-{}", uuid::Uuid::new_v4().simple()));
    let res = (|| {
        // `unpack` refuses entries that escape `tmp` (absolute paths, `..`).
        tar::Archive::new(GzDecoder::new(file.as_slice()))
            .unpack(&tmp)
            .map_err(|e| bad_request(&format!("Invalid backup archive: {e}")))?;
        let restored = tmp.join(DB_FILE);
        if !restored.is_file() {
            return Err(bad_request("The backup archive holds no database"));
        }
        let conn = s.db.lock().unwrap();
        // Checked again under the lock, so a racing admin init cannot be overwritten.
        if users::admin_exists(&conn)? {
            return Err(bad_request("Cannot restore already initialized instance"));
        }
        load_database(&conn, &restored)?;
        rebase_tls(&conn, &data)?;
        for e in std::fs::read_dir(&tmp).map_err(internal)? {
            let e = e.map_err(internal)?;
            if e.file_name() == DB_FILE {
                continue;
            }
            let dest = data.join(e.file_name());
            let _ = std::fs::remove_dir_all(&dest);
            let _ = std::fs::remove_file(&dest);
            std::fs::rename(e.path(), dest).map_err(internal)?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    res?;
    // The server should restart to pick up the restored secret and settings.
    println!("Backup restored. Restart rdockr to load the restored JWT secret.");
    Ok(StatusCode::OK)
}

/// Replaces every object and meta row with those of the database file at `path`.
fn load_database(conn: &db::Db, path: &Path) -> rusqlite::Result<()> {
    conn.execute("ATTACH DATABASE ?1 AS r", [path.to_string_lossy()])?;
    let res = conn.execute_batch(
        "BEGIN;
         DELETE FROM main.objects; INSERT INTO main.objects SELECT bucket, id, data FROM r.objects;
         DELETE FROM main.meta; INSERT INTO main.meta SELECT key, value FROM r.meta;
         COMMIT;",
    );
    if res.is_err() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    conn.execute_batch("DETACH DATABASE r")?;
    res
}

/// Points restored TLS file paths into this data directory: the backup stored absolute
/// paths of the old one, which may differ (another `RDOCKR_DATA`).
fn rebase_tls(conn: &db::Db, data: &Path) -> rusqlite::Result<()> {
    for mut e in db::list(conn, super::endpoints::BUCKET)? {
        let Some(id) = e["Id"].as_i64() else { continue };
        let mut changed = false;
        for key in ["TLSCACert", "TLSCert", "TLSKey"] {
            let Some(name) = e["TLSConfig"][key]
                .as_str()
                .and_then(|p| Path::new(p).file_name())
            else {
                continue;
            };
            let path = data.join("tls").join(id.to_string()).join(name);
            e["TLSConfig"][key] = path.to_string_lossy().into();
            changed = true;
        }
        if changed {
            db::put(conn, super::endpoints::BUCKET, id, &e)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn archive_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("rdockr-bk-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("tls/1")).unwrap();
        std::fs::write(dir.join("tls/1/ca.pem"), "pem").unwrap();
        let src = db::open(dir.join(DB_FILE).to_str().unwrap()).unwrap();
        db::insert(&src, "users", &mut json!({"Username": "admin", "Role": 1})).unwrap();
        let snap = dir.join(".snap.db");
        src.execute("VACUUM INTO ?1", [snap.to_string_lossy()])
            .unwrap();
        let bytes = archive(&dir, &snap).unwrap();

        let out = dir.join("out");
        tar::Archive::new(GzDecoder::new(bytes.as_slice()))
            .unpack(&out)
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(out.join("tls/1/ca.pem")).unwrap(),
            "pem"
        );
        let live = db::open(":memory:").unwrap();
        db::insert(&live, "users", &mut json!({"Username": "other"})).unwrap();
        load_database(&live, &out.join(DB_FILE)).unwrap();
        assert!(users::admin_exists(&live).unwrap());
        assert_eq!(db::list(&live, "users").unwrap().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restored_tls_paths_follow_the_data_dir() {
        let conn = db::open(":memory:").unwrap();
        let bucket = crate::api::endpoints::BUCKET;
        let mut e =
            json!({"TLSConfig": {"TLS": true, "TLSCACert": "/old/tls/9/ca.pem", "TLSKey": ""}});
        let id = db::insert(&conn, bucket, &mut e).unwrap();
        db::insert(&conn, bucket, &mut json!({"TLSConfig": {"TLS": false}})).unwrap();
        rebase_tls(&conn, Path::new("/new")).unwrap();
        let t = &db::get(&conn, bucket, id).unwrap().unwrap()["TLSConfig"];
        let want = Path::new("/new")
            .join("tls")
            .join(id.to_string())
            .join("ca.pem");
        assert_eq!(t["TLSCACert"], want.to_string_lossy().as_ref());
        assert_eq!(t["TLSKey"], "");
    }

    #[tokio::test]
    async fn restore_refused_once_initialized() {
        use crate::api::testutil::*;
        let (app, jwt) = app_with_admin().await;
        let (st, _) = call(
            &app,
            "POST",
            "/api/backup",
            Some(&jwt),
            json!({"Password":"x"}),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_IMPLEMENTED);
        let req = axum::http::Request::post("/api/restore")
            .header("content-type", "multipart/form-data; boundary=B")
            .body(Body::from("--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"b\"\r\n\r\nx\r\n--B--\r\n"))
            .unwrap();
        let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
