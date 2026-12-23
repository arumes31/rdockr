//! `POST /api/backup` (admin): a tar.gz of the data directory with a consistent copy of the
//! database. `POST /api/restore` (public, setup token, only before the first admin exists).
//! shortcut: password-encrypted archives (`Password`) are refused with 501, not
//! silently written in clear text; add AES encryption if needed.
use super::{ApiResult, Claims, auth, bad_request, err, internal, require_admin, users};
use crate::{AppState, db};
use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{Multipart, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::post,
};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::Deserialize;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const DB_FILE: &str = "rdockr.db";
const MAX_BACKUP_REQ: usize = 64 * 1024;
const MAX_RESTORE_UPLOAD: u64 = 512 << 20;
const MAX_RESTORE_UNPACKED: u64 = 1 << 30;
const MAX_RESTORE_ENTRIES: usize = 10_000;

/// Removes a temp file or directory on drop so panics and early returns never leave dumps behind.
struct TempGuard(PathBuf);
impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = std::fs::remove_dir_all(&self.0);
        } else {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// Routes behind the login.
pub fn routes() -> Router<AppState> {
    Router::new().route("/api/backup", post(backup))
}

/// Routes without a login (restore runs before any user exists).
pub fn open_routes() -> Router<AppState> {
    // Backups can far exceed axum's 2 MB default body limit.
    Router::new().route(
        "/api/restore",
        post(restore).layer(axum::extract::DefaultBodyLimit::max(
            MAX_RESTORE_UPLOAD as usize + (1 << 20),
        )),
    )
}

fn no_encryption() -> super::ApiError {
    err(
        StatusCode::NOT_IMPLEMENTED,
        "Password-protected backups are not supported",
        "Send an empty Password",
    )
}

#[derive(Deserialize)]
struct BackupReq {
    #[serde(rename = "Password", default)]
    password: String,
}

async fn backup(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    body: Bytes,
) -> ApiResult<Response> {
    require_admin(&c)?;
    if body.len() > MAX_BACKUP_REQ {
        return Err(bad_request("Backup request body too large"));
    }
    if !body.is_empty() {
        let p: Option<BackupReq> = serde_json::from_slice(&body)
            .map_err(|e| bad_request(&format!("Invalid backup request: {e}")))?;
        if p.is_some_and(|r| !r.password.is_empty()) {
            return Err(no_encryption());
        }
    }
    let data = super::data_dir();
    let s2 = s.clone();
    let data2 = data.clone();
    let bytes = tokio::task::spawn_blocking(move || -> ApiResult<Vec<u8>> {
        std::fs::create_dir_all(&data2).map_err(internal)?;
        let snapshot = data2.join(format!(".backup-{}.db", uuid::Uuid::new_v4().simple()));
        let _guard = TempGuard(snapshot.clone());
        s2.db
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .execute("VACUUM INTO ?1", [snapshot.to_string_lossy()])?;
        archive(&data2, &snapshot).map_err(internal)
    })
    .await
    .map_err(internal)??;
    let name = format!("rdockr-backup_{}.tar.gz", super::now_secs());
    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-gzip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename={name}"),
        )
        .body(Body::from(bytes))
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
        } else if e.file_type()?.is_file() {
            t.append_path_with_name(e.path(), &name)?;
        }
    }
    t.into_inner()?.finish()
}

/// Unpacks only regular files and directories within `tmp`, refusing symlinks, hardlinks,
/// traversal, dotfiles, `rdockr.db*` sidecars, excessive entry counts, and gzip bombs.
fn safe_unpack(reader: impl Read, tmp: &Path) -> Result<(), String> {
    std::fs::create_dir_all(tmp).map_err(|e| e.to_string())?;
    let mut tar = tar::Archive::new(GzDecoder::new(reader));
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in tar.entries().map_err(|e| e.to_string())? {
        count += 1;
        if count > MAX_RESTORE_ENTRIES {
            return Err("too many entries in backup archive".into());
        }
        let mut entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.header().entry_type();
        if !matches!(kind, tar::EntryType::Regular | tar::EntryType::Directory) {
            return Err(format!("disallowed entry type in backup archive: {kind:?}"));
        }
        let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let mut clean = PathBuf::new();
        for comp in raw_path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(p) => {
                    let s = p.to_string_lossy();
                    if clean.as_os_str().is_empty() && s.starts_with('.') {
                        return Err(format!("disallowed top-level dotfile: {s}"));
                    }
                    if clean.as_os_str().is_empty() && s.starts_with(DB_FILE) && s != DB_FILE {
                        return Err(format!("disallowed database sidecar: {s}"));
                    }
                    clean.push(p);
                }
                _ => return Err("disallowed path in backup archive".into()),
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let dest = tmp.join(&clean);
        if kind == tar::EntryType::Directory {
            std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let remaining = MAX_RESTORE_UNPACKED.saturating_sub(total);
        let mut limited = entry.by_ref().take(remaining + 1);
        let mut out = std::fs::File::create(&dest).map_err(|e| e.to_string())?;
        let written = std::io::copy(&mut limited, &mut out).map_err(|e| e.to_string())?;
        total = total.saturating_add(written);
        if total > MAX_RESTORE_UNPACKED {
            return Err("backup archive exceeds maximum unpacked size".into());
        }
    }
    Ok(())
}

async fn restore(
    State(s): State<AppState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> ApiResult<StatusCode> {
    auth::check_setup_token(&s, &headers)?;
    if users::admin_exists(&s.db.lock().unwrap_or_else(|e| e.into_inner()))? {
        return Err(bad_request("Cannot restore already initialized instance"));
    }
    let data = super::data_dir();
    std::fs::create_dir_all(&data).map_err(internal)?;
    let upload_path = data.join(format!(
        ".restore-upload-{}.tar.gz",
        uuid::Uuid::new_v4().simple()
    ));
    let _upload_guard = TempGuard(upload_path.clone());
    let mut has_file = false;
    let mut password_nonempty = false;
    while let Some(mut field) = form
        .next_field()
        .await
        .map_err(|e| bad_request(&e.to_string()))?
    {
        match field.name().unwrap_or("") {
            "password" | "Password" => {
                let b = field
                    .bytes()
                    .await
                    .map_err(|e| bad_request(&e.to_string()))?;
                if !b.is_empty() {
                    password_nonempty = true;
                }
            }
            "file" => {
                use tokio::io::AsyncWriteExt;
                let mut f = tokio::fs::File::create(&upload_path)
                    .await
                    .map_err(internal)?;
                let mut written = 0u64;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| bad_request(&e.to_string()))?
                {
                    written = written.saturating_add(chunk.len() as u64);
                    if written > MAX_RESTORE_UPLOAD {
                        return Err(bad_request("Backup file exceeds maximum upload size"));
                    }
                    f.write_all(&chunk).await.map_err(internal)?;
                }
                f.sync_all().await.map_err(internal)?;
                has_file = written > 0;
            }
            _ => {}
        }
    }
    if password_nonempty {
        return Err(no_encryption());
    }
    if !has_file {
        return Err(bad_request("Invalid backup file"));
    }
    let s2 = s.clone();
    let tmp = data.join(format!(".restore-{}", uuid::Uuid::new_v4().simple()));
    tokio::task::spawn_blocking(move || -> ApiResult<()> {
        let _tmp_guard = TempGuard(tmp.clone());
        let file = std::fs::File::open(&upload_path).map_err(internal)?;
        safe_unpack(file, &tmp)
            .map_err(|e| bad_request(&format!("Invalid backup archive: {e}")))?;
        let restored = tmp.join(DB_FILE);
        if !restored.is_file() {
            return Err(bad_request("The backup archive holds no database"));
        }
        // Validate the restored DB can be opened and has expected tables before touching files.
        {
            let probe = db::open(
                restored
                    .to_str()
                    .ok_or_else(|| bad_request("Invalid path"))?,
            )
            .map_err(|e| bad_request(&format!("Invalid backup database: {e}")))?;
            let _: i64 = probe
                .query_row("SELECT COUNT(*) FROM objects", [], |r| r.get(0))
                .map_err(|e| bad_request(&format!("Invalid backup database: {e}")))?;
            let _: i64 = probe
                .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
                .map_err(|e| bad_request(&format!("Invalid backup database: {e}")))?;
        }
        let conn = s2.db.lock().unwrap_or_else(|e| e.into_inner());
        // Checked again under the lock, so a racing admin init cannot be overwritten.
        if users::admin_exists(&conn)? {
            return Err(bad_request("Cannot restore already initialized instance"));
        }
        // Stage sidecar files into place BEFORE committing the DB swap so a filesystem error
        // never leaves the instance locked as initialized with missing TLS/compose files.
        let mut moved: Vec<(PathBuf, Option<PathBuf>)> = vec![];
        let move_res = (|| -> std::io::Result<()> {
            for e in std::fs::read_dir(&tmp)? {
                let e = e?;
                let name = e.file_name();
                if name == DB_FILE {
                    continue;
                }
                let dest = data.join(&name);
                let backup_old = if dest.exists() {
                    let b = data.join(format!(
                        ".restore-old-{}-{}",
                        uuid::Uuid::new_v4().simple(),
                        name.to_string_lossy()
                    ));
                    std::fs::rename(&dest, &b)?;
                    Some(b)
                } else {
                    None
                };
                if let Err(err) = std::fs::rename(e.path(), &dest) {
                    if let Some(ref b) = backup_old {
                        let _ = std::fs::rename(b, &dest);
                    }
                    return Err(err);
                }
                moved.push((dest, backup_old));
            }
            Ok(())
        })();
        if let Err(e) = move_res {
            for (dest, old) in moved.into_iter().rev() {
                let _ = if dest.is_dir() {
                    std::fs::remove_dir_all(&dest)
                } else {
                    std::fs::remove_file(&dest)
                };
                if let Some(old) = old {
                    let _ = std::fs::rename(old, dest);
                }
            }
            return Err(internal(e));
        }
        if let Err(e) = (|| -> rusqlite::Result<()> {
            load_database(&conn, &restored)?;
            rebase_tls(&conn, &data)?;
            rebase_project_paths(&conn, &data)?;
            Ok(())
        })() {
            for (dest, old) in moved.into_iter().rev() {
                let _ = if dest.is_dir() {
                    std::fs::remove_dir_all(&dest)
                } else {
                    std::fs::remove_file(&dest)
                };
                if let Some(old) = old {
                    let _ = std::fs::rename(old, dest);
                }
            }
            return Err(bad_request(&format!("Invalid backup database: {e}")));
        }
        for (_, old) in moved {
            if let Some(old) = old {
                let _ = if old.is_dir() {
                    std::fs::remove_dir_all(&old)
                } else {
                    std::fs::remove_file(&old)
                };
            }
        }
        Ok(())
    })
    .await
    .map_err(internal)??;
    super::activity::record(&s, "", "restore", "/api/restore", 200);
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
                .filter(|s| !s.is_empty())
                .and_then(|p| p.rsplit(['/', '\\']).next())
                .filter(|n| !n.is_empty())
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

/// Points restored compose stacks and custom templates into this data directory.
fn rebase_project_paths(conn: &db::Db, data: &Path) -> rusqlite::Result<()> {
    for (bucket, sub) in [
        ("stacks", "compose"),
        ("custom_templates", "custom_templates"),
    ] {
        for mut item in db::list(conn, bucket)? {
            let Some(id) = item["Id"].as_i64() else {
                continue;
            };
            if item["ProjectPath"].as_str().is_some_and(|p| !p.is_empty()) {
                let path = data.join(sub).join(id.to_string());
                item["ProjectPath"] = path.to_string_lossy().into();
                db::put(conn, bucket, id, &item)?;
            }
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
        safe_unpack(bytes.as_slice(), &out).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn safe_unpack_rejects_symlinks_and_sidecars() {
        let dir = std::env::temp_dir().join(format!("rdockr-su-{}", uuid::Uuid::new_v4().simple()));
        type TarOut = tar::Builder<GzEncoder<Vec<u8>>>;
        let make_tar = |build: &dyn Fn(&mut TarOut)| -> Vec<u8> {
            let mut t = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
            build(&mut t);
            t.into_inner().unwrap().finish().unwrap()
        };
        let symlink = make_tar(&|t| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_cksum();
            t.append_link(&mut h, "evil", "/etc/passwd").unwrap();
        });
        assert!(safe_unpack(symlink.as_slice(), &dir.join("a")).is_err());

        let wal = make_tar(&|t| {
            let data = b"bad";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o600);
            h.set_cksum();
            t.append_data(&mut h, "rdockr.db-wal", &data[..]).unwrap();
        });
        assert!(safe_unpack(wal.as_slice(), &dir.join("b")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restored_tls_and_project_paths_follow_the_data_dir() {
        let conn = db::open(":memory:").unwrap();
        let bucket = crate::api::endpoints::BUCKET;
        let mut e = json!({"TLSConfig": {"TLS": true, "TLSCACert": "C:\\old\\tls\\9\\ca.pem", "TLSKey": ""}});
        let id = db::insert(&conn, bucket, &mut e).unwrap();
        db::insert(&conn, bucket, &mut json!({"TLSConfig": {"TLS": false}})).unwrap();
        let sid = db::insert(
            &conn,
            "stacks",
            &mut json!({"ProjectPath": "/old/compose/1"}),
        )
        .unwrap();
        rebase_tls(&conn, Path::new("/new")).unwrap();
        rebase_project_paths(&conn, Path::new("/new")).unwrap();
        let t = &db::get(&conn, bucket, id).unwrap().unwrap()["TLSConfig"];
        let want = Path::new("/new")
            .join("tls")
            .join(id.to_string())
            .join("ca.pem");
        assert_eq!(t["TLSCACert"], want.to_string_lossy().as_ref());
        assert_eq!(t["TLSKey"], "");
        let sp = db::get(&conn, "stacks", sid).unwrap().unwrap()["ProjectPath"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            sp,
            Path::new("/new")
                .join("compose")
                .join(sid.to_string())
                .to_string_lossy()
        );
    }

    #[tokio::test]
    async fn restore_refused_once_initialized_and_malformed_backup_rejected() {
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
        // Non-JSON Content-Type carrying Password must NOT silently write an unencrypted backup.
        let req = axum::http::Request::post("/api/backup")
            .header("authorization", format!("Bearer {jwt}"))
            .header("content-type", "text/plain")
            .body(Body::from(r#"{"Password":"secret"}"#))
            .unwrap();
        let res = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED);
        let req = axum::http::Request::post("/api/backup")
            .header("authorization", format!("Bearer {jwt}"))
            .header("content-type", "application/json")
            .body(Body::from("{not-json"))
            .unwrap();
        let res = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let req = axum::http::Request::post("/api/restore")
            .header("content-type", "multipart/form-data; boundary=B")
            .body(Body::from("--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"b\"\r\n\r\nx\r\n--B--\r\n"))
            .unwrap();
        let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
