//! Storage: every object is a JSON document in a named bucket,
//! keyed by its numeric `Id`. Objects keep their API field names, so API handlers can return
//! them as stored.
use rusqlite::{Connection, OptionalExtension, params, types::Type};
use serde_json::Value;

pub type Db = Connection;

pub fn open(path: &str) -> rusqlite::Result<Db> {
    let c = Connection::open(path)?;
    #[cfg(unix)]
    if path != ":memory:" && !path.starts_with("file::memory:") {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let pragmas = if path == ":memory:" {
        "PRAGMA busy_timeout=5000;"
    } else {
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;"
    };
    c.execute_batch(pragmas)?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS objects(bucket TEXT NOT NULL, id INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(bucket, id));
         CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    Ok(c)
}

fn parse(s: String) -> rusqlite::Result<Value> {
    serde_json::from_str(&s)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(e)))
}

/// Runs `f` inside a SQLite savepoint, rolling back on error.
pub fn tx<T>(c: &Db, f: impl FnOnce(&Db) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    c.execute_batch("SAVEPOINT rdockr_tx")?;
    match f(c) {
        Ok(v) => {
            c.execute_batch("RELEASE rdockr_tx")?;
            Ok(v)
        }
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK TO rdockr_tx; RELEASE rdockr_tx");
            Err(e)
        }
    }
}

pub fn get(c: &Db, bucket: &str, id: i64) -> rusqlite::Result<Option<Value>> {
    c.query_row(
        "SELECT data FROM objects WHERE bucket=?1 AND id=?2",
        params![bucket, id],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(parse)
    .transpose()
}

pub fn list(c: &Db, bucket: &str) -> rusqlite::Result<Vec<Value>> {
    let mut s = c.prepare("SELECT data FROM objects WHERE bucket=?1 ORDER BY id")?;
    s.query_map([bucket], |r| r.get::<_, String>(0))?
        .map(|r| parse(r?))
        .collect()
}

/// Stores `obj` under a fresh id, writes that id into `obj["Id"]` and returns it.
/// Ids are never reused, so a deleted user's or team's grants cannot pass to a newcomer.
pub fn insert(c: &Db, bucket: &str, obj: &mut Value) -> rusqlite::Result<i64> {
    let prev = obj.get("Id").cloned();
    let res = tx(c, |c| {
        let key = format!("seq:{bucket}");
        let id: i64 = c.query_row(
            "SELECT MAX(COALESCE((SELECT MAX(id) FROM objects WHERE bucket=?1), 0),
                        COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key=?2), 0)) + 1",
            params![bucket, key],
            |r| r.get(0),
        )?;
        c.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, id.to_string()],
        )?;
        obj["Id"] = id.into();
        put(c, bucket, id, obj)?;
        Ok(id)
    });
    if res.is_err() {
        match prev {
            Some(v) => obj["Id"] = v,
            None => {
                if let Some(m) = obj.as_object_mut() {
                    m.remove("Id");
                }
            }
        }
    }
    res
}

/// Creates or replaces the object with this id.
pub fn put(c: &Db, bucket: &str, id: i64, obj: &Value) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO objects(bucket, id, data) VALUES(?1, ?2, ?3) ON CONFLICT(bucket, id) DO UPDATE SET data=excluded.data",
        params![bucket, id, obj.to_string()],
    )?;
    Ok(())
}

/// Returns whether an object was deleted.
pub fn delete(c: &Db, bucket: &str, id: i64) -> rusqlite::Result<bool> {
    Ok(c.execute(
        "DELETE FROM objects WHERE bucket=?1 AND id=?2",
        params![bucket, id],
    )? > 0)
}

pub fn meta(c: &Db, key: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .optional()
}

/// Returns the stored value for `key`, creating it with `init` on first use.
pub fn meta_or_init(c: &Db, key: &str, init: impl FnOnce() -> String) -> rusqlite::Result<String> {
    c.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES(?1, ?2)",
        [key, &init()],
    )?;
    Ok(meta(c, key)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn buckets() {
        let c = open(":memory:").unwrap();
        let mut a = json!({"Name": "a"});
        let mut b = json!({"Name": "b"});
        assert_eq!(insert(&c, "x", &mut a).unwrap(), 1);
        assert_eq!(insert(&c, "x", &mut b).unwrap(), 2);
        assert_eq!(
            insert(&c, "y", &mut json!({})).unwrap(),
            1,
            "ids are per bucket"
        );
        assert_eq!(get(&c, "x", 2).unwrap().unwrap()["Name"], "b");
        b["Name"] = "B".into();
        put(&c, "x", 2, &b).unwrap();
        assert_eq!(list(&c, "x").unwrap()[1]["Name"], "B");
        assert!(delete(&c, "x", 1).unwrap());
        assert!(!delete(&c, "x", 1).unwrap());
        assert!(delete(&c, "x", 2).unwrap());
        assert_eq!(
            insert(&c, "x", &mut json!({})).unwrap(),
            3,
            "ids are not reused"
        );
        assert_eq!(meta_or_init(&c, "k", || "v1".into()).unwrap(), "v1");
        assert_eq!(meta_or_init(&c, "k", || "v2".into()).unwrap(), "v1");
    }
}
