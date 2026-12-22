use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// JWT claims.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Claims {
    pub id: i64,
    pub username: String,
    /// 1 = administrator, 2 = standard user.
    pub role: i64,
    pub scope: String,
    pub force_change_password: bool,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    /// Must match the user's stored `TokenGen` (bumped on password change).
    #[serde(default)]
    pub token_gen: u64,
}

impl Claims {
    pub fn is_admin(&self) -> bool {
        self.role == 1
    }
}

/// Error body: `{"message": ..., "details": ...}`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub details: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "message": self.message, "details": self.details })),
        )
            .into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Database error",
            &e.to_string(),
        )
    }
}

pub fn err(status: StatusCode, message: &str, details: &str) -> ApiError {
    ApiError {
        status,
        message: message.into(),
        details: details.into(),
    }
}

pub fn bad_request(details: &str) -> ApiError {
    err(StatusCode::BAD_REQUEST, "Invalid request payload", details)
}

pub fn not_found(message: &str) -> ApiError {
    err(
        StatusCode::NOT_FOUND,
        message,
        "Object not found inside the database",
    )
}

/// 404 for a missing object, naming its bucket and key in the details.
pub fn not_found_key(message: &str, bucket: &str, id: i64) -> ApiError {
    err(
        StatusCode::NOT_FOUND,
        message,
        &format!("Object not found inside the database (bucket={bucket}, key={id})"),
    )
}

pub fn forbidden() -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Access denied to resource",
        "Access denied to resource",
    )
}

pub fn internal(e: impl std::fmt::Display) -> ApiError {
    err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal server error",
        &e.to_string(),
    )
}

pub fn require_admin(c: &Claims) -> ApiResult<()> {
    if c.is_admin() {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Reads a named cookie from a request's `Cookie` headers.
pub fn cookie_value<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(name)?.strip_prefix('='))
}

/// The data directory (`RDOCKR_DATA`) holding the database and stored files.
pub fn data_dir() -> std::path::PathBuf {
    if cfg!(test) {
        return std::env::temp_dir().join(format!("rdockr-test-data-{}", std::process::id()));
    }
    std::env::var("RDOCKR_DATA")
        .unwrap_or_else(|_| "./data".into())
        .into()
}

/// Reads a multipart form into (field name -> bytes).
pub async fn read_form(
    mut form: axum::extract::Multipart,
) -> ApiResult<std::collections::HashMap<String, Vec<u8>>> {
    let mut m = std::collections::HashMap::new();
    while let Some(f) = form
        .next_field()
        .await
        .map_err(|e| bad_request(&e.to_string()))?
    {
        let name = f.name().unwrap_or("").to_string();
        let b = f.bytes().await.map_err(|e| bad_request(&e.to_string()))?;
        m.insert(name, b.to_vec());
    }
    Ok(m)
}
