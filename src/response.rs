use std::borrow::Cow;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderName, HeaderValue, LOCATION, SERVER,
    SET_COOKIE, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, StatusCode};
use serde::Serialize;

/// An outgoing HTTP/3 response with Vial-compatible builders, static file helpers, cookies, and JSON.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        let body = if matches!(status, 100..=199 | 204 | 304) {
            Vec::new()
        } else {
            body.into()
        };
        Self {
            status,
            headers: HeaderMap::new(),
            body,
        }
    }

    pub fn status(status: u16) -> Self {
        Self::new(status, Vec::new())
    }

    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, body)
    }

    pub fn text(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, body).content_type("text/plain; charset=utf-8")
    }

    pub fn html(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, body).content_type("text/html; charset=utf-8")
    }

    pub fn json<T: Serialize>(value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => Self::new(200, bytes).content_type("application/json"),
            Err(err) => Self::internal_error(format!("JSON error: {err}")),
        }
    }

    /// Serve a file from disk synchronously (Vial-compatible `Response::from_file`),
    /// inferring `Content-Type` and `ETag`, or returning `404 Not Found` if missing.
    pub fn from_file(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        match (std::fs::metadata(path), std::fs::read(path)) {
            (Ok(meta), Ok(bytes)) if meta.is_file() => build_file_response(path, &meta, bytes),
            _ => Self::not_found("Not Found"),
        }
    }

    /// Async counterpart to [`Response::from_file`] powered by `monoio::fs`.
    pub async fn from_file_async(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => match read_file_bytes(path, &meta).await {
                Ok(bytes) => build_file_response(path, &meta, bytes),
                Err(_) => Self::not_found("Not Found"),
            },
            _ => Self::not_found("Not Found"),
        }
    }

    pub fn created(body: impl Into<Vec<u8>>) -> Self {
        Self::new(201, body)
    }

    pub fn no_content() -> Self {
        Self::status(204)
    }

    /// 302 Found redirect.
    pub fn redirect(location: impl AsRef<str>) -> Self {
        Self::status(302).header(LOCATION.as_str(), location.as_ref())
    }

    /// Vial-compatible alias for [`Response::redirect`].
    pub fn redirect_to(location: impl AsRef<str>) -> Self {
        Self::redirect(location)
    }

    pub fn bad_request(body: impl Into<Vec<u8>>) -> Self {
        Self::new(400, body)
    }

    pub fn unauthorized(body: impl Into<Vec<u8>>) -> Self {
        Self::new(401, body)
    }

    pub fn forbidden(body: impl Into<Vec<u8>>) -> Self {
        Self::new(403, body)
    }

    pub fn not_found(body: impl Into<Vec<u8>>) -> Self {
        Self::new(404, body)
    }

    pub fn method_not_allowed(body: impl Into<Vec<u8>>) -> Self {
        Self::new(405, body)
    }

    pub fn internal_error(body: impl Into<Vec<u8>>) -> Self {
        Self::new(500, body)
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        if matches!(status, 100..=199 | 204 | 304) {
            self.body.clear();
        }
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        if !matches!(self.status, 100..=199 | 204 | 304) {
            self.body = body.into();
        }
        self
    }

    pub fn header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(name.as_ref().as_bytes()),
            HeaderValue::from_str(value.as_ref()),
        ) {
            self.headers.insert(k, v);
        }
        self
    }

    pub fn with_header(self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.header(name, value)
    }

    pub fn append_header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(name.as_ref().as_bytes()),
            HeaderValue::from_str(value.as_ref()),
        ) {
            self.headers.append(k, v);
        }
        self
    }

    /// Append a `Set-Cookie` header (`name=value; Path=/; HttpOnly; SameSite=Lax`),
    /// rejecting names or values containing control characters or `;`.
    pub fn set_cookie(self, name: &str, value: &str) -> Self {
        if !is_valid_cookie_part(name, true) || !is_valid_cookie_part(value, false) {
            return self;
        }
        self.append_header(
            SET_COOKIE.as_str(),
            format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax"),
        )
    }

    /// Expire/delete a cookie (`Max-Age=0`).
    pub fn remove_cookie(self, name: &str) -> Self {
        if !is_valid_cookie_part(name, true) {
            return self;
        }
        self.append_header(SET_COOKIE.as_str(), format!("{name}=; Path=/; Max-Age=0"))
    }

    pub fn get_header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    pub fn get_headers(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    pub fn content_type(self, value: impl AsRef<str>) -> Self {
        self.header(CONTENT_TYPE.as_str(), value)
    }

    /// Normalize into HTTP/3 response headers + body (RFC 9114 §4.2).
    pub(crate) fn into_h3_parts(mut self) -> (Vec<quiche::h3::Header>, Vec<u8>) {
        let status =
            StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        // RFC 9114 §4.2: strip forbidden connection-specific HTTP/1.x headers.
        for forbidden in [
            CONNECTION,
            TRANSFER_ENCODING,
            UPGRADE,
            HeaderName::from_static("keep-alive"),
            HeaderName::from_static("proxy-connection"),
        ] {
            self.headers.remove(forbidden);
        }

        if status.is_informational() || status == StatusCode::NO_CONTENT {
            self.headers.remove(CONTENT_LENGTH);
            self.body.clear();
        } else if status == StatusCode::NOT_MODIFIED {
            self.body.clear();
        } else if !self.headers.contains_key(CONTENT_LENGTH)
            && let Ok(v) = HeaderValue::from_str(&self.body.len().to_string())
        {
            self.headers.insert(CONTENT_LENGTH, v);
        }

        if !self.headers.contains_key(SERVER) {
            self.headers.insert(SERVER, HeaderValue::from_static("thrash"));
        }

        let mut h3_headers = Vec::with_capacity(self.headers.len() + 1);
        h3_headers.push(quiche::h3::Header::new(
            b":status",
            status.as_str().as_bytes(),
        ));
        for (name, val) in &self.headers {
            h3_headers.push(quiche::h3::Header::new(
                name.as_str().as_bytes(),
                val.as_bytes(),
            ));
        }

        (h3_headers, self.body)
    }
}

pub(crate) async fn read_file_bytes(path: &Path, meta: &std::fs::Metadata) -> io::Result<Vec<u8>> {
    if meta.len() == 0 {
        return Ok(Vec::new());
    }
    monoio::fs::read(path).await
}

impl From<u16> for Response {
    fn from(status: u16) -> Self {
        Self::status(status)
    }
}

impl From<StatusCode> for Response {
    fn from(status: StatusCode) -> Self {
        Self::status(status.as_u16())
    }
}

impl From<&str> for Response {
    fn from(s: &str) -> Self {
        Self::html(s.as_bytes().to_vec())
    }
}

impl From<String> for Response {
    fn from(s: String) -> Self {
        Self::html(s)
    }
}

pub(crate) fn build_file_response(
    path: &Path,
    meta: &std::fs::Metadata,
    bytes: Vec<u8>,
) -> Response {
    Response::ok(bytes)
        .content_type(guess_mime(path))
        .header(ETAG.as_str(), compute_etag(meta))
}

pub(crate) fn compute_etag(meta: &std::fs::Metadata) -> String {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("W/\"{:x}-{:x}\"", meta.len(), mtime)
}

pub(crate) fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "csv" => "text/csv; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        _ => "application/octet-stream",
    }
}

fn is_valid_cookie_part(s: &str, is_name: bool) -> bool {
    if is_name && (s.is_empty() || s.contains('=')) {
        return false;
    }
    !s.chars().any(|c| c.is_control() || c == ';')
}

/// Types that can be returned from handlers and middleware (also exported as [`Responder`]).
pub trait IntoResponse {
    fn into_response(self) -> Response;
}

pub use IntoResponse as Responder;

impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response {
        Response::html(self)
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Response {
        Response::html(self)
    }
}

impl IntoResponse for Cow<'static, str> {
    fn into_response(self) -> Response {
        Response::html(self.into_owned())
    }
}

impl IntoResponse for Vec<u8> {
    fn into_response(self) -> Response {
        Response::ok(self)
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response {
        Response::no_content()
    }
}

impl IntoResponse for u16 {
    fn into_response(self) -> Response {
        Response::status(self)
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response {
        Response::status(self.as_u16())
    }
}

impl<B: Into<Vec<u8>>> IntoResponse for (u16, B) {
    fn into_response(self) -> Response {
        Response::new(self.0, self.1)
    }
}

impl<B: Into<Vec<u8>>> IntoResponse for (StatusCode, B) {
    fn into_response(self) -> Response {
        Response::new(self.0.as_u16(), self.1)
    }
}

impl<T: IntoResponse> IntoResponse for Option<T> {
    fn into_response(self) -> Response {
        match self {
            Some(v) => v.into_response(),
            None => Response::not_found("Not Found"),
        }
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    fn into_response(self) -> Response {
        match self {
            Ok(ok) => ok.into_response(),
            Err(err) => err.into_response(),
        }
    }
}
