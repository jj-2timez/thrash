use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::rc::Rc;
use std::str::FromStr;

use http::HeaderMap;
use http::header::{COOKIE, HOST, HeaderName, HeaderValue};
use quiche::h3::NameValue;
use serde::de::DeserializeOwned;

pub(crate) type StateMap = HashMap<TypeId, Box<dyn Any>>;
pub(crate) type RouteParams = Vec<(String, String)>;

/// HTTP method supported by `thrash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
    Any,
    Other,
}

impl Method {
    pub fn from_bytes(b: &[u8]) -> Self {
        match b {
            b"GET" => Self::Get,
            b"POST" => Self::Post,
            b"PUT" => Self::Put,
            b"DELETE" => Self::Delete,
            b"PATCH" => Self::Patch,
            b"HEAD" => Self::Head,
            b"OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Any => "ANY",
            Self::Other => "OTHER",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An incoming HTTP/3 request with Vial-compatible helpers for params, queries, forms, cookies, JSON, and state.
pub struct Request {
    pub method: Method,
    pub path: String,
    pub raw_query: Option<String>,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub peer_addr: Option<SocketAddr>,
    params: RouteParams,
    query_params: Vec<(String, String)>,
    form_cache: OnceCell<Vec<(String, String)>>,
    extensions: StateMap,
    app_state: Rc<StateMap>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("raw_query", &self.raw_query)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Request {
    pub fn new(method: Method, raw_target: impl Into<String>) -> Self {
        let raw = raw_target.into();
        let (path, raw_query, query_params) = split_path_and_query(&raw);
        Self {
            method,
            path,
            raw_query,
            headers: HeaderMap::new(),
            body: Vec::new(),
            peer_addr: None,
            params: Vec::new(),
            query_params,
            form_cache: OnceCell::new(),
            extensions: HashMap::new(),
            app_state: Rc::new(HashMap::new()),
        }
    }

    pub(crate) fn from_h3(
        h3_headers: &[quiche::h3::Header],
        body: Vec<u8>,
        peer_addr: Option<SocketAddr>,
    ) -> Self {
        let mut method = Method::Other;
        let mut raw_target = "/";
        let mut authority: Option<&[u8]> = None;
        let mut headers = HeaderMap::with_capacity(h3_headers.len());

        for h in h3_headers {
            match h.name() {
                b":method" => method = Method::from_bytes(h.value()),
                b":path" => raw_target = std::str::from_utf8(h.value()).unwrap_or("/"),
                b":authority" => authority = Some(h.value()),
                name if name.starts_with(b":") => {}
                name => {
                    if let (Ok(k), Ok(v)) = (
                        HeaderName::from_bytes(name),
                        HeaderValue::from_bytes(h.value()),
                    ) {
                        headers.append(k, v);
                    }
                }
            }
        }

        if !headers.contains_key(HOST)
            && let Some(auth) = authority
            && let Ok(val) = HeaderValue::from_bytes(auth)
        {
            headers.insert(HOST, val);
        }

        // RFC 9114 §4.2.1: coalesce split HTTP/3 `cookie` header lines with `"; "`.
        coalesce_cookie_headers(&mut headers);

        let (path, raw_query, query_params) = split_path_and_query(raw_target);
        Self {
            method,
            path,
            raw_query,
            headers,
            body,
            peer_addr,
            params: Vec::new(),
            query_params,
            form_cache: OnceCell::new(),
            extensions: HashMap::new(),
            app_state: Rc::new(HashMap::new()),
        }
    }

    pub fn with_header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(name.as_ref().as_bytes()),
            HeaderValue::from_str(value.as_ref()),
        ) {
            self.headers.insert(k, v);
        }
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self.form_cache.take();
        self
    }

    /// Full request path including `?query`, if present (Vial-compatible).
    pub fn full_path(&self) -> Cow<'_, str> {
        match &self.raw_query {
            Some(q) if !q.is_empty() => Cow::Owned(format!("{}?{q}", self.path)),
            _ => Cow::Borrowed(&self.path),
        }
    }

    /// Matched route parameter (percent-decoded, e.g. `:id` from `/users/:id`).
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Vial-compatible alias for [`Request::param`].
    pub fn arg(&self, name: &str) -> Option<&str> {
        self.param(name)
    }

    /// Parse a route parameter directly into `T` (e.g. `req.param_parse::<u64>("id")`).
    pub fn param_parse<T: FromStr>(&self, name: &str) -> Option<T> {
        self.param(name)?.parse().ok()
    }

    /// Query string parameter (decoded via `application/x-www-form-urlencoded`).
    pub fn query(&self, key: &str) -> Option<&str> {
        self.query_params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Check whether a query parameter is present (Vial-compatible).
    pub fn has_query(&self, key: &str) -> bool {
        self.query_params.iter().any(|(k, _)| k == key)
    }

    /// All values for a repeated query string key (e.g. `?tag=a&tag=b`).
    pub fn query_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.query_params
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Parse `application/x-www-form-urlencoded` POST body data and return field `key`.
    pub fn form(&self, key: &str) -> Option<&str> {
        self.parsed_form()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Return all values for a repeated form field `key`.
    pub fn form_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.parsed_form()
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn parsed_form(&self) -> &[(String, String)] {
        self.form_cache
            .get_or_init(|| form_urlencoded::parse(&self.body).into_owned().collect())
    }

    /// Case-insensitive request header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    /// Retrieve a cookie value by name from the `Cookie` header.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        for hdr in self.headers.get_all(COOKIE) {
            let Ok(raw) = hdr.to_str() else { continue };
            for pair in raw.split(';') {
                let Some((k, v)) = pair.trim().split_once('=') else {
                    continue;
                };
                if k.trim() == name {
                    let v = v.trim();
                    return Some(
                        v.strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .unwrap_or(v),
                    );
                }
            }
        }
        None
    }

    /// Body as UTF-8 `&str`.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Vial-compatible alias returning `""` if the body is not valid UTF-8.
    pub fn body_str(&self) -> &str {
        self.text().unwrap_or("")
    }

    /// Deserialize JSON body.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    /// Access shared application state registered via [`crate::App::state`].
    pub fn state<T: 'static>(&self) -> Option<&T> {
        self.app_state
            .get(&TypeId::of::<T>())
            .and_then(|v| v.downcast_ref::<T>())
    }

    /// Attach per-request data (typically from middleware).
    pub fn set_ext<T: 'static>(&mut self, value: T) {
        self.extensions.insert(TypeId::of::<T>(), Box::new(value));
    }

    /// Read per-request data attached by middleware.
    pub fn ext<T: 'static>(&self) -> Option<&T> {
        self.extensions
            .get(&TypeId::of::<T>())
            .and_then(|v| v.downcast_ref::<T>())
    }

    pub(crate) fn attach_route(&mut self, params: RouteParams, app_state: Rc<StateMap>) {
        self.params = params;
        self.app_state = app_state;
    }
}

pub(crate) fn coalesce_cookie_headers(headers: &mut HeaderMap) {
    if headers.get_all(COOKIE).iter().count() <= 1 {
        return;
    }
    let joined: Vec<&str> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if let Ok(val) = HeaderValue::from_str(&joined.join("; ")) {
        headers.insert(COOKIE, val);
    }
}

fn split_path_and_query(raw: &str) -> (String, Option<String>, Vec<(String, String)>) {
    let without_frag = raw.split('#').next().unwrap_or("/");
    let normalize = |p: &str| {
        if p.is_empty() {
            String::from("/")
        } else if p.starts_with('/') || p == "*" {
            p.to_owned()
        } else {
            format!("/{p}")
        }
    };
    match without_frag.split_once('?') {
        Some((path, query)) => {
            let params = form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            (normalize(path), Some(query.to_owned()), params)
        }
        None => (normalize(without_frag), None, Vec::new()),
    }
}
