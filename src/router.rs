use std::any::TypeId;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::rc::Rc;

use http::header::ETAG;
use monoio_route::Tree;
use percent_encoding::percent_decode_str;

use crate::request::{Method, Request, RouteParams, StateMap};
use crate::response::{IntoResponse, Response, build_file_response, compute_etag, read_file_bytes};

const UNNAMED_WILDCARD: &str = "_thrash_wildcard";

/// Boxed `!Send` future used on `monoio`'s thread-per-core runtime.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Async route handler (implemented automatically for `async fn`, `fn`, `async |req|`, and `|req|`).
pub trait Handler: 'static {
    fn call(self: Rc<Self>, req: Request) -> BoxFuture<'static, Response>;
}

impl<F, R> Handler for F
where
    F: AsyncFn(Request) -> R + 'static,
    R: IntoResponse + 'static,
{
    fn call(self: Rc<Self>, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(async move { self(req).await.into_response() })
    }
}

#[doc(hidden)]
pub fn __coerce_handler<F, R>(f: F) -> F
where
    F: AsyncFn(Request) -> R + 'static,
    R: IntoResponse + 'static,
{
    f
}

/// Remainder of the middleware chain + final route handler.
pub struct Next {
    middlewares: Rc<Vec<Rc<dyn Middleware>>>,
    index: usize,
    handler: Rc<dyn Handler>,
}

impl Next {
    pub fn run(self, req: Request) -> BoxFuture<'static, Response> {
        if let Some(mw) = self.middlewares.get(self.index).cloned() {
            mw.handle(
                req,
                Next {
                    middlewares: self.middlewares,
                    index: self.index + 1,
                    handler: self.handler,
                },
            )
        } else {
            self.handler.call(req)
        }
    }
}

/// Onion-style async middleware (`async fn(Request, Next) -> Response` or `async |req, next|`).
pub trait Middleware: 'static {
    fn handle(self: Rc<Self>, req: Request, next: Next) -> BoxFuture<'static, Response>;
}

impl<F, R> Middleware for F
where
    F: AsyncFn(Request, Next) -> R + 'static,
    R: IntoResponse + 'static,
{
    fn handle(self: Rc<Self>, req: Request, next: Next) -> BoxFuture<'static, Response> {
        Box::pin(async move { self(req, next).await.into_response() })
    }
}

struct RouteEntry {
    handler: Rc<dyn Handler>,
    middlewares: Vec<Rc<dyn Middleware>>,
}

struct AssetMount {
    prefix: String,
    dir: PathBuf,
}

// ---------------------------------------------------------------------------
// `monoio-route` radix-tree wrapper (adds `{param}`, unnamed `*`, and `%2F`-safe decoding)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MethodTree {
    tree: Tree<RouteEntry>,
}

impl MethodTree {
    fn insert(&mut self, pattern: &str, entry: RouteEntry) -> Result<(), String> {
        let normalized = normalize_route_pattern(pattern)?;
        self.tree
            .insert(normalized.as_bytes(), entry)
            .map_err(|_| format!("duplicate or conflicting route `{pattern}`"))
    }

    fn at(&self, raw_path: &str) -> Option<(&RouteEntry, RouteParams)> {
        let lookup = decode_preserving_slashes_and_pct(if raw_path.is_empty() {
            "/"
        } else {
            raw_path
        });

        let (entry, raw_params) = self.tree.at(lookup.as_bytes()).or_else(|| {
            (lookup.len() > 1 && lookup.ends_with('/'))
                .then(|| self.tree.at(lookup.trim_end_matches('/').as_bytes()))
                .flatten()
        })?;

        let params = raw_params
            .into_iter()
            .map(|(k, v)| {
                let key = std::str::from_utf8(k).unwrap_or("");
                let key = if key == UNNAMED_WILDCARD { "*" } else { key };
                let val = percent_decode_str(std::str::from_utf8(v).unwrap_or(""))
                    .decode_utf8_lossy()
                    .into_owned();
                (key.to_owned(), val)
            })
            .collect();
        Some((entry, params))
    }
}

fn normalize_route_pattern(pattern: &str) -> Result<String, String> {
    let segs: Vec<&str> = pattern
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if segs.is_empty() {
        return Ok(String::from("/"));
    }

    let mut out = String::with_capacity(pattern.len() + 2);
    for (idx, &seg) in segs.iter().enumerate() {
        out.push('/');
        if let Some(star_pos) = seg.find('*') {
            if idx + 1 != segs.len() {
                return Err(format!(
                    "wildcard `{seg}` must be the final segment in `{pattern}`"
                ));
            }
            let (prefix, rest) = seg.split_at(star_pos);
            let wild = &rest[1..];
            out.push_str(&decode_preserving_slashes_and_pct(prefix));
            out.push('*');
            out.push_str(if wild.is_empty() { UNNAMED_WILDCARD } else { wild });
        } else {
            let converted = replace_brace_params(seg, pattern)?;
            if converted == ":" || converted.ends_with(':') {
                return Err(format!("empty route parameter in `{pattern}`"));
            }
            out.push_str(&decode_preserving_slashes_and_pct(&converted));
        }
    }
    Ok(out)
}

fn replace_brace_params(seg: &str, full: &str) -> Result<String, String> {
    if !seg.contains('{') && !seg.contains('}') {
        return Ok(seg.to_owned());
    }
    let mut out = String::with_capacity(seg.len());
    let mut rest = seg;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return Err(format!("unclosed `{{` in `{full}`"));
        };
        let name = &after_open[..close];
        if name.is_empty() {
            return Err(format!("empty route parameter in `{full}`"));
        }
        out.push(':');
        out.push_str(name);
        rest = &after_open[close + 1..];
    }
    if rest.contains('}') {
        return Err(format!("unmatched `}}` in `{full}`"));
    }
    out.push_str(rest);
    Ok(out)
}

/// Decode percent-escapes in a path EXCEPT `%2F`/`%2f` (`/`) and `%25` (`%`),
/// so encoded static bytes (e.g. `/%73ync` -> `/sync`) match `monoio-route` static nodes
/// while `%2F` stays inside a single `:param` segment and `%252F` is never double-decoded.
fn decode_preserving_slashes_and_pct(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let byte = (hi << 4) | lo;
            if byte == b'/' || byte == b'%' {
                decoded.extend_from_slice(&bytes[i..i + 3]);
            } else {
                decoded.push(byte);
            }
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Router (routes + global/route middleware + static assets with ETag / 304)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Router {
    trees: HashMap<Method, MethodTree>,
    any_tree: MethodTree,
    global_middlewares: Vec<Rc<dyn Middleware>>,
    asset_mounts: Vec<AssetMount>,
    state: Rc<StateMap>,
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_state<T: 'static>(&mut self, value: T) {
        Rc::get_mut(&mut self.state)
            .expect("state must be registered before serving")
            .insert(TypeId::of::<T>(), Box::new(value));
    }

    pub fn add_global_middleware<M: Middleware>(&mut self, mw: M) {
        self.global_middlewares.push(Rc::new(mw));
    }

    pub fn add_asset_dir(&mut self, url_prefix: &str, dir: PathBuf) {
        let trimmed = url_prefix.trim_end_matches('/');
        let prefix = if trimmed.is_empty() {
            String::new()
        } else if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        };
        self.asset_mounts.push(AssetMount { prefix, dir });
    }

    pub fn add_route<H: Handler>(
        &mut self,
        method: Method,
        path: &str,
        middlewares: Vec<Rc<dyn Middleware>>,
        handler: H,
    ) {
        let entry = RouteEntry {
            handler: Rc::new(handler),
            middlewares,
        };
        let tree = if method == Method::Any {
            &mut self.any_tree
        } else {
            self.trees.entry(method).or_default()
        };
        tree.insert(path, entry)
            .unwrap_or_else(|e| panic!("invalid route `{method} {path}`: {e}"));
    }

    /// Dispatch a request through global middleware, route middleware, and the matched
    /// route, static asset, `405 Method Not Allowed`, or `404 Not Found` handler.
    pub async fn dispatch(&self, mut req: Request) -> Response {
        let is_head = req.method == Method::Head;
        let (params, route_mws, handler) = self.resolve_target(&req);

        req.attach_route(params, self.state.clone());

        let mut chain = Vec::with_capacity(self.global_middlewares.len() + route_mws.len());
        chain.extend(self.global_middlewares.iter().cloned());
        chain.extend(route_mws);

        let res = Next {
            middlewares: Rc::new(chain),
            index: 0,
            handler,
        }
        .run(req)
        .await;

        finalize_head(res, is_head)
    }

    fn resolve_target(
        &self,
        req: &Request,
    ) -> (RouteParams, Vec<Rc<dyn Middleware>>, Rc<dyn Handler>) {
        let path = req.path.as_str();
        let is_head = req.method == Method::Head;

        let matched = self
            .trees
            .get(&req.method)
            .and_then(|t| t.at(path))
            .or_else(|| {
                is_head
                    .then(|| self.trees.get(&Method::Get)?.at(path))
                    .flatten()
            })
            .or_else(|| self.any_tree.at(path));

        if let Some((entry, params)) = matched {
            return (params, entry.middlewares.clone(), entry.handler.clone());
        }

        let asset_path = self.resolve_asset_path(path);

        if matches!(req.method, Method::Get | Method::Head)
            && let Some(asset_path) = asset_path
        {
            let handler: Rc<dyn Handler> =
                Rc::new(async move |r: Request| serve_static_file(&asset_path, &r).await);
            return (Vec::new(), Vec::new(), handler);
        }

        let mut allowed: Vec<&'static str> = self
            .trees
            .iter()
            .filter_map(|(m, t)| t.at(path).map(|_| m.as_str()))
            .collect();

        if allowed.is_empty() && asset_path.is_some() {
            allowed.extend(["GET", "HEAD"]);
        }

        if !allowed.is_empty() {
            if allowed.contains(&"GET") && !allowed.contains(&"HEAD") {
                allowed.push("HEAD");
            }
            allowed.sort_unstable();
            let allow_hdr = allowed.join(", ");
            let handler: Rc<dyn Handler> = Rc::new(async move |_r: Request| {
                Response::method_not_allowed("Method Not Allowed").header("allow", &allow_hdr)
            });
            (Vec::new(), Vec::new(), handler)
        } else {
            let handler: Rc<dyn Handler> =
                Rc::new(async |_r: Request| Response::not_found("Not Found"));
            (Vec::new(), Vec::new(), handler)
        }
    }

    fn resolve_asset_path(&self, req_path: &str) -> Option<PathBuf> {
        if self.asset_mounts.is_empty() {
            return None;
        }
        let decoded = percent_decode_str(req_path).decode_utf8().ok()?;
        if decoded.contains('\0') || decoded.contains('\\') {
            return None;
        }
        let decoded = decoded.as_ref();

        for mount in &self.asset_mounts {
            let rel = if mount.prefix.is_empty() {
                decoded
            } else if decoded == mount.prefix {
                "/"
            } else if let Some(rest) = decoded.strip_prefix(&mount.prefix)
                && rest.starts_with('/')
            {
                rest
            } else {
                continue;
            };

            let Some(clean_rel) = sanitize_relative_path(rel) else {
                continue;
            };
            let Ok(canonical_root) = std::fs::canonicalize(&mount.dir) else {
                continue;
            };
            let Ok(canonical_target) = std::fs::canonicalize(canonical_root.join(clean_rel)) else {
                continue;
            };

            // Block symlink escapes outside the mounted asset root directory.
            if !canonical_target.starts_with(&canonical_root) {
                continue;
            }

            if let Ok(meta) = std::fs::metadata(&canonical_target) {
                if meta.is_file() {
                    return Some(canonical_target);
                }
                if meta.is_dir()
                    && let Ok(canon_index) =
                        std::fs::canonicalize(canonical_target.join("index.html"))
                    && canon_index.starts_with(&canonical_root)
                    && std::fs::metadata(&canon_index).is_ok_and(|m| m.is_file())
                {
                    return Some(canon_index);
                }
            }
        }
        None
    }
}

fn finalize_head(mut res: Response, is_head: bool) -> Response {
    if is_head {
        if !matches!(res.status, 100..=199 | 204 | 304)
            && res.get_header("content-length").is_none()
        {
            let len = res.body.len().to_string();
            res = res.header("content-length", len);
        }
        res.body.clear();
    }
    res
}

fn sanitize_relative_path(decoded: &str) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(decoded.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(clean)
}

fn weak_etag_eq(a: &str, b: &str) -> bool {
    a.strip_prefix("W/").unwrap_or(a) == b.strip_prefix("W/").unwrap_or(b)
}

async fn serve_static_file(path: &Path, req: &Request) -> Response {
    let Ok(meta) = std::fs::metadata(path) else {
        return Response::not_found("Not Found");
    };
    if !meta.is_file() {
        return Response::not_found("Not Found");
    }

    let etag = compute_etag(&meta);
    if let Some(inm) = req.header("if-none-match")
        && inm
            .split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || weak_etag_eq(tag, &etag))
    {
        return Response::status(304).header(ETAG.as_str(), etag);
    }

    match read_file_bytes(path, &meta).await {
        Ok(bytes) => build_file_response(path, &meta, bytes),
        Err(_) => Response::not_found("Not Found"),
    }
}
