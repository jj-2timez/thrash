use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::time::{Duration, Instant};

use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::x509::{X509Builder, X509NameBuilder};
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use monoio::buf::IoBuf;
use monoio::io::Canceller;
use monoio::net::udp::UdpSocket;
use quiche::ConnectionId;
use quiche::h3::{Event, NameValue};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thrash::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthUser(Rc<String>);

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CreateUserPayload {
    name: String,
    role: String,
}

async fn log_req(req: Request, next: Next) -> Response {
    let path = req.path.clone();
    let res = next.run(req).await;
    res.header("x-logged-path", path)
}

async fn require_auth(mut req: Request, next: Next) -> Response {
    match req.header("authorization") {
        Some("Bearer secret") => {
            req.set_ext(AuthUser(Rc::new(String::from("ada"))));
            next.run(req).await
        }
        _ => Response::unauthorized("missing or invalid token"),
    }
}

async fn external_handler(_req: Request) -> Response {
    Response::ok("external handler ok")
}

#[monoio::test]
async fn macro_dispatch_closures_vial_helpers_and_middleware_order() {
    let trace = Rc::new(RefCell::new(Vec::<&'static str>::new()));
    let trace_mw1 = trace.clone();
    let trace_mw2 = trace.clone();

    let mw1 = move |req: Request, next: Next| {
        let trace = trace_mw1.clone();
        async move {
            trace.borrow_mut().push("mw1:before");
            let res = next.run(req).await;
            trace.borrow_mut().push("mw1:after");
            res
        }
    };

    let mw2 = move |req: Request, next: Next| {
        let trace = trace_mw2.clone();
        async move {
            trace.borrow_mut().push("mw2:before");
            let res = next.run(req).await;
            trace.borrow_mut().push("mw2:after");
            res
        }
    };

    let banner = String::from("Hello from monoio + quiche!");

    let app = endpoints! {
        GET "/" async move |_req| {
            Response::ok(banner.clone())
        }

        GET "/state" async |req| {
            let count = req.state::<u64>().copied().unwrap_or(0);
            Response::ok(format!("count={count}"))
        }

        // Vial `req.arg`, `req.param_parse`, `req.has_query`, `req.full_path`, and `Option<T>` Responder
        GET "/items/:id" |req| {
            let id: u64 = req.param_parse("id")?;
            let raw_arg = req.arg("id")?;
            let verbose = req.has_query("verbose");
            Some(format!("item={id}({raw_arg}) verbose={verbose} full={}", req.full_path()))
        }

        // Consecutive parameters + `{brace}` parameter syntax on `monoio-route`
        GET "/orgs/:org/repos/{repo}" async |req| {
            format!(
                "{}/{}",
                req.param("org").unwrap_or(""),
                req.param("repo").unwrap_or("")
            )
        }

        // `monoio-route` supports distinct parameter names across sibling sub-paths
        GET "/members/:id/profile" async fn member_profile(req: Request) -> impl Responder {
            format!("<h1>Profile {}</h1>", req.param("id").unwrap_or(""))
        }

        GET "/members/:member_slug/settings" async fn member_settings(req: Request) -> String {
            format!("<section>Settings {}</section>", req.param("member_slug").unwrap_or(""))
        }

        // Vial `Response::from(status)` + `.with_header` + `.with_body` + `Response::redirect_to`
        GET "/vial-status" || {
            Response::from(418)
                .with_header("X-Teapot", "short-and-stout")
                .with_body("I'm a teapot")
        }

        GET "/old" || {
            Response::redirect_to("/new")
        }

        GET "/async-block" || async {
            Response::ok("from async block")
        }

        GET "/ignored" async |_| {
            Response::no_content()
        }

        GET "/order" middleware [mw1, mw2] async || {
            Response::ok("ordered")
        }

        GET "/ping" async fn ping() -> Response {
            Response::ok("pong")
        }

        // Static route takes priority over `:name` param route
        GET "/sync/me" fn greet_me(_req: Request) -> &'static str {
            "hi myself"
        }

        GET "/sync/:name" fn greet(req: Request) -> Response {
            let name = req.param("name").unwrap_or("world");
            Response::ok(format!("hi {name}"))
        }

        GET "/files/*filepath" async |req| {
            Response::ok(req.param("filepath").unwrap_or("").to_owned())
        }

        // Inline `{brace}` parameter syntax
        GET "/user_{handle}" async |req| {
            Response::ok(format!("@{}", req.param("handle").unwrap_or("")))
        }

        GET "/ext" => external_handler;
    }
    .state(99u64)
    .middleware(async |req: Request, next: Next| {
        let res = next.run(req).await;
        res.header("x-global", "applied")
    });

    // Shared state + global middleware
    let res = app.handle(Request::new(Method::Get, "/state")).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"count=99");
    assert_eq!(res.get_header("x-global"), Some("applied"));

    // Vial `arg` / `param_parse` / `has_query` / `full_path` / `Option<String>` -> 200 or 404
    let res = app
        .handle(Request::new(Method::Get, "/items/42?verbose=1"))
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.get_header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(res.body, b"item=42(42) verbose=true full=/items/42?verbose=1");

    let res = app
        .handle(Request::new(Method::Get, "/items/not-a-number"))
        .await;
    assert_eq!(res.status, 404);
    assert_eq!(res.get_header("x-global"), Some("applied"));

    // Consecutive `:org` + `{repo}` params + sibling param remapping + `impl Responder`/`String` HTML return
    let res = app
        .handle(Request::new(Method::Get, "/orgs/monoio-rs/repos/thrash"))
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"monoio-rs/thrash");

    let res = app
        .handle(Request::new(Method::Get, "/members/7/profile"))
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.get_header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(res.body, b"<h1>Profile 7</h1>");

    let res = app
        .handle(Request::new(Method::Get, "/members/ada/settings"))
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"<section>Settings ada</section>");

    // Vial `Response::from(418)` + `with_header` + `with_body`, `redirect_to`, and `|| async`
    let res = app.handle(Request::new(Method::Get, "/vial-status")).await;
    assert_eq!(res.status, 418);
    assert_eq!(res.get_header("x-teapot"), Some("short-and-stout"));
    assert_eq!(res.body, b"I'm a teapot");

    let res = app.handle(Request::new(Method::Get, "/old")).await;
    assert_eq!(res.status, 302);
    assert_eq!(res.get_header("location"), Some("/new"));

    let res = app.handle(Request::new(Method::Get, "/async-block")).await;
    assert_eq!(res.body, b"from async block");

    let res = app.handle(Request::new(Method::Get, "/ignored")).await;
    assert_eq!(res.status, 204);

    let res = app.handle(Request::new(Method::Get, "/ext")).await;
    assert_eq!(res.body, b"external handler ok");

    // HEAD fallback preserves GET Content-Length ("Hello from monoio + quiche!" = 27 bytes)
    let res = app.handle(Request::new(Method::Head, "/")).await;
    assert_eq!(res.status, 200);
    assert!(res.body.is_empty());
    assert_eq!(res.get_header("content-length"), Some("27"));

    // Static priority + percent-encoded static segment (`/%73ync/me` -> `/sync/me`)
    let res = app.handle(Request::new(Method::Get, "/sync/me")).await;
    assert_eq!(res.body, b"hi myself");
    let res = app.handle(Request::new(Method::Get, "/%73ync/me")).await;
    assert_eq!(res.body, b"hi myself");

    // Encoded slash `%2F` inside `:name` stays within single param segment,
    // and `%252F` (encoded literal `%2F`) is NOT double-decoded into `/`
    let res = app.handle(Request::new(Method::Get, "/sync/a%2Fb")).await;
    assert_eq!(res.body, b"hi a/b");
    let res = app
        .handle(Request::new(Method::Get, "/sync/100%252Fok"))
        .await;
    assert_eq!(res.body, b"hi 100%2Fok");

    // `+` stays literal in path while `%20` decodes, and optional trailing slash matches
    let res = app
        .handle(Request::new(Method::Get, "/sync/ada%20c++"))
        .await;
    assert_eq!(res.body, b"hi ada c++");
    let res = app.handle(Request::new(Method::Get, "/sync/ada/")).await;
    assert_eq!(res.body, b"hi ada");

    // Inline `{brace}` parameter + wildcard route `*filepath` (including preserved trailing slash)
    let res = app
        .handle(Request::new(Method::Get, "/user_rustacean"))
        .await;
    assert_eq!(res.body, b"@rustacean");

    let res = app
        .handle(Request::new(Method::Get, "/files/docs/v1/guide.md"))
        .await;
    assert_eq!(res.body, b"docs/v1/guide.md");
    let res = app
        .handle(Request::new(Method::Get, "/files/docs/v1/"))
        .await;
    assert_eq!(res.body, b"docs/v1/");

    // Onion middleware ordering
    let res = app.handle(Request::new(Method::Get, "/order")).await;
    assert_eq!(res.status, 200);
    assert_eq!(
        *trace.borrow(),
        vec!["mw1:before", "mw2:before", "mw2:after", "mw1:after"]
    );

    // Global middleware runs on 404 Not Found AND 405 Method Not Allowed
    let res = app.handle(Request::new(Method::Get, "/missing-route")).await;
    assert_eq!(res.status, 404);
    assert_eq!(res.get_header("x-global"), Some("applied"));

    let res = app.handle(Request::new(Method::Delete, "/ping")).await;
    assert_eq!(res.status, 405);
    assert_eq!(res.get_header("allow"), Some("GET, HEAD"));
    assert_eq!(res.get_header("x-global"), Some("applied"));

    let res = app.handle(Request::new(Method::Other, "/ping")).await;
    assert_eq!(res.status, 405);
}

#[monoio::test(timer_enabled = true)]
async fn end_to_end_http3_over_quic_closures_assets_and_graceful_shutdown() {
    let asset_root = std::env::temp_dir().join(format!("thrash-h3-assets-{}", std::process::id()));
    let mounted_root =
        std::env::temp_dir().join(format!("thrash-h3-mounted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&asset_root);
    let _ = std::fs::remove_dir_all(&mounted_root);

    std::fs::create_dir_all(asset_root.join("sub")).unwrap();
    std::fs::create_dir_all(&mounted_root).unwrap();
    std::fs::write(asset_root.join("app.css"), "body { color: #111; }").unwrap();
    std::fs::write(asset_root.join("empty.txt"), "").unwrap();
    std::fs::write(asset_root.join("sub/index.html"), "<h1>Sub Index</h1>").unwrap();
    std::fs::write(asset_root.join("manual.txt"), "loaded via monoio::fs").unwrap();
    std::fs::write(mounted_root.join("logo.svg"), "<svg/>").unwrap();

    // Create a symlink inside `asset_root` pointing outside to Cargo.toml (must be blocked!)
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        asset_root.join("leak.toml"),
    )
    .unwrap();

    let manual_file = asset_root.join("manual.txt");
    let hits = Rc::new(RefCell::new(0usize));
    let hits_for_route = hits.clone();
    let tag = String::from("h3");

    let app = endpoints! {
        GET "/" async |_req| {
            Response::ok("Hello from monoio + quiche!")
                // Forbidden HTTP/1 connection header must be stripped in HTTP/3
                .header("Connection", "keep-alive")
        }

        GET "/users/:id" middleware [log_req, require_auth] async move |req| {
            *hits_for_route.borrow_mut() += 1;
            monoio::time::sleep(Duration::from_millis(2)).await;
            let id = req.param("id").unwrap_or("unknown");
            let who = req
                .ext::<AuthUser>()
                .map(|u| u.0.as_str())
                .unwrap_or("anon");
            Response::ok(format!("User {id} (by {who}) #{}", *hits_for_route.borrow()))
        }

        POST "/users" async |req| {
            match req.json::<CreateUserPayload>() {
                Ok(user) => Response::json(&user).header("x-created", "true"),
                Err(_) => Response::ok(req.body),
            }
        }

        POST "/login" async |req| {
            let user = req.form("username").unwrap_or("guest");
            let roles: Vec<&str> = req.form_all("role").collect();
            Response::ok(format!("user={user} roles={}", roles.join(",")))
                .set_cookie("session", "abc123")
                // Malicious cookie injection with `;` must be ignored
                .set_cookie("injected", "bad; Domain=evil.test")
        }

        GET "/download" async move |_req| {
            Response::from_file_async(&manual_file).await
        }

        DELETE "/session" async || {
            Response::no_content().remove_cookie("session")
        }

        GET "/cookies" async move |req| {
            let sid = req.cookie("sid").unwrap_or("none");
            let tok = req.cookie("token").unwrap_or("none");
            let host = req.header("host").unwrap_or("");
            Response::ok(format!("{tag}:sid={sid};tok={tok};host={}", !host.is_empty()))
                .append_header("set-cookie", "sid=1; HttpOnly")
                .append_header("set-cookie", "theme=dark")
        }

        GET "/search" async |req| {
            let q = req.query("q").unwrap_or("");
            let limit = req.query("limit").unwrap_or("10");
            let tags: Vec<&str> = req.query_all("tag").collect();
            Response::json(&serde_json::json!({
                "q": q,
                "limit": limit,
                "tags": tags,
            }))
        }

        GET "/large" async || {
            Response::ok(vec![b'x'; 256 * 1024])
        }

        GET "/slow" async || {
            monoio::time::sleep(Duration::from_millis(45)).await;
            Response::ok("drained cleanly")
        }
    }
    .bind("127.0.0.1:0")
    .max_body_size(1024)
    .asset_dir(&asset_root)
    .asset_prefix("/static", &mounted_root)
    .middleware(async |req: Request, next: Next| {
        let res = next.run(req).await;
        res.header("x-powered-by", "thrash")
    });

    let handle = app.start().expect("failed to start HTTP/3 server");
    let addr = handle.local_addr;
    let client = H3Client::new(addr);

    // Reuse a persistent multiplexed HTTP/3 session across requests!
    let mut session = client.connect().await.expect("QUIC handshake failed");

    // 1. GET "/" + forbidden `connection` header stripped + global middleware header present
    let res = session.request("GET", "/", &[], &[]).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text(), "Hello from monoio + quiche!");
    assert_eq!(res.header("x-powered-by"), Some("thrash"));
    assert_eq!(res.header("connection"), None);

    // 2. HEAD "/" -> empty body, preserves Content-Length (27)
    let res = session.request("HEAD", "/", &[], &[]).await.unwrap();
    assert_eq!(res.status, 200);
    assert!(res.body.is_empty());
    assert_eq!(res.header("content-length"), Some("27"));

    // 3. Unknown HTTP method ("TRACE") returns 405 + global middleware header
    let res = session.request("TRACE", "/", &[], &[]).await.unwrap();
    assert_eq!(res.status, 405);
    assert_eq!(res.header("allow"), Some("GET, HEAD"));
    assert_eq!(res.header("x-powered-by"), Some("thrash"));

    // 4. Auth middleware rejection & success with `!Send` `Rc` extension + async closure sleep
    let res = session.request("GET", "/users/42", &[], &[]).await.unwrap();
    assert_eq!(res.status, 401);
    assert_eq!(res.header("x-logged-path"), Some("/users/42"));

    let res = session
        .request(
            "GET",
            "/users/ada%20lovelace",
            &[("authorization", "Bearer secret")],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text(), "User ada lovelace (by ada) #1");

    // 5. Vial `POST` form submission + `set_cookie` + injection rejection
    let res = client
        .post_form(
            "/login",
            &[
                ("username", "ada lovelace"),
                ("role", "admin"),
                ("role", "staff"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text(), "user=ada lovelace roles=admin,staff");
    let set_cookies = res.headers_all("set-cookie");
    assert_eq!(set_cookies.len(), 1);
    assert!(set_cookies[0].starts_with("session=abc123;"));

    // 6. POST JSON + oversized 413 Payload Too Large
    let payload = br#"{"name":"ada","role":"admin"}"#;
    let res = session.request("POST", "/users", &[], payload).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.header("x-created"), Some("true"));
    assert_eq!(
        res.json::<CreateUserPayload>().unwrap(),
        CreateUserPayload {
            name: String::from("ada"),
            role: String::from("admin"),
        }
    );

    // Early 413 + STOP_SENDING even when body (5 MiB) exceeds the 4 MiB QUIC stream window!
    let huge_body = vec![b'a'; 5 * 1024 * 1024];
    let res = session
        .request("POST", "/users", &[], &huge_body)
        .await
        .unwrap();
    assert_eq!(res.status, 413);

    // 7. 204 No Content -> empty body, no Content-Length, Max-Age=0 cookie removal
    let res = session.request("DELETE", "/session", &[], &[]).await.unwrap();
    assert_eq!(res.status, 204);
    assert!(res.body.is_empty());
    assert_eq!(res.header("content-length"), None);
    assert!(
        res.header("set-cookie")
            .is_some_and(|c| c.contains("Max-Age=0"))
    );

    // 8. Static assets (`asset_dir` + `asset_prefix`): MIME, 0-byte file, HEAD, weak/strong ETag -> 304, 405, traversal & symlink block
    let css_res = session.request("GET", "/app.css", &[], &[]).await.unwrap();
    assert_eq!(css_res.status, 200);
    assert_eq!(
        css_res.header("content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(css_res.text(), "body { color: #111; }");
    let etag = css_res.header("etag").expect("missing ETag").to_owned();

    // Weak ETag match AND stripped-`W/` strong tag match (RFC 9110 §8.8.3.2)
    let strong_tag = etag.strip_prefix("W/").unwrap();
    let cached_res = session
        .request("GET", "/app.css", &[("if-none-match", strong_tag)], &[])
        .await
        .unwrap();
    assert_eq!(cached_res.status, 304);
    assert!(cached_res.body.is_empty());

    // HEAD on static asset preserves Content-Length (21)
    let head_css = session.request("HEAD", "/app.css", &[], &[]).await.unwrap();
    assert_eq!(head_css.status, 200);
    assert!(head_css.body.is_empty());
    assert_eq!(head_css.header("content-length"), Some("21"));

    // POST on static asset returns 405 with Allow: GET, HEAD and global middleware header
    let post_css = session.request("POST", "/app.css", &[], b"x").await.unwrap();
    assert_eq!(post_css.status, 405);
    assert_eq!(post_css.header("allow"), Some("GET, HEAD"));
    assert_eq!(post_css.header("x-powered-by"), Some("thrash"));

    // 0-byte file + subdirectory index.html + mounted `/static` prefix (boundary check `/static-other` -> 404)
    let empty_res = session.request("GET", "/empty.txt", &[], &[]).await.unwrap();
    assert_eq!(empty_res.status, 200);
    assert!(empty_res.body.is_empty());

    let dir_res = session.request("GET", "/sub", &[], &[]).await.unwrap();
    assert_eq!(dir_res.status, 200);
    assert_eq!(dir_res.text(), "<h1>Sub Index</h1>");

    let mounted_res = session
        .request("GET", "/static/logo.svg", &[], &[])
        .await
        .unwrap();
    assert_eq!(mounted_res.status, 200);
    assert_eq!(mounted_res.header("content-type"), Some("image/svg+xml"));
    assert_eq!(mounted_res.text(), "<svg/>");

    // Percent-encoded asset prefix (`/%73tatic/logo.svg` -> `/static/logo.svg`)
    let encoded_prefix_res = session
        .request("GET", "/%73tatic/logo.svg", &[], &[])
        .await
        .unwrap();
    assert_eq!(encoded_prefix_res.status, 200);
    assert_eq!(encoded_prefix_res.text(), "<svg/>");

    let prefix_boundary = session
        .request("GET", "/static-other/logo.svg", &[], &[])
        .await
        .unwrap();
    assert_eq!(prefix_boundary.status, 404);
    assert_eq!(prefix_boundary.header("x-powered-by"), Some("thrash"));

    // Path traversal AND symlink escape MUST both return 404
    let trav = session
        .request("GET", "/%2e%2e/Cargo.toml", &[], &[])
        .await
        .unwrap();
    assert_eq!(trav.status, 404);

    #[cfg(unix)]
    {
        let sym_escape = session.request("GET", "/leak.toml", &[], &[]).await.unwrap();
        assert_eq!(sym_escape.status, 404);
    }

    // `Response::from_file_async` via `monoio::fs`
    let file_res = session.request("GET", "/download", &[], &[]).await.unwrap();
    assert_eq!(file_res.status, 200);
    assert_eq!(file_res.text(), "loaded via monoio::fs");

    // 9. Split HTTP/3 `cookie` headers + base64 `=` padding + `:authority` -> `host`
    let cookie_res = session
        .request(
            "GET",
            "/cookies",
            &[("cookie", "sid=xyz"), ("cookie", "token=eyJ0eXAi==")],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cookie_res.status, 200);
    assert_eq!(cookie_res.text(), "h3:sid=xyz;tok=eyJ0eXAi==;host=true");
    assert_eq!(
        cookie_res.headers_all("set-cookie"),
        vec!["sid=1; HttpOnly", "theme=dark"]
    );

    // 10. Query parameters + Large 256 KiB flow-controlled HTTP/3 body
    let search_res = session
        .request(
            "GET",
            "/search?q=c%2B%2B+quiche&limit=25&tag=monoio&tag=http3",
            &[],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(search_res.status, 200);
    let val: serde_json::Value = search_res.json().unwrap();
    assert_eq!(val["q"], "c++ quiche");
    assert_eq!(val["tags"], serde_json::json!(["monoio", "http3"]));

    let large_res = session.request("GET", "/large", &[], &[]).await.unwrap();
    assert_eq!(large_res.status, 200);
    assert_eq!(large_res.body.len(), 256 * 1024);

    session.close().await;

    // 11. Graceful shutdown draining while an in-flight slow request is executing!
    let (done_tx, done_rx) = local_sync::oneshot::channel();
    monoio::spawn(async move {
        let res = client.get("/slow").await.expect("in-flight /slow failed");
        let _ = done_tx.send(res);
    });
    monoio::time::sleep(Duration::from_millis(12)).await;
    handle.shutdown_gracefully().await;

    let drained_res = done_rx.await.unwrap();
    assert_eq!(drained_res.status, 200);
    assert_eq!(drained_res.text(), "drained cleanly");

    let _ = std::fs::remove_dir_all(&asset_root);
    let _ = std::fs::remove_dir_all(&mounted_root);
}

#[monoio::test(timer_enabled = true)]
async fn custom_pem_tls_certificate_loading() {
    let tls_dir = std::env::temp_dir().join(format!("thrash-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tls_dir);
    std::fs::create_dir_all(&tls_dir).unwrap();

    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec_key).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost").unwrap();
    let name = name.build();

    let mut x509 = X509Builder::new().unwrap();
    x509.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    x509.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
    x509.set_subject_name(&name).unwrap();
    x509.set_issuer_name(&name).unwrap();
    x509.set_pubkey(&pkey).unwrap();
    x509.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    x509.set_not_after(&Asn1Time::days_from_now(7).unwrap()).unwrap();
    x509.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = x509.build();

    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

    let handle = endpoints! {
        GET "/tls" async || { Response::ok("custom-pem-ok") }
    }
    .bind("127.0.0.1:0")
    .tls(&cert_path, &key_path)
    .start()
    .expect("failed to start server with custom PEM files");

    let res = H3Client::new(handle.local_addr).get("/tls").await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text(), "custom-pem-ok");

    handle.shutdown_gracefully().await;
    let _ = std::fs::remove_dir_all(&tls_dir);
}

#[test]
#[should_panic(expected = "duplicate or conflicting route")]
fn rejects_duplicate_route_registration() {
    let _app = endpoints! {
        GET "/dup" || { Response::ok("one") }
        GET "/dup" || { Response::ok("two") }
    };
}

#[test]
#[should_panic(expected = "must be the final segment")]
fn rejects_non_terminal_wildcard_route() {
    let _app = endpoints! {
        GET "/files/*path/extra" || { Response::ok("bad") }
    };
}

#[test]
#[should_panic(expected = "empty route parameter")]
fn rejects_empty_route_param() {
    let _app = endpoints! {
        GET "/users/:/profile" || { Response::ok("bad") }
    };
}

// ---------------------------------------------------------------------------
// Minimal test-only HTTP/3 over QUIC client helper
// ---------------------------------------------------------------------------

const MAX_DATAGRAM_SIZE: usize = 1350;
const CONN_ID_LEN: usize = quiche::MAX_CONN_ID_LEN;
const CLIENT_RECV_BUF_SIZE: usize = 65_535;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct TestResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or("")
    }

    fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

struct H3Session {
    server_addr: SocketAddr,
    local_addr: SocketAddr,
    socket: UdpSocket,
    quic: quiche::Connection,
    h3: quiche::h3::Connection,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
}

impl H3Session {
    async fn connect(server_addr: SocketAddr) -> Result<Self, String> {
        let bind_ip = match server_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).map_err(|e| e.to_string())?;
        let local_addr = socket.local_addr().map_err(|e| e.to_string())?;

        let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).map_err(|e| e.to_string())?;
        cfg.verify_peer(false);
        cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .map_err(|e| e.to_string())?;
        cfg.set_max_idle_timeout(30_000);
        cfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
        cfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
        cfg.set_initial_max_data(16 * 1024 * 1024);
        cfg.set_initial_max_stream_data_bidi_local(4 * 1024 * 1024);
        cfg.set_initial_max_stream_data_bidi_remote(4 * 1024 * 1024);
        cfg.set_initial_max_stream_data_uni(2 * 1024 * 1024);
        cfg.set_initial_max_streams_bidi(128);
        cfg.set_initial_max_streams_uni(128);
        cfg.set_disable_active_migration(true);

        let mut scid = [0u8; CONN_ID_LEN];
        boring::rand::rand_bytes(&mut scid).map_err(|e| e.to_string())?;
        let mut quic = quiche::connect(
            Some("localhost"),
            &ConnectionId::from_ref(&scid),
            local_addr,
            server_addr,
            &mut cfg,
        )
        .map_err(|e| e.to_string())?;

        let mut recv_buf = vec![0u8; CLIENT_RECV_BUF_SIZE];
        let mut send_buf = vec![0u8; MAX_DATAGRAM_SIZE];
        let deadline = Instant::now() + IO_TIMEOUT;

        loop {
            send_buf = flush_sends(&socket, &mut quic, send_buf).await;
            if quic.is_established() {
                break;
            }
            if quic.is_closed() {
                return Err(String::from("connection closed during handshake"));
            }
            recv_buf = recv_packet(&socket, local_addr, &mut quic, recv_buf, deadline).await?;
        }

        let h3_cfg = quiche::h3::Config::new().map_err(|e| e.to_string())?;
        let h3 =
            quiche::h3::Connection::with_transport(&mut quic, &h3_cfg).map_err(|e| e.to_string())?;
        send_buf = flush_sends(&socket, &mut quic, send_buf).await;

        Ok(Self {
            server_addr,
            local_addr,
            socket,
            quic,
            h3,
            recv_buf,
            send_buf,
        })
    }

    async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<TestResponse, String> {
        let authority = self.server_addr.to_string();
        let mut h3_headers = vec![
            quiche::h3::Header::new(b":method", method.as_bytes()),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", authority.as_bytes()),
            quiche::h3::Header::new(b":path", path.as_bytes()),
        ];

        if !body.is_empty()
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            h3_headers.push(quiche::h3::Header::new(
                b"content-length",
                body.len().to_string().as_bytes(),
            ));
        }
        for &(k, v) in headers {
            let lower = k.to_ascii_lowercase();
            h3_headers.push(quiche::h3::Header::new(lower.as_bytes(), v.as_bytes()));
        }

        if self.recv_buf.len() < CLIENT_RECV_BUF_SIZE {
            self.recv_buf.resize(CLIENT_RECV_BUF_SIZE, 0);
        }
        if self.send_buf.len() < MAX_DATAGRAM_SIZE {
            self.send_buf.resize(MAX_DATAGRAM_SIZE, 0);
        }

        let stream_id = self
            .h3
            .send_request(&mut self.quic, &h3_headers, body.is_empty())
            .map_err(|e| e.to_string())?;
        let mut body_offset = 0usize;
        let mut body_done = body.is_empty();
        let mut status = 0u16;
        let mut resp_headers = HeaderMap::new();
        let mut resp_body = Vec::new();
        let mut chunk_buf = vec![0u8; 16 * 1024];
        let deadline = Instant::now() + IO_TIMEOUT;

        loop {
            while !body_done {
                match self
                    .h3
                    .send_body(&mut self.quic, stream_id, &body[body_offset..], true)
                {
                    Ok(written) => {
                        body_offset += written;
                        if body_offset >= body.len() {
                            body_done = true;
                        }
                    }
                    Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => break,
                    Err(quiche::h3::Error::TransportError(quiche::Error::StreamStopped(_))) => {
                        body_done = true;
                        break;
                    }
                    Err(err) => return Err(err.to_string()),
                }
            }

            self.send_buf =
                flush_sends(&self.socket, &mut self.quic, std::mem::take(&mut self.send_buf)).await;

            loop {
                match self.h3.poll(&mut self.quic) {
                    Ok((sid, Event::Headers { list, .. })) if sid == stream_id => {
                        for h in list {
                            if h.name() == b":status" {
                                status = std::str::from_utf8(h.value())
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                            } else if let (Ok(k), Ok(v)) = (
                                HeaderName::from_bytes(h.name()),
                                HeaderValue::from_bytes(h.value()),
                            ) {
                                resp_headers.append(k, v);
                            }
                        }
                    }
                    Ok((sid, Event::Data)) if sid == stream_id => {
                        while let Ok(read) =
                            self.h3.recv_body(&mut self.quic, stream_id, &mut chunk_buf)
                        {
                            resp_body.extend_from_slice(&chunk_buf[..read]);
                        }
                    }
                    Ok((sid, Event::Finished)) if sid == stream_id => {
                        self.send_buf = flush_sends(
                            &self.socket,
                            &mut self.quic,
                            std::mem::take(&mut self.send_buf),
                        )
                        .await;
                        return Ok(TestResponse {
                            status,
                            headers: resp_headers,
                            body: resp_body,
                        });
                    }
                    Ok((sid, Event::Reset(code))) if sid == stream_id => {
                        return Err(format!("stream reset: {code}"));
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(err) => return Err(err.to_string()),
                }
            }

            if self.quic.is_closed() {
                return Err(String::from("connection closed"));
            }

            self.recv_buf = recv_packet(
                &self.socket,
                self.local_addr,
                &mut self.quic,
                std::mem::take(&mut self.recv_buf),
                deadline,
            )
            .await?;
        }
    }

    async fn close(mut self) {
        let _ = self.quic.close(true, 0x00, b"done");
        let _ = flush_sends(&self.socket, &mut self.quic, self.send_buf).await;
    }
}

#[derive(Clone, Copy)]
struct H3Client {
    server_addr: SocketAddr,
}

impl H3Client {
    fn new(server_addr: SocketAddr) -> Self {
        Self { server_addr }
    }

    async fn connect(&self) -> Result<H3Session, String> {
        H3Session::connect(self.server_addr).await
    }

    async fn get(&self, path: &str) -> Result<TestResponse, String> {
        let mut s = self.connect().await?;
        let res = s.request("GET", path, &[], &[]).await;
        s.close().await;
        res
    }

    async fn post_form(&self, path: &str, fields: &[(&str, &str)]) -> Result<TestResponse, String> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for &(k, v) in fields {
            ser.append_pair(k, v);
        }
        let encoded = ser.finish();
        let mut s = self.connect().await?;
        let res = s
            .request(
                "POST",
                path,
                &[("content-type", "application/x-www-form-urlencoded")],
                encoded.as_bytes(),
            )
            .await;
        s.close().await;
        res
    }
}

async fn flush_sends(socket: &UdpSocket, conn: &mut quiche::Connection, mut buf: Vec<u8>) -> Vec<u8> {
    while let Ok((len, send_info)) = conn.send(&mut buf) {
        let (_, returned) = socket.send_to(buf.slice(..len), send_info.to).await;
        buf = returned.into_inner();
    }
    buf
}

async fn recv_packet(
    socket: &UdpSocket,
    local_addr: SocketAddr,
    quic: &mut quiche::Connection,
    buf: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(String::from("timed out"));
    };
    let wait = quic.timeout().map_or(remaining, |t| t.min(remaining));
    if wait.is_zero() {
        if Instant::now() >= deadline {
            return Err(String::from("timed out"));
        }
        quic.on_timeout();
        return Ok(buf);
    }

    let canceller = Canceller::new();
    let mut recv = pin!(socket.cancelable_recv_from(buf, canceller.handle()));
    let mut timer = pin!(monoio::time::sleep(wait));

    monoio::select! {
        (res, returned) = &mut recv => {
            let mut returned = returned;
            let (len, from): (usize, SocketAddr) = res.map_err(|e: io::Error| e.to_string())?;
            let _ = quic.recv(&mut returned[..len], quiche::RecvInfo { to: local_addr, from });
            Ok(returned)
        }
        () = &mut timer => {
            let _ = canceller.cancel();
            let (res, mut returned) = recv.await;
            match res {
                Ok((len, from)) => {
                    let _ = quic.recv(&mut returned[..len], quiche::RecvInfo { to: local_addr, from });
                    Ok(returned)
                }
                Err(_) if Instant::now() < deadline => {
                    quic.on_timeout();
                    Ok(returned)
                }
                Err(_) => Err(String::from("timed out")),
            }
        }
    }
}
