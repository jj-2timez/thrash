use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::x509::{X509Builder, X509NameBuilder};
use serde::{Deserialize, Serialize};
use thrash::H3Client;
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

    // `+` stays literal in path while `%20` decodes
    let res = app
        .handle(Request::new(Method::Get, "/sync/ada%20c++"))
        .await;
    assert_eq!(res.body, b"hi ada c++");

    // Wildcard route `*filepath`
    let res = app
        .handle(Request::new(Method::Get, "/files/docs/v1/guide.md"))
        .await;
    assert_eq!(res.body, b"docs/v1/guide.md");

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
