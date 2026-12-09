use thrash::prelude::*;

async fn log_req(req: Request, next: Next) -> Response {
    let method = req.method;
    let path = req.path.clone();
    println!("--> {method} {path}");
    let res = next.run(req).await;
    println!("<-- {method} {path} ({})", res.status);
    res
}

async fn require_auth(req: Request, next: Next) -> Response {
    match req.header("authorization") {
        Some("Bearer secret") => next.run(req).await,
        _ => Response::unauthorized("Unauthorized: pass `Authorization: Bearer secret`"),
    }
}

fn main() {
    endpoints! {
        GET "/" async fn index(_req: Request) -> Response {
            Response::ok("Hello from monoio + quiche!")
        }

        GET "/users/:id" middleware [log_req, require_auth] async fn get_user(req: Request) -> Response {
            let id = req.param("id").unwrap_or("unknown");
            Response::ok(format!("User {id}"))
        }

        POST "/users" async fn create_user(req: Request) -> Response {
            Response::ok(req.body)
        }
    }
    .serve();
}
