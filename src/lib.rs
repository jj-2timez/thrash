//! `thrash` — a Vial- and Hotaru-inspired HTTP/3 micro-web framework on `monoio` + `quiche`.

pub mod client;
mod macros;
pub mod request;
pub mod response;
pub mod router;
pub mod server;

pub use client::{ClientError, ClientResponse, H3Client, H3Session, HttpClient};
pub use http;
pub use monoio;
pub use quiche;
pub use request::{Method, Request};
pub use response::{IntoResponse, Responder, Response};
pub use router::{BoxFuture, Handler, Middleware, Next, Router, __coerce_handler};
pub use server::{App, ServerHandle, ShutdownHandle};

pub mod prelude {
    pub use crate::{
        App, Handler, IntoResponse, Method, Middleware, Next, Request, Responder, Response,
        endpoints,
    };
}
