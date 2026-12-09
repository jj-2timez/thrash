/// Define routes, middleware, and handlers (`async |req|`, `|req|`, `async fn`, or `fn`)
/// in a single declarative TT-munching block, returning a runnable [`crate::App`].
///
/// ```no_run
/// use thrash::prelude::*;
///
/// async fn log_req(req: Request, next: Next) -> Response {
///     println!("{} {}", req.method, req.path);
///     next.run(req).await
/// }
///
/// fn main() {
///     endpoints! {
///         GET "/" async fn index(_req: Request) -> Response {
///             Response::ok("Hello from monoio + quiche!")
///         }
///
///         GET "/users/:id" middleware [log_req] async fn get_user(req: Request) -> Response {
///             let id = req.param("id").unwrap_or("unknown");
///             Response::ok(format!("User {id}"))
///         }
///
///         POST "/users" async fn create_user(req: Request) -> Response {
///             Response::ok(req.body)
///         }
///     }
///     .serve();
/// }
/// ```
#[macro_export]
macro_rules! endpoints {
    (@method GET) => { $crate::Method::Get };
    (@method POST) => { $crate::Method::Post };
    (@method PUT) => { $crate::Method::Put };
    (@method DELETE) => { $crate::Method::Delete };
    (@method PATCH) => { $crate::Method::Patch };
    (@method HEAD) => { $crate::Method::Head };
    (@method OPTIONS) => { $crate::Method::Options };
    (@method ANY) => { $crate::Method::Any };
    (@method $other:ident) => {
        compile_error!(concat!("Unsupported HTTP method `", stringify!($other), "`"))
    };

    (@param_ty $ty:ty) => { $ty };
    (@param_ty) => { $crate::Request };

    (@register $app:ident $method:ident $path:literal [ $($mw:expr),* $(,)? ] $handler:expr) => {
        $app.route_with_middleware(
            $crate::endpoints!(@method $method),
            $path,
            ::std::vec![$(::std::rc::Rc::new($mw) as ::std::rc::Rc<dyn $crate::Middleware>),*],
            $crate::__coerce_handler($handler),
        );
    };

    // Base case & optional separators between routes.
    (@munch $app:ident) => {};
    (@munch $app:ident , $($rest:tt)*) => { $crate::endpoints!(@munch $app $($rest)*); };
    (@munch $app:ident ; $($rest:tt)*) => { $crate::endpoints!(@munch $app $($rest)*); };

    // 1. Named `async fn` and sync `fn` handlers.
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async fn $name:ident () $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        { async fn $name() $(-> $ret)? $body $crate::endpoints!(@register $app $m $p [$($mw)*] async |_req: $crate::Request| $name().await); }
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async fn $name:ident ($($arg:tt)+) $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        { async fn $name($($arg)+) $(-> $ret)? $body $crate::endpoints!(@register $app $m $p [$($mw)*] $name); }
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] fn $name:ident () $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        { fn $name() $(-> $ret)? $body $crate::endpoints!(@register $app $m $p [$($mw)*] async |_req: $crate::Request| $name()); }
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] fn $name:ident ($($arg:tt)+) $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        { fn $name($($arg)+) $(-> $ret)? $body $crate::endpoints!(@register $app $m $p [$($mw)*] async |req: $crate::Request| $name(req)); }
        $crate::endpoints!(@munch $app $($rest)*);
    };

    // 2. Native `async` closures (`||` and `|_|` forward to the 2 core `|$arg|` arms).
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async || $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async |_req| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async move || $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async move |_req| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async |_ $(: $ty:ty)?| $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async |_req $(: $ty)?| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async move |_ $(: $ty:ty)?| $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async move |_req $(: $ty)?| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async |$($arg:ident)+ $(: $ty:ty)?| $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] async |$($arg)+: $crate::endpoints!(@param_ty $($ty)?)| $(-> $ret)? { $body });
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] async move |$($arg:ident)+ $(: $ty:ty)?| $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] async move |$($arg)+: $crate::endpoints!(@param_ty $($ty)?)| $(-> $ret)? { $body });
        $crate::endpoints!(@munch $app $($rest)*);
    };

    // 3. Closures returning an `async` block (`|| async` and `|_| async` forward to `|_req| async`).
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] || async $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] |_req| async $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move || async $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] move |_req| async $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] |_ $(: $ty:ty)?| async $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] |_req $(: $ty)?| async $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move |_ $(: $ty:ty)?| async $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] move |_req $(: $ty)?| async $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] |$($arg:ident)+ $(: $ty:ty)?| async $body:block $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] |$($arg)+: $crate::endpoints!(@param_ty $($ty)?)| async $body);
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] |$($arg:ident)+ $(: $ty:ty)?| async move $body:block $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] |$($arg)+: $crate::endpoints!(@param_ty $($ty)?)| async move $body);
        $crate::endpoints!(@munch $app $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move |$($arg:ident)+ $(: $ty:ty)?| async move $body:block $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] move |$($arg)+: $crate::endpoints!(@param_ty $($ty)?)| async move $body);
        $crate::endpoints!(@munch $app $($rest)*);
    };

    // 4. Synchronous closures (`|req| { ... }`, `move |req| { ... }`, `|| { ... }`) forward to `async` closures.
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] || $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async |_req| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move || $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async move |_req| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] |_ $(: $ty:ty)?| $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async |_req $(: $ty)?| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move |_ $(: $ty:ty)?| $($tail:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async move |_req $(: $ty)?| $($tail)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] |$($arg:ident)+ $(: $ty:ty)?| $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async |$($arg)+ $(: $ty)?| $(-> $ret)? $body $($rest)*);
    };
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] move |$($arg:ident)+ $(: $ty:ty)?| $(-> $ret:ty)? $body:block $($rest:tt)*) => {
        $crate::endpoints!(@munch $app $m $p middleware [$($mw)*] async move |$($arg)+ $(: $ty)?| $(-> $ret)? $body $($rest)*);
    };

    // 5. External handler or closure expression (`=> handler;`).
    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] => $handler:expr ; $($rest:tt)*) => {
        $crate::endpoints!(@register $app $m $p [$($mw)*] $handler);
        $crate::endpoints!(@munch $app $($rest)*);
    };

    (@munch $app:ident $m:ident $p:literal middleware [$($mw:tt)*] $($bad:tt)*) => {
        compile_error!("Invalid route handler syntax in `endpoints!`")
    };

    // Routes omitting `middleware [...]` normalize to `middleware []`.
    (@munch $app:ident $m:ident $p:literal $($tail:tt)+) => {
        $crate::endpoints!(@munch $app $m $p middleware [] $($tail)+);
    };

    ($($body:tt)*) => {{
        let mut __app = $crate::App::new();
        $crate::endpoints!(@munch __app $($body)*);
        __app
    }};
}
