//! The HTTP side: the three requests of the protocol, and what is public.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::sync::Notify;
use tracing::{error, warn};

use crate::address::{client, network};
use crate::config::Config;
use crate::limits::Limiter;
use crate::pages;
use crate::report::{CLOCK_SKEW, Heartbeat, Key, Listing, MAX_BODY, signed_text};
use crate::stats::Stats;
use crate::store::{Kind, Outcome, Store};
use crate::{DAY, HOUR};

/// So long may a body take to arrive.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct App {
    pub config: Config,
    pub store: Arc<Store>,
    /// Told when a listing may have to be checked.
    pub wake: Arc<Notify>,
    /// SHA-256 of the accepted tokens; `None` if none is needed.
    tokens: Option<Vec<Vec<u8>>>,
    /// The time, which tests can change.
    clock: fn() -> i64,
    addresses: Limiter<IpAddr>,
    keys: Limiter<(Kind, String)>,
    networks: Limiter<(Kind, IpAddr)>,
    /// The statistics and when they were made. Once an hour, so that the
    /// arrival of a single report does not show.
    stats: Mutex<Option<(i64, Stats)>>,
}

impl App {
    pub fn new(config: Config, store: Arc<Store>, clock: fn() -> i64) -> anyhow::Result<Arc<Self>> {
        let tokens = config.tokens()?;
        let limits = &config.limits;
        Ok(Arc::new(Self {
            tokens: tokens.map(|t| t.iter().map(|t| sha256(t.as_bytes())).collect()),
            addresses: Limiter::new(limits.per_address_hour, HOUR),
            keys: Limiter::new(limits.per_key_hour, HOUR),
            networks: Limiter::new(limits.new_keys_per_network_day, DAY),
            stats: Mutex::new(None),
            wake: Arc::new(Notify::new()),
            config,
            store,
            clock,
        }))
    }

    /// Delete what is over, in the database and in memory.
    pub fn expire(&self) -> anyhow::Result<(usize, usize)> {
        let now = (self.clock)();
        self.addresses.purge(now);
        self.keys.purge(now);
        self.networks.purge(now);
        self.store.expire(now)
    }

    fn stats(&self) -> anyhow::Result<Stats> {
        let now = (self.clock)();
        let mut cached = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((made, stats)) = &*cached
            && now - made < HOUR
        {
            return Ok(stats.clone());
        }
        let stats = Stats::of(&self.store.active(now)?);
        *cached = Some((now, stats.clone()));
        Ok(stats)
    }
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

/// The service, at the path of `public_url`. The same paths work without that
/// prefix, for proxies that cut it off.
pub fn router(app: Arc<App>) -> Router {
    let routes = Router::new()
        .route("/", get(list_page))
        .route("/stats", get(stats_page))
        .route("/privacy", get(privacy_page))
        .route("/style.css", get(style))
        .route("/health", get(health))
        .route("/v1/heartbeat", post(heartbeat))
        .route("/v1/listing", put(put_listing).delete(delete_listing))
        .route("/v1/listings", get(list_json))
        .route("/v1/stats", get(stats_json));
    let base = app.config.base_path().to_owned();
    let all = if base.is_empty() {
        routes
    } else {
        // `nest` covers `/base` and what is below, but not `/base/`.
        let index = format!("{base}/");
        Router::new()
            .nest(&base, routes.clone())
            .merge(routes)
            .route(&index, get(list_page))
    };
    all.layer(middleware::from_fn(security_headers))
        .with_state(app)
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

// ---------------------------------------------------------------- reports

/// Why a request was refused. ferrixd looks only at the status; the text is for
/// people who look into it.
#[derive(Debug)]
struct Refused(StatusCode, &'static str);

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (self.0, format!("{}\n", self.1)).into_response()
    }
}

impl From<anyhow::Error> for Refused {
    fn from(err: anyhow::Error) -> Self {
        error!(err = %format!("{err:#}"), "a request failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

/// A request that passed every check that does not depend on its body.
struct Signed {
    key: Key,
    instance: String,
    timestamp: i64,
    body: Vec<u8>,
    now: i64,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Refused> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or(Refused(
            StatusCode::UNAUTHORIZED,
            "a Ferrixd-* header is missing",
        ))
}

async fn signed(
    app: &App,
    kind: Kind,
    peer: SocketAddr,
    request: Request,
) -> Result<Signed, Refused> {
    let now = (app.clock)();
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if forwarded.is_empty() && app.config.trusted_proxies.contains(&peer.ip()) {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| warn!("the proxy sends no X-Forwarded-For: all servers share one limit"));
    }
    let from = client(peer.ip(), &forwarded, &app.config.trusted_proxies);
    let too_many = Refused(
        StatusCode::TOO_MANY_REQUESTS,
        "too many requests, try again later",
    );
    if !app.addresses.allow(network(from, 32, 64), now) {
        return Err(too_many);
    }
    if let Some(tokens) = &app.tokens {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        // Checksums are compared: how long that takes says nothing.
        let known = token.is_some_and(|t| tokens.contains(&sha256(t.trim().as_bytes())));
        if !known {
            return Err(Refused(
                StatusCode::UNAUTHORIZED,
                "a token is needed ([reporting] token_env)",
            ));
        }
    }

    let timestamp = header(headers, "ferrixd-timestamp")?;
    let sent: i64 = timestamp
        .parse()
        .map_err(|_| Refused(StatusCode::BAD_REQUEST, "Ferrixd-Timestamp is not a time"))?;
    if (sent.saturating_sub(now)).saturating_abs() > CLOCK_SKEW {
        return Err(Refused(
            StatusCode::UNAUTHORIZED,
            "the clock of the server is off by more than 5 minutes",
        ));
    }
    let key = Key::from_base64(header(headers, "ferrixd-key")?)
        .ok_or(Refused(StatusCode::BAD_REQUEST, "Ferrixd-Key is not a key"))?;
    let signature = header(headers, "ferrixd-signature")?;
    let body = tokio::time::timeout(BODY_TIMEOUT, to_bytes(body, MAX_BODY))
        .await
        .map_err(|_| Refused(StatusCode::REQUEST_TIMEOUT, "the body took too long"))?
        .map_err(|_| Refused(StatusCode::PAYLOAD_TOO_LARGE, "a body has 16 KiB at most"))?;
    let path = match kind {
        Kind::Heartbeat => "/v1/heartbeat",
        Kind::Listing => "/v1/listing",
    };
    let text = signed_text(
        parts.method.as_str(),
        &format!("{}{path}", app.config.base_path()),
        timestamp,
        &body,
    );
    if !key.verifies(&text, signature) {
        return Err(Refused(StatusCode::UNAUTHORIZED, "the signature is wrong"));
    }
    let instance = key.instance();
    if !app.keys.allow((kind, instance.clone()), now) {
        return Err(too_many);
    }
    // Keys are free to make, so new ones are counted by where they come from.
    if parts.method != Method::DELETE
        && !app.store.knows(kind, &instance)?
        && !app.networks.allow((kind, network(from, 24, 48)), now)
    {
        return Err(Refused(
            StatusCode::TOO_MANY_REQUESTS,
            "too many new servers from this network today",
        ));
    }
    Ok(Signed {
        key,
        instance,
        timestamp: sent,
        body: body.to_vec(),
        now,
    })
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Refused> {
    serde_json::from_slice(body).map_err(|_| {
        Refused(
            StatusCode::BAD_REQUEST,
            "the body is not what the protocol says",
        )
    })
}

fn answer(outcome: Outcome) -> Result<StatusCode, Refused> {
    match outcome {
        Outcome::Stored => Ok(StatusCode::NO_CONTENT),
        Outcome::Replayed => Err(Refused(
            StatusCode::CONFLICT,
            "not newer than the last request of this key",
        )),
        Outcome::Blocked => Err(Refused(
            StatusCode::FORBIDDEN,
            "blocked by the operator of this directory",
        )),
    }
}

type Peer = ConnectInfo<SocketAddr>;

async fn heartbeat(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): Peer,
    request: Request,
) -> Result<StatusCode, Refused> {
    let signed = signed(&app, Kind::Heartbeat, peer, request).await?;
    let beat: Heartbeat = parse(&signed.body)?;
    beat.check(&signed.key)
        .map_err(|p| Refused(StatusCode::BAD_REQUEST, p))?;
    answer(app.store.heartbeat(&beat, signed.timestamp, signed.now)?)
}

async fn put_listing(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): Peer,
    request: Request,
) -> Result<StatusCode, Refused> {
    let signed = signed(&app, Kind::Listing, peer, request).await?;
    let listing: Listing = parse(&signed.body)?;
    listing
        .check(&signed.key)
        .map_err(|p| Refused(StatusCode::BAD_REQUEST, p))?;
    let outcome = app
        .store
        .put_listing(&listing, &signed.key, signed.timestamp, signed.now)?;
    app.wake.notify_one();
    answer(outcome)
}

async fn delete_listing(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): Peer,
    request: Request,
) -> Result<StatusCode, Refused> {
    let signed = signed(&app, Kind::Listing, peer, request).await?;
    answer(
        app.store
            .delete_listing(&signed.instance, signed.timestamp, signed.now)?,
    )
}

// ----------------------------------------------------------------- public

/// Anybody may use the data, also from a web page.
fn public_json(value: &serde_json::Value) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::CACHE_CONTROL, "max-age=60"),
    ];
    (headers, Body::from(value.to_string())).into_response()
}

async fn list_json(State(app): State<Arc<App>>) -> Result<Response, Refused> {
    let entries = app.store.visible(app.config.review, (app.clock)())?;
    let listings: Vec<_> = entries
        .iter()
        .map(|e| {
            let mut out = json!(e.listing);
            out["verified_at"] = json!(e.proven);
            // Without TLS there is no certificate.
            out["trusted_certificate"] = json!(e.trusted);
            out
        })
        .collect();
    Ok(public_json(&json!({"listings": listings})))
}

async fn stats_json(State(app): State<Arc<App>>) -> Result<Response, Refused> {
    let stats = app.stats()?;
    Ok(public_json(
        &json!({"smallest_group": crate::stats::SMALLEST, "statistics": stats}),
    ))
}

async fn list_page(State(app): State<Arc<App>>) -> Result<Html<String>, Refused> {
    let entries = app.store.visible(app.config.review, (app.clock)())?;
    Ok(Html(pages::list(&app.config, &entries)))
}

async fn stats_page(State(app): State<Arc<App>>) -> Result<Html<String>, Refused> {
    Ok(Html(pages::stats(&app.config, &app.stats()?)))
}

async fn privacy_page(State(app): State<Arc<App>>) -> Html<String> {
    Html(pages::privacy(&app.config))
}

async fn style() -> impl IntoResponse {
    let headers = [
        (header::CONTENT_TYPE, "text/css"),
        (header::CACHE_CONTROL, "max-age=3600"),
    ];
    (headers, include_str!("style.css"))
}

async fn health(State(app): State<Arc<App>>) -> Result<StatusCode, Refused> {
    app.store.knows(Kind::Listing, "")?;
    Ok(StatusCode::NO_CONTENT)
}
