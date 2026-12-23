//! The service from outside: requests as a server signs them, and a server
//! that proves its address.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ferrixd_directory::config::Config;
use ferrixd_directory::report::{Key, proof_text, signed_text};
use ferrixd_directory::store::Store;
use ferrixd_directory::verify::Verifier;
use ferrixd_directory::web::{App, router};
use ferrixd_directory::{DAY, HOUR};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;

const NOW: i64 = 1_800_000_000;

/// A server that reports.
struct Reporter {
    key: Ed25519KeyPair,
    clock: AtomicI64,
}

impl Reporter {
    fn new() -> Self {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            key: Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap(),
            clock: AtomicI64::new(NOW),
        }
    }

    fn public(&self) -> String {
        B64.encode(self.key.public_key())
    }

    fn instance(&self) -> String {
        Key::from_bytes(self.key.public_key().as_ref().to_vec()).instance()
    }

    fn sign(&self, text: &str) -> String {
        B64.encode(self.key.sign(text.as_bytes()))
    }

    /// A signed request, each one second after the one before.
    fn request(&self, method: &str, path: &str, body: &str) -> Request<Body> {
        self.at(
            self.clock.fetch_add(1, Ordering::Relaxed),
            method,
            path,
            body,
        )
    }

    fn at(&self, time: i64, method: &str, path: &str, body: &str) -> Request<Body> {
        let signature = self.sign(&signed_text(
            method,
            path,
            &time.to_string(),
            body.as_bytes(),
        ));
        Request::builder()
            .method(method)
            .uri(path)
            .header("Ferrixd-Key", self.public())
            .header("Ferrixd-Timestamp", time)
            .header("Ferrixd-Signature", signature)
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    fn listing(&self, change: Value) -> String {
        let mut body = json!({
            "protocol": 1, "instance": self.instance(), "name": "ExampleNet",
            "description": "About <b>examples</b>.", "address": "irc.example.org:6667", "tls": false,
            "website": null, "contact": null, "tags": ["english"],
        });
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        body.to_string()
    }

    fn put(&self, change: Value) -> Request<Body> {
        self.request("PUT", "/v1/listing", &self.listing(change))
    }

    fn beat(&self) -> String {
        json!({
            "protocol": 1, "instance": self.instance(), "version": "1.15.0", "plugin_abi": 4,
            "os": "linux", "uptime": "<1d", "users": "1-9", "channels": "1-9", "features": ["calls"],
        })
        .to_string()
    }
}

struct Service {
    app: Arc<App>,
    router: Router,
}

fn service(more: &str) -> Service {
    let text = format!(
        "database = \"unused\"\noperator = \"Example <Association>\"\ncontact = \"a@example.org\"\n{}{more}",
        if more.contains("public_url") {
            ""
        } else {
            "public_url = \"https://d.example\"\n"
        }
    );
    let config = Config::parse(&text).unwrap();
    let app = App::new(config, Arc::new(Store::in_memory().unwrap()), || NOW).unwrap();
    Service {
        router: router(app.clone()),
        app,
    }
}

impl Service {
    async fn from(&self, peer: &str, mut request: Request<Body>) -> (StatusCode, String) {
        let peer: SocketAddr = format!("{peer}:50000").parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        let response = self.router.clone().oneshot(request).await.unwrap();
        assert!(response.headers().contains_key("content-security-policy"));
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn send(&self, request: Request<Body>) -> u16 {
        self.from("203.0.113.1", request).await.0.as_u16()
    }

    async fn get(&self, path: &str) -> String {
        let request = Request::get(path).body(Body::empty()).unwrap();
        let (status, body) = self.from("198.51.100.1", request).await;
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    async fn listed(&self) -> Vec<Value> {
        let body: Value = serde_json::from_str(&self.get("/v1/listings").await).unwrap();
        body["listings"].as_array().unwrap().clone()
    }
}

#[tokio::test]
async fn reports_are_accepted_once() {
    let service = service("");
    let server = Reporter::new();
    let beat = server.beat();
    assert_eq!(
        service
            .send(server.at(NOW, "POST", "/v1/heartbeat", &beat))
            .await,
        204
    );
    assert_eq!(
        service
            .send(server.at(NOW, "POST", "/v1/heartbeat", &beat))
            .await,
        409
    );
    assert_eq!(
        service
            .send(server.at(NOW + 1, "POST", "/v1/heartbeat", &beat))
            .await,
        204
    );

    let body = server.listing(json!({}));
    assert_eq!(
        service
            .send(server.at(NOW, "PUT", "/v1/listing", &body))
            .await,
        204
    );
    assert_eq!(
        service
            .send(server.at(NOW + 1, "DELETE", "/v1/listing", ""))
            .await,
        204
    );
    // A copy of the report does not bring the listing back.
    assert_eq!(
        service
            .send(server.at(NOW, "PUT", "/v1/listing", &body))
            .await,
        409
    );
    assert!(service.app.store.all().unwrap().is_empty());
}

#[tokio::test]
async fn every_part_of_a_request_is_checked() {
    let service = service("[limits]\nper_address_hour = 1000\n");
    let server = Reporter::new();
    let beat = server.beat();
    let good = || server.request("POST", "/v1/heartbeat", &beat);
    let with = |name: &'static str, value: String| {
        let mut request = good();
        request.headers_mut().insert(name, value.parse().unwrap());
        request
    };
    let without = |name: &str| {
        let mut request = good();
        request.headers_mut().remove(name);
        request
    };
    // The body of another request, and the signature for another path.
    let mut changed = good();
    *changed.body_mut() = Body::from(beat.replace("1-9", "5000+"));
    let mut elsewhere = server.request("PUT", "/v1/heartbeat", &beat);
    *elsewhere.method_mut() = "POST".parse().unwrap();
    let foreign = Reporter::new().beat();
    let long = format!("{beat}{}", " ".repeat(16 * 1024));

    for (what, request, status) in [
        ("no key", without("ferrixd-key"), 401),
        ("no time", without("ferrixd-timestamp"), 401),
        ("no signature", without("ferrixd-signature"), 401),
        ("a short key", with("ferrixd-key", "AAAA".into()), 400),
        (
            "another key",
            with("ferrixd-key", Reporter::new().public()),
            401,
        ),
        (
            "another time",
            with("ferrixd-timestamp", (NOW + 100).to_string()),
            401,
        ),
        ("no number", with("ferrixd-timestamp", "now".into()), 400),
        ("a changed body", changed, 401),
        ("another method", elsewhere, 401),
        (
            "too old",
            server.at(NOW - 301, "POST", "/v1/heartbeat", &beat),
            401,
        ),
        (
            "too new",
            server.at(NOW + 301, "POST", "/v1/heartbeat", &beat),
            401,
        ),
        (
            "another instance",
            server.request("POST", "/v1/heartbeat", &foreign),
            400,
        ),
        ("no JSON", server.request("POST", "/v1/heartbeat", "{"), 400),
        (
            "too long",
            server.request("POST", "/v1/heartbeat", &long),
            413,
        ),
        (
            "a private address",
            server.put(json!({"address": "192.168.1.1:6667"})),
            400,
        ),
    ] {
        assert_eq!(service.send(request).await, status, "{what}");
    }
    assert!(service.app.store.active(NOW).unwrap().is_empty());
    assert_eq!(service.send(good()).await, 204);
}

#[tokio::test]
async fn too_many_requests_are_refused() {
    let service =
        service("[limits]\nper_address_hour = 6\nper_key_hour = 3\nnew_keys_per_network_day = 2\n");
    let server = Reporter::new();
    let beat = |server: &Reporter| server.request("POST", "/v1/heartbeat", &server.beat());
    let status = |peer: &'static str, request| {
        let service = &service;
        async move { service.from(peer, request).await.0.as_u16() }
    };
    for (peer, expected) in [
        ("203.0.113.1", 204),
        ("192.0.2.1", 204),
        ("192.0.2.1", 204),
        ("192.0.2.1", 429),
    ] {
        assert_eq!(status(peer, beat(&server)).await, expected, "per key");
    }
    // The second new key of 203.0.113.0/24, and the third.
    assert_eq!(status("203.0.113.2", beat(&Reporter::new())).await, 204);
    assert_eq!(status("203.0.113.3", beat(&Reporter::new())).await, 429);
    // One IPv6 network, with whatever at the end.
    for i in 1..=7 {
        let request = Request::post("/v1/heartbeat").body(Body::empty()).unwrap();
        let peer: SocketAddr = format!("[2a00:1:2:3::{i}]:1").parse().unwrap();
        let mut request = request;
        request.extensions_mut().insert(ConnectInfo(peer));
        let status = service
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .status();
        assert_eq!(status, if i < 7 { 401 } else { 429 }, "per address");
    }
}

#[tokio::test]
async fn the_proxy_says_who_asks() {
    let service = service("[limits]\nper_address_hour = 1\n");
    let from = |peer: &'static str, client: &str| {
        let request = Request::post("/v1/heartbeat")
            .header("X-Forwarded-For", client)
            .body(Body::empty())
            .unwrap();
        let service = &service;
        async move { service.from(peer, request).await.0.as_u16() }
    };
    assert_eq!(from("127.0.0.1", "192.0.2.1").await, 401);
    assert_eq!(from("127.0.0.1", "6.6.6.6, 192.0.2.1").await, 429);
    assert_eq!(from("127.0.0.1", "192.0.2.2").await, 401);
    // Who is no proxy cannot claim to be somebody else.
    assert_eq!(from("192.0.2.9", "192.0.2.3").await, 401);
    assert_eq!(from("192.0.2.9", "192.0.2.4").await, 429);
}

#[test]
fn a_base_path_that_is_also_a_route_is_refused() {
    let config = |base: &str| {
        Config::parse(&format!(
            "public_url = \"https://d.example{base}\"\ndatabase = \"x\"\noperator = \"A\"\ncontact = \"b\"\n"
        ))
    };
    for base in ["/v1", "/stats", "/health/", "/v1/listing", "/{a}", "/a*"] {
        assert!(config(base).is_err(), "{base}");
    }
    // Overlapping routes would panic here.
    for base in [
        "",
        "/",
        "/irc",
        "/v1/irc",
        "/v2",
        "/irc/v1",
        "/irc/stats",
        "/~a.b-c",
    ] {
        let store = Arc::new(Store::in_memory().unwrap());
        drop(router(
            App::new(config(base).unwrap(), store, || NOW).unwrap(),
        ));
    }
}

#[tokio::test]
async fn the_base_path_is_signed_and_may_be_cut_off() {
    let service = service("public_url = \"https://d.example/irc\"\n");
    let server = Reporter::new();
    let request = server.request("PUT", "/irc/v1/listing", &server.listing(json!({})));
    assert_eq!(service.send(request).await, 204);
    let mut cut = server.request("DELETE", "/irc/v1/listing", "");
    *cut.uri_mut() = "/v1/listing".parse().unwrap();
    assert_eq!(service.send(cut).await, 204);
    assert_eq!(
        service
            .send(server.request("DELETE", "/v1/listing", ""))
            .await,
        401
    );
    for page in ["/irc/", "/irc/stats", "/irc/v1/listings"] {
        service.get(page).await;
    }
    assert!(service.get("/irc").await.contains("href=\"/irc/stats\""));
}

/// A server on loopback that answers challenges for `reporter`.
async fn listed_server(reporter: Arc<Reporter>, address: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let nonce = line.trim_end().strip_prefix("LISTING CHALLENGE ").unwrap();
            assert!(
                (16..=64).contains(&nonce.len())
                    && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
            );
            let proof = reporter.sign(&proof_text(
                nonce,
                &address.replace("PORT", &port.to_string()),
            ));
            let answer = format!(
                ":irc.example.org NOTICE * :hello\r\n:irc.example.org LISTING PROOF {} {} {proof}\r\n",
                reporter.instance(),
                reporter.public()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    port
}

async fn check(service: &Service, now: i64) {
    let verifier = Arc::new(Verifier::new(service.app.config.verify.clone()).unwrap());
    verifier.round(&service.app.store, now).await.unwrap();
}

const HOSTS: &str = "[verify]\ntimeout_secs = 2\nhosts = { \"irc.example.org\" = \"127.0.0.1\" }\n";

#[tokio::test]
async fn a_listing_is_shown_once_its_address_is_proven() {
    let service = service(&format!("review = false\n{HOSTS}"));
    let server = Arc::new(Reporter::new());
    let port = listed_server(server.clone(), "irc.example.org:PORT").await;
    let address = format!("irc.example.org:{port}");
    let put = |change: Value| {
        let mut change = change;
        change["address"] = json!(address);
        server.put(change)
    };
    assert_eq!(
        service
            .send(put(json!({"website": "https://example.org/?a&b"})))
            .await,
        204
    );
    assert!(service.listed().await.is_empty());
    check(&service, NOW).await;

    let listed = service.listed().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (&listed[0]["name"], &listed[0]["address"]),
        (&json!("ExampleNet"), &json!(address))
    );
    assert_eq!(
        (&listed[0]["verified_at"], &listed[0]["trusted_certificate"]),
        (&json!(NOW), &json!(null))
    );
    // What identifies the reports is nobody's business.
    assert!(listed[0].get("instance").is_none());

    let page = service.get("/").await;
    assert!(
        page.contains("About &lt;b&gt;examples&lt;/b&gt;.") && !page.contains("<b>examples"),
        "{page}"
    );
    assert!(
        page.contains("href=\"https://example.org/?a&amp;b\"")
            && page.contains("without encryption"),
        "{page}"
    );
    assert!(page.contains("Example &lt;Association&gt;"), "{page}");

    assert_eq!(
        service
            .send(server.request("DELETE", "/v1/listing", ""))
            .await,
        204
    );
    assert!(service.listed().await.is_empty());
}

#[tokio::test]
async fn nobody_lists_the_server_of_somebody_else() {
    let service = service(&format!("review = false\n{HOSTS}"));
    let owner = Arc::new(Reporter::new());
    let port = listed_server(owner.clone(), "irc.example.org:PORT").await;
    let thief = Reporter::new();
    service
        .send(thief.put(json!({"address": format!("irc.example.org:{port}")})))
        .await;
    // The right key, but the proof is about another address.
    let other = listed_server(owner.clone(), "elsewhere.example:PORT").await;
    service
        .send(owner.put(json!({"address": format!("irc.example.org:{other}")})))
        .await;
    check(&service, NOW).await;
    assert!(service.listed().await.is_empty());
    let mut problems: Vec<_> = service
        .app
        .store
        .all()
        .unwrap()
        .into_iter()
        .map(|e| e.problem.unwrap())
        .collect();
    problems.sort();
    assert_eq!(
        problems,
        [
            "another server answers there",
            "the signature of the proof is wrong"
        ]
    );
}

#[tokio::test]
async fn a_silent_server_does_not_verify() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let service =
        service("[verify]\ntimeout_secs = 1\nhosts = { \"silent.example\" = \"127.0.0.1\" }\n");
    let address = format!("silent.example:{port}");
    let put = Reporter::new().put(json!({"address": address}));
    assert_eq!(service.send(put).await, 204);
    check(&service, NOW).await;
    let entry = service.app.store.all().unwrap().remove(0);
    assert_eq!(entry.problem.as_deref(), Some("no proof in time"));
}

#[tokio::test]
async fn connections_to_one_address_are_limited() {
    let service = service(&format!("review = false\n{HOSTS}per_target_hour = 2\n"));
    let server = Arc::new(Reporter::new());
    let port = listed_server(server, "irc.example.org:PORT").await;
    for _ in 0..4 {
        let other = Reporter::new();
        service
            .send(other.put(json!({"address": format!("irc.example.org:{port}")})))
            .await;
    }
    check(&service, NOW).await;
    let checked = service
        .app
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|e| e.problem.is_some())
        .count();
    assert_eq!(checked, 2);
    // The others are not forgotten.
    assert_eq!(service.app.store.due(NOW + HOUR, 9).unwrap().len(), 4);
}

#[tokio::test]
async fn a_token_can_be_required() {
    // PATH is set everywhere; its value will do as a token.
    let service = service("token_env = \"PATH\"\n");
    let token = std::env::var("PATH").unwrap();
    let token = token.split(',').next().unwrap();
    let server = Reporter::new();
    for (value, status) in [
        (None, 401),
        (Some("Bearer wrong".to_owned()), 401),
        (Some(format!("Bearer {token}")), 204),
    ] {
        let mut request = server.request("POST", "/v1/heartbeat", &server.beat());
        if let Some(value) = value {
            request
                .headers_mut()
                .insert("authorization", value.parse().unwrap());
        }
        assert_eq!(service.send(request).await, status);
    }
}

#[tokio::test]
async fn statistics_and_privacy() {
    let service = service(
        "privacy_note = \"First & foremost.\\n\\nSecond.\"\n[limits]\nnew_keys_per_network_day = 9\n",
    );
    assert!(service.get("/stats").await.contains("fewer than 5 servers"));
    for _ in 0..5 {
        let server = Reporter::new();
        assert_eq!(
            service
                .send(server.request("POST", "/v1/heartbeat", &server.beat()))
                .await,
            204
        );
    }
    // Made once an hour: another service on the same database starts anew.
    assert!(service.get("/stats").await.contains("fewer than 5 servers"));
    let app = App::new(
        service.app.config.clone(),
        service.app.store.clone(),
        || NOW + HOUR,
    )
    .unwrap();
    let later = Service {
        router: router(app.clone()),
        app,
    };
    let page = later.get("/stats").await;
    assert!(
        page.contains("<strong>5</strong>") && page.contains("&lt;1d"),
        "{page}"
    );
    let stats: Value = serde_json::from_str(&later.get("/v1/stats").await).unwrap();
    assert_eq!(stats["statistics"]["systems"], json!([["linux", 5]]));

    let page = service.get("/privacy").await;
    assert!(
        page.contains("<p>First &amp; foremost.</p>\n<p>Second.</p>"),
        "{page}"
    );
    service.get("/style.css").await;
    assert_eq!(service.app.store.expire(NOW + 100 * DAY).unwrap(), (0, 5));
}
