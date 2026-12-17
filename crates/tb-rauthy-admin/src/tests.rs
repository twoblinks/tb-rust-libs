//! Against a stand-in Rauthy on localhost.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use secrecy::SecretString;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

const ID: &str = "hkRQx2Wq9VbN3mZpL7aTcY4e";
const OTHER: &str = "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2";
const SECRET: &str = "s3cr3t-Value-0123456789";
const USER_AGENT: &str = "tb-rauthy-admin-test/1";

/// A request the stand-in saw.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    query: Option<String>,
    authorization: Option<String>,
    user_agent: Option<String>,
}

type Respond = Arc<dyn Fn(&str) -> Response + Send + Sync>;

#[derive(Clone)]
struct Stand {
    seen: Arc<Mutex<Vec<Seen>>>,
    respond: Respond,
}

async fn handle(State(stand): State<Stand>, uri: Uri, headers: HeaderMap) -> Response {
    let header = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
    stand.seen.lock().unwrap().push(Seen {
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        authorization: header("authorization"),
        user_agent: header("user-agent"),
    });
    (stand.respond)(uri.path())
}

/// A stand-in Rauthy answering every request with `respond(path)`; its
/// issuer URL, `http://127.0.0.1:<port>/auth/v1/`, and what it saw.
async fn stand_in(
    respond: impl Fn(&str) -> Response + Send + Sync + 'static,
) -> (Url, Arc<Mutex<Vec<Seen>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stand = Stand {
        seen: seen.clone(),
        respond: Arc::new(respond),
    };
    let router = axum::Router::new().fallback(handle).with_state(stand);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let issuer = Url::parse(&format!("http://{address}/auth/v1/")).unwrap();
    (issuer, seen)
}

fn answer(status: u16, content_type: &str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(body.into())
        .unwrap()
}

fn json(status: u16, body: &serde_json::Value) -> Response {
    answer(status, "application/json", body.to_string())
}

/// As Rauthy 0.37 answers `GET /users/{id}`.
fn account(id: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "email": "ada@example.org", "given_name": "Ada", "family_name": "Lovelace",
        "language": "en", "roles": ["admin"], "groups": null, "enabled": true,
        "email_verified": true, "created_at": 1, "account_type": "password",
        "user_expires": null, "user_values": {}
    })
}

/// Rauthy's error body for an unknown user.
fn rauthy_not_found() -> Response {
    json(
        404,
        &serde_json::json!({ "error": "NotFound", "message": "User not found" }),
    )
}

fn key() -> ApiKey {
    ApiKey::new(SecretString::from(format!("trail${SECRET}")))
}

fn client(issuer: Url) -> Client {
    Client::new(Config::new(issuer, key(), USER_AGENT)).unwrap()
}

/// Everything an error prints: its `Display` with its sources', and its
/// `Debug`.
fn printed(error: &(dyn std::error::Error + 'static)) -> String {
    let mut out = format!("{error:?}");
    let mut next = Some(error);
    while let Some(e) = next {
        write!(out, " | {e}").unwrap();
        next = e.source();
    }
    out
}

/// No URL (hyper's `Debug` of a failed connect shows the address, which
/// is not secret), no ID, email, name or key.
fn assert_no_secrets(text: &str) {
    for leak in [
        ID,
        "users/",
        "/auth/v1",
        "http://",
        "ada@example.org",
        "Ada",
        "Lovelace",
        SECRET,
    ] {
        assert!(!text.contains(leak), "{leak:?} in {text:?}");
    }
}

#[tokio::test]
async fn found() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let Ok(Lookup::Found(user)) = client(issuer).get_user(ID).await else {
        panic!("not found");
    };
    assert_eq!(user.id, ID);
    assert_eq!(user.email.as_deref(), Some("ada@example.org"));
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    assert_eq!(user.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(user.name().as_deref(), Some("Ada Lovelace"));
    assert!(user.enabled);
    assert_eq!(user.roles, ["admin"]);
    assert_eq!(user.user_expires, None);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("API-Key trail${SECRET}").as_str())
    );
    assert_eq!(seen[0].user_agent.as_deref(), Some(USER_AGENT));
}

#[tokio::test]
async fn found_without_names() {
    let body = serde_json::json!({
        "id": ID, "email": "ada@example.org", "given_name": null,
        "roles": [], "enabled": false
    });
    let (issuer, _) = stand_in(move |_| json(200, &body)).await;
    let Ok(Lookup::Found(user)) = client(issuer).get_user(ID).await else {
        panic!("not found");
    };
    assert_eq!(user.given_name, None);
    assert_eq!(user.family_name, None);
    assert_eq!(user.name(), None);
    assert!(!user.enabled);
}

#[tokio::test]
async fn another_users_account_or_a_short_form_is_malformed() {
    let (issuer, _) = stand_in(|_| json(200, &account(OTHER))).await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Malformed)),
        "{lookup:?}"
    );
    // Without roles and `enabled`: never "no roles" or "disabled".
    let (issuer, _) =
        stand_in(|_| json(200, &serde_json::json!({ "id": ID, "email": "a@b" }))).await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Malformed)),
        "{lookup:?}"
    );
}

#[tokio::test]
async fn rauthys_404_is_not_found() {
    let (issuer, _) = stand_in(|_| rauthy_not_found()).await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    assert!(matches!(lookup, Lookup::NotFound), "{lookup:?}");
}

#[tokio::test]
async fn a_foreign_404_is_unavailable() {
    for page in [
        answer(404, "text/html", "<html><body>404 Not Found</body></html>"),
        answer(404, "text/plain", ""),
        // JSON, but not Rauthy's shape (an API error of Cloudflare's).
        json(
            404,
            &serde_json::json!({ "success": false, "errors": [{ "code": 1000 }] }),
        ),
    ] {
        let page = Arc::new(Mutex::new(Some(page)));
        let (issuer, _) = stand_in(move |_| page.lock().unwrap().take().unwrap()).await;
        let lookup = client(issuer).get_user(ID).await.unwrap();
        assert!(
            matches!(lookup, Lookup::Unavailable(Unavailable::Foreign404)),
            "{lookup:?}"
        );
    }
}

#[tokio::test]
async fn a_refused_key_is_unauthorized() {
    for status in [401, 403] {
        let (issuer, _) = stand_in(move |_| {
            json(
                status,
                &serde_json::json!({ "error": "Unauthorized", "message": "x" }),
            )
        })
        .await;
        let lookup = client(issuer).get_user(ID).await.unwrap();
        assert!(
            matches!(lookup, Lookup::Unauthorized(s) if s.as_u16() == status),
            "{lookup:?}"
        );
    }
}

#[tokio::test]
async fn other_statuses_are_unavailable() {
    for status in [429, 500, 502, 530] {
        let (issuer, _) = stand_in(move |_| answer(status, "text/html", "<html>")).await;
        let lookup = client(issuer).get_user(ID).await.unwrap();
        assert!(
            matches!(lookup, Lookup::Unavailable(Unavailable::Status(s)) if s.as_u16() == status),
            "{lookup:?}"
        );
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let (issuer, seen) = stand_in(|path| {
        if path.ends_with(ID) {
            Response::builder()
                .status(302)
                .header("location", format!("/auth/v1/users/{OTHER}"))
                .body(Body::empty())
                .unwrap()
        } else {
            json(200, &account(OTHER))
        }
    })
    .await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Status(s)) if s.as_u16() == 302),
        "{lookup:?}"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].path, format!("/auth/v1/users/{ID}"));
}

#[tokio::test]
async fn an_answer_over_the_cap_is_unavailable() {
    // With a Content-Length.
    let (issuer, _) = stand_in(|_| json(200, &account(ID))).await;
    let small = Client::new(Config::new(issuer, key(), USER_AGENT).max_body(64)).unwrap();
    let lookup = small.get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::TooLarge(64))),
        "{lookup:?}"
    );
    // The same answer fits the default cap.
    let (issuer, _) = stand_in(|_| json(200, &account(ID))).await;
    assert!(matches!(
        client(issuer).get_user(ID).await,
        Ok(Lookup::Found(_))
    ));
}

/// A server that answers one connection with `response`, as is: an answer
/// without a Content-Length.
async fn raw_server(response: Vec<u8>) -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buffer).await.unwrap();
            if n == 0 {
                return;
            }
            request.extend_from_slice(&buffer[..n]);
        }
        // The peer may hang up once it has read enough.
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    });
    Url::parse(&format!("http://{address}/auth/v1/")).unwrap()
}

#[tokio::test]
async fn a_chunked_answer_over_the_cap_is_unavailable() {
    let chunk = "x".repeat(1000);
    let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
        transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
        .to_vec();
    for _ in 0..100 {
        response.extend_from_slice(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes());
    }
    response.extend_from_slice(b"0\r\n\r\n");
    let issuer = raw_server(response).await;
    let small = Client::new(Config::new(issuer, key(), USER_AGENT).max_body(10_000)).unwrap();
    let lookup = small.get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::TooLarge(10_000))),
        "{lookup:?}"
    );
}

#[tokio::test]
async fn an_invalid_id_is_refused_without_a_request() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let client = client(issuer);
    for id in [
        "",
        "hkRQx2Wq9VbN3mZpL7aTcY4",
        "hkRQx2Wq9VbN3mZpL7aTcY4ef",
        "hkRQx2Wq9VbN3mZpL7aTc/4e",
        "../../../admin/xxxxxxxxx",
        "hkRQx2Wq9VbN3mZpL7aTc%2F",
        "hkRQx2Wq9VbN3mZpL7aTcY4?",
        "hkRQx2Wq9VbN3mZpL7aTcY#e",
        "hkRQx2Wq9VbN3mZpL7aTc Y4",
        "hkRQx2Wq9VbN3mZpL7aTc_Y4",
        "hkRQx2Wq9VbN3mZpL7aTcYé",
        "hkRQx2Wq9VbN3mZpL7aTcY4\n",
    ] {
        assert!(!is_user_id(id), "{id:?}");
        assert!(
            matches!(client.get_user(id).await, Err(InvalidId)),
            "{id:?}"
        );
        assert_eq!(
            user_url(&client.issuer, id),
            Err(UrlError::InvalidId(InvalidId))
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_id_is_one_path_segment() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let base = issuer.as_str().to_owned();
    for issuer in [
        base.clone(),
        base.trim_end_matches('/').to_owned(),
        format!("{base}?x=1#y"),
    ] {
        let issuer = Url::parse(&issuer).unwrap();
        assert!(matches!(
            client(issuer).get_user(ID).await,
            Ok(Lookup::Found(_))
        ));
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    for request in seen.iter() {
        assert_eq!(request.path, format!("/auth/v1/users/{ID}"));
        assert_eq!(request.query, None);
    }
}

#[test]
fn user_url_appends_two_segments() {
    let issuer = Url::parse("https://auth.example.org/auth/v1/").unwrap();
    let url = user_url(&issuer, ID).unwrap();
    assert_eq!(
        url.as_str(),
        format!("https://auth.example.org/auth/v1/users/{ID}")
    );
    assert_eq!(
        url.path_segments().unwrap().collect::<Vec<_>>(),
        ["auth", "v1", "users", ID]
    );
    let not_http = Url::parse("mailto:a@example.org").unwrap();
    assert_eq!(user_url(&not_http, ID), Err(UrlError::NotABaseUrl));
    assert!(matches!(
        Client::new(Config::new(not_http, key(), USER_AGENT)),
        Err(BuildError::NotABaseUrl)
    ));
}

#[test]
fn the_key_is_not_in_debug_output() {
    let key = key();
    assert!(!format!("{key:?}").contains(SECRET));
    let header = key.header_value().unwrap();
    assert!(header.is_sensitive());
    assert!(!format!("{header:?}").contains(SECRET));
    let config = Config::new(
        Url::parse("https://auth.example.org/auth/v1/").unwrap(),
        key,
        USER_AGENT,
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains(SECRET), "{debug}");
    let client = Client::new(config).unwrap();
    let debug = format!("{client:?}");
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(!debug.contains("API-Key"), "{debug}");
}

#[test]
fn a_key_that_is_no_header_value_is_refused_without_quoting_it() {
    let key = ApiKey::new(SecretString::from(format!("trail${SECRET}\n{SECRET}")));
    let Err(e) = Client::new(Config::new(
        Url::parse("https://auth.example.org/auth/v1/").unwrap(),
        key,
        USER_AGENT,
    )) else {
        panic!("built");
    };
    assert!(!printed(&e).contains(SECRET), "{e:?}");
    // A newline at the end of a file is dropped.
    let key = ApiKey::new(SecretString::from(format!("trail${SECRET}\n")));
    assert_eq!(
        key.header_value().unwrap().to_str().unwrap(),
        format!("API-Key trail${SECRET}")
    );
}

#[test]
fn a_users_debug_shows_no_email_or_name() {
    let Lookup::Found(user) = parse_user(ID, StatusCode::OK, account(ID).to_string().as_bytes())
    else {
        panic!("not found");
    };
    let debug = format!("{:?}", Lookup::Found(user));
    assert!(debug.contains(ID), "{debug}");
    for hidden in ["ada@example.org", "Ada", "Lovelace"] {
        assert!(!debug.contains(hidden), "{debug}");
    }
}

#[tokio::test]
async fn errors_print_no_id_or_url() {
    // No answer: a port nobody listens on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let issuer = Url::parse(&format!("http://{address}/auth/v1/")).unwrap();
    let lookup = client(issuer).get_user(ID).await.unwrap();
    let Lookup::Unavailable(e @ Unavailable::Request(_)) = lookup else {
        panic!("{lookup:?}");
    };
    assert_no_secrets(&printed(&e));
    // An answer that breaks off.
    let issuer = raw_server(
        b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\nconnection: close\r\n\r\n{\"id\":".to_vec(),
    )
    .await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    let Lookup::Unavailable(e @ Unavailable::Request(_)) = lookup else {
        panic!("{lookup:?}");
    };
    assert_no_secrets(&printed(&e));
    // The crate's own errors.
    let body = account(ID).to_string();
    for e in [
        Unavailable::Status(StatusCode::BAD_GATEWAY),
        Unavailable::Foreign404,
        Unavailable::TooLarge(64),
        Unavailable::Malformed,
    ] {
        assert_no_secrets(&printed(&e));
    }
    // A body that does not parse is not quoted.
    let Lookup::Unavailable(e) = parse_user(OTHER, StatusCode::OK, body.as_bytes()) else {
        panic!("found");
    };
    assert_no_secrets(&printed(&e));
    assert_no_secrets(&printed(&InvalidId));
    assert_no_secrets(&printed(&UrlError::InvalidId(InvalidId)));
}
