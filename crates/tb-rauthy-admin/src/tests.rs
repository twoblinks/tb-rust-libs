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
const EMAIL: &str = "ada@example.org";
/// [`EMAIL`] as [`user_by_email_url`] sends it.
const EMAIL_SEGMENT: &str = "ada%40example.org";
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

/// As Rauthy 0.38 answers `GET /users/{id}`.
fn account(id: &str) -> serde_json::Value {
    account_of(id, EMAIL)
}

/// As Rauthy 0.38 answers `GET /users/email/{address}` for `email`.
fn account_of(id: &str, email: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "email": email, "given_name": "Ada", "family_name": "Lovelace",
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

/// The lookup of [`ID`] against a stand-in that answers once with
/// `response`.
async fn lookup_once(response: Response) -> Lookup {
    let response = Arc::new(Mutex::new(Some(response)));
    let (issuer, _) = stand_in(move |_| response.lock().unwrap().take().unwrap()).await;
    client(issuer).get_user(ID).await.unwrap()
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
/// is not secret), no ID, email (as it is, in upper case or as a path
/// segment), name or key.
fn assert_no_secrets(text: &str) {
    for leak in [
        ID,
        "users/",
        "/auth/v1",
        "http://",
        EMAIL,
        EMAIL_SEGMENT,
        "ADA@",
        "example.org",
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
    assert!(user.email_verified);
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
        "roles": [], "enabled": false, "email_verified": false
    });
    let (issuer, _) = stand_in(move |_| json(200, &body)).await;
    let Ok(Lookup::Found(user)) = client(issuer).get_user(ID).await else {
        panic!("not found");
    };
    assert_eq!(user.given_name, None);
    assert_eq!(user.family_name, None);
    assert_eq!(user.name(), None);
    assert!(!user.enabled);
    assert!(!user.email_verified);
}

#[tokio::test]
async fn another_users_account_or_a_short_form_is_malformed() {
    let (issuer, _) = stand_in(|_| json(200, &account(OTHER))).await;
    let lookup = client(issuer).get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Malformed)),
        "{lookup:?}"
    );
    // Without roles, `enabled` or `email_verified`: never "no roles",
    // "disabled" or "not verified".
    for missing in ["roles", "enabled", "email_verified"] {
        let mut body = account(ID);
        body.as_object_mut().unwrap().remove(missing).unwrap();
        let by_id = parse_user(ID, StatusCode::OK, body.to_string().as_bytes());
        assert!(
            matches!(by_id, Lookup::Unavailable(Unavailable::Malformed)),
            "{missing}: {by_id:?}"
        );
        let by_email = parse_user_by_email(EMAIL, StatusCode::OK, body.to_string().as_bytes());
        assert!(
            matches!(by_email, Lookup::Unavailable(Unavailable::Malformed)),
            "{missing}: {by_email:?}"
        );
    }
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
        // JSON, but not Rauthy's shape (an API error of a CDN's).
        json(
            404,
            &serde_json::json!({ "success": false, "errors": [{ "code": 1000 }] }),
        ),
        // Rauthy's shape with another error than `NotFound`, or without
        // its message.
        json(
            404,
            &serde_json::json!({ "error": "BadRequest", "message": "x" }),
        ),
        json(404, &serde_json::json!({ "error": "NotFound" })),
    ] {
        let lookup = lookup_once(page).await;
        assert!(
            matches!(lookup, Lookup::Unavailable(Unavailable::Foreign(s)) if s == StatusCode::NOT_FOUND),
            "{lookup:?}"
        );
    }
}

#[tokio::test]
async fn a_foreign_404_over_the_cap_is_unavailable() {
    let lookup = lookup_once(answer(404, "text/html", "x".repeat(DEFAULT_MAX_BODY + 1))).await;
    assert!(
        matches!(
            lookup,
            Lookup::Unavailable(Unavailable::TooLarge(DEFAULT_MAX_BODY))
        ),
        "{lookup:?}"
    );
}

#[tokio::test]
async fn a_refused_key_is_unauthorized() {
    // As Rauthy answers: `Unauthorized` and `Forbidden`, and a variant
    // with data (`WWWAuthenticate`).
    for (status, error) in [
        (401, serde_json::json!("Unauthorized")),
        (401, serde_json::json!({ "WWWAuthenticate": "x" })),
        (403, serde_json::json!("Forbidden")),
    ] {
        let lookup = lookup_once(json(
            status,
            &serde_json::json!({ "timestamp": 1, "error": error, "message": "x" }),
        ))
        .await;
        assert!(
            matches!(lookup, Lookup::Unauthorized(s) if s.as_u16() == status),
            "{lookup:?}"
        );
    }
}

#[tokio::test]
async fn a_foreign_401_or_403_is_unavailable() {
    for page in [
        // A CDN refusing the User-Agent (Cloudflare's error 1010).
        answer(403, "text/plain", "error code: 1010"),
        // A firewall's or an access proxy's page.
        answer(401, "text/html", "<html><body>Sign in</body></html>"),
        answer(403, "text/html", "<html><body>Access denied</body></html>"),
        answer(403, "text/plain", ""),
    ] {
        let status = page.status();
        let lookup = lookup_once(page).await;
        assert!(
            matches!(lookup, Lookup::Unavailable(Unavailable::Foreign(s)) if s == status),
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
async fn a_200_that_is_not_json_is_malformed() {
    let lookup = lookup_once(answer(200, "text/html", "<html><body>Hi</body></html>")).await;
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Malformed)),
        "{lookup:?}"
    );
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

#[tokio::test]
async fn an_answer_of_exactly_the_cap_is_read() {
    let body = account(ID).to_string();
    let (issuer, _) = stand_in(|_| json(200, &account(ID))).await;
    let exact = Client::new(Config::new(issuer, key(), USER_AGENT).max_body(body.len())).unwrap();
    assert!(
        matches!(exact.get_user(ID).await, Ok(Lookup::Found(_))),
        "with a Content-Length"
    );
    // Chunked, without a Content-Length.
    let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
        transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
        .to_vec();
    for chunk in body.as_bytes().chunks(50) {
        response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        response.extend_from_slice(chunk);
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"0\r\n\r\n");
    let issuer = raw_server(response).await;
    let exact = Client::new(Config::new(issuer, key(), USER_AGENT).max_body(body.len())).unwrap();
    let lookup = exact.get_user(ID).await.unwrap();
    assert!(matches!(lookup, Lookup::Found(_)), "chunked: {lookup:?}");
    // One byte less is over the cap.
    let (issuer, _) = stand_in(|_| json(200, &account(ID))).await;
    let short =
        Client::new(Config::new(issuer, key(), USER_AGENT).max_body(body.len() - 1)).unwrap();
    let lookup = short.get_user(ID).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::TooLarge(_))),
        "{lookup:?}"
    );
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

/// A server that reads one request and never answers; it holds the
/// connection until the client hangs up.
async fn stalling_server() -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 1024];
        while stream.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
    });
    Url::parse(&format!("http://{address}/auth/v1/")).unwrap()
}

#[tokio::test]
async fn a_stalling_server_times_out() {
    let issuer = stalling_server().await;
    let client =
        Client::new(Config::new(issuer, key(), USER_AGENT).timeout(Duration::from_millis(200)))
            .unwrap();
    let started = std::time::Instant::now();
    let lookup = client.get_user(ID).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    let Lookup::Unavailable(e @ Unavailable::Request(_)) = lookup else {
        panic!("{lookup:?}");
    };
    let Unavailable::Request(source) = &e else {
        unreachable!()
    };
    assert!(source.is_timeout(), "{source:?}");
    assert_no_secrets(&printed(&e));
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
}

#[test]
fn an_issuer_is_https_or_loopback_without_userinfo() {
    for (issuer, refused) in [
        ("https://auth.example.org/auth/v1/", None),
        ("http://127.0.0.1:8080/auth/v1/", None),
        ("http://127.1.2.3/auth/v1/", None),
        ("http://[::1]:8080/auth/v1/", None),
        ("http://localhost:8080/auth/v1/", None),
        ("http://LOCALHOST/auth/v1/", None),
        ("mailto:a@example.org", Some(IssuerError::NotABaseUrl)),
        (
            "ftp://auth.example.org/auth/v1/",
            Some(IssuerError::NotABaseUrl),
        ),
        (
            "http://auth.example.org/auth/v1/",
            Some(IssuerError::PlainHttp),
        ),
        ("http://10.0.0.1/auth/v1/", Some(IssuerError::PlainHttp)),
        ("http://[::2]/auth/v1/", Some(IssuerError::PlainHttp)),
        (
            "http://localhost.example.org/auth/v1/",
            Some(IssuerError::PlainHttp),
        ),
        (
            "https://user@auth.example.org/auth/v1/",
            Some(IssuerError::Userinfo),
        ),
        (
            "https://:pw@auth.example.org/auth/v1/",
            Some(IssuerError::Userinfo),
        ),
        (
            "https://user:pw@auth.example.org/auth/v1/",
            Some(IssuerError::Userinfo),
        ),
        (
            "http://user:pw@127.0.0.1/auth/v1/",
            Some(IssuerError::Userinfo),
        ),
    ] {
        let url = Url::parse(issuer).unwrap();
        assert_eq!(check_issuer(&url).err(), refused, "{issuer}");
        match refused {
            None => {
                assert!(user_url(&url, ID).is_ok(), "{issuer}");
                assert!(
                    Client::new(Config::new(url, key(), USER_AGENT)).is_ok(),
                    "{issuer}"
                );
            }
            Some(why) => {
                assert_eq!(user_url(&url, ID), Err(UrlError::Issuer(why)), "{issuer}");
                assert!(
                    matches!(
                        Client::new(Config::new(url, key(), USER_AGENT)),
                        Err(BuildError::Issuer(e)) if e == why
                    ),
                    "{issuer}"
                );
            }
        }
    }
}

#[test]
fn build_errors_print_no_issuer_or_key() {
    let refused = [
        format!("https://trail:{SECRET}@auth.example.org/auth/v1/"),
        format!("http://{SECRET}.example.org/auth/v1/"),
    ];
    for issuer in refused {
        let Err(e) = Client::new(Config::new(Url::parse(&issuer).unwrap(), key(), USER_AGENT))
        else {
            panic!("built");
        };
        let text = printed(&e);
        assert_no_secrets(&text);
        assert!(!text.contains("example.org"), "{text}");
        let Err(e) = user_url(&Url::parse(&issuer).unwrap(), ID) else {
            panic!("built");
        };
        assert_no_secrets(&printed(&e));
    }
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
fn a_users_debug_shows_no_id_email_or_name() {
    let Lookup::Found(user) = parse_user(ID, StatusCode::OK, account(ID).to_string().as_bytes())
    else {
        panic!("not found");
    };
    let debug = format!("{:?}", Lookup::Found(user));
    assert!(debug.contains("admin"), "{debug}");
    assert!(debug.contains("email_verified: true"), "{debug}");
    for hidden in [ID, EMAIL, "Ada", "Lovelace"] {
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
        Unavailable::Foreign(StatusCode::FORBIDDEN),
        Unavailable::TooLarge(64),
        Unavailable::Malformed,
        Unavailable::Issuer(IssuerError::PlainHttp),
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
    for e in [
        IssuerError::NotABaseUrl,
        IssuerError::PlainHttp,
        IssuerError::Userinfo,
    ] {
        assert_no_secrets(&printed(&UrlError::Issuer(e)));
        assert_no_secrets(&printed(&BuildError::Issuer(e)));
    }
    // A Rauthy body is not quoted either.
    let Lookup::Unavailable(e) = parse_user(
        ID,
        StatusCode::NOT_FOUND,
        format!(r#"{{"error":"{ID}","message":"Ada"}}"#).as_bytes(),
    ) else {
        panic!("not found");
    };
    assert_no_secrets(&printed(&e));
}

// By address.

/// The lookup of [`EMAIL`] against a stand-in that answers once with
/// `response`.
async fn lookup_email_once(response: Response) -> Lookup {
    let response = Arc::new(Mutex::new(Some(response)));
    let (issuer, _) = stand_in(move |_| response.lock().unwrap().take().unwrap()).await;
    client(issuer).get_user_by_email(EMAIL).await.unwrap()
}

#[tokio::test]
async fn found_by_address() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let Ok(Lookup::Found(user)) = client(issuer).get_user_by_email(EMAIL).await else {
        panic!("not found");
    };
    assert_eq!(user.id, ID);
    assert_eq!(user.email.as_deref(), Some(EMAIL));
    assert!(user.email_verified);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].path,
        format!("/auth/v1/users/email/{EMAIL_SEGMENT}")
    );
    assert_eq!(seen[0].query, None);
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("API-Key trail${SECRET}").as_str())
    );
    assert_eq!(seen[0].user_agent.as_deref(), Some(USER_AGENT));
}

/// Addresses [`check_email`] takes, each with the one path segment it is
/// sent as: in lower case, every byte but letters, digits, `-`, `.`, `_`
/// and `~` percent-encoded.
const SEGMENTS: [(&str, &str); 12] = [
    ("ada@example.org", "ada%40example.org"),
    ("Ada.Lovelace@Example.ORG", "ada.lovelace%40example.org"),
    ("ada+lists@example.org", "ada%2Blists%40example.org"),
    ("a?b=c@example.org", "a%3Fb%3Dc%40example.org"),
    ("a#b@example.org", "a%23b%40example.org"),
    ("a b@example.org", "a%20b%40example.org"),
    ("a\\b@example.org", "a%5Cb%40example.org"),
    ("a;b:c&d@example.org", "a%3Bb%3Ac%26d%40example.org"),
    ("..@example.org", "..%40example.org"),
    ("a-b_c~d@example.org", "a-b_c~d%40example.org"),
    ("a@b@example.org", "a%40b%40example.org"),
    ("\"a\"<b>@[::1]", "%22a%22%3Cb%3E%40%5B%3A%3A1%5D"),
];

#[tokio::test]
async fn the_address_is_one_encoded_path_segment() {
    let asked = Arc::new(Mutex::new(String::new()));
    let answer_for = asked.clone();
    let (issuer, seen) = stand_in(move |_| {
        json(
            200,
            &account_of(ID, &answer_for.lock().unwrap().to_ascii_lowercase()),
        )
    })
    .await;
    let base = issuer.as_str().to_owned();
    let issuers = [
        base.clone(),
        base.trim_end_matches('/').to_owned(),
        format!("{base}?x=1#y"),
    ];
    let mut requests = 0;
    for (email, segment) in SEGMENTS {
        assert_eq!(check_email(email), Ok(()), "{email}");
        asked.lock().unwrap().replace_range(.., email);
        for issuer in &issuers {
            let issuer = Url::parse(issuer).unwrap();
            let url = user_by_email_url(&issuer, email).unwrap();
            assert_eq!(url.as_str(), format!("{base}users/email/{segment}"));
            assert_eq!(
                url.path_segments().unwrap().collect::<Vec<_>>(),
                ["auth", "v1", "users", "email", segment]
            );
            let lookup = client(issuer).get_user_by_email(email).await;
            assert!(
                matches!(lookup, Ok(Lookup::Found(_))),
                "{email}: {lookup:?}"
            );
            requests += 1;
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), requests, "{email}");
            let request = seen.last().unwrap();
            assert_eq!(request.path, format!("/auth/v1/users/email/{segment}"));
            assert_eq!(request.query, None, "{email}");
        }
    }
}

#[test]
fn email_segment_encodes_every_byte_but_unreserved() {
    // What `check_email` refuses first is one segment all the same.
    for (email, segment) in [
        ("a/../b", "a%2F..%2Fb"),
        (
            "../hkRQx2Wq9VbN3mZpL7aTcY4e",
            "..%2FhkRQx2Wq9VbN3mZpL7aTcY4e",
        ),
        ("%2e%2e", "%252e%252e"),
        ("a%2Fb", "a%252Fb"),
        ("a?b#c d+e", "a%3Fb%23c%20d%2Be"),
        ("a\\b\n\0", "a%5Cb%0A%00"),
        ("j\u{fc}rgen@example.org", "j%C3%BCrgen%40example.org"),
    ] {
        assert_eq!(email_segment(email), segment, "{email:?}");
    }
    for byte in 0..=u8::MAX {
        let bytes = [b'a', byte];
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let segment = email_segment(text);
        let unreserved = byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
        if unreserved {
            assert_eq!(segment, text);
        } else {
            assert_eq!(segment, format!("a%{byte:02X}"));
        }
    }
}

#[tokio::test]
async fn an_invalid_address_is_refused_without_a_request() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let client = client(issuer);
    let long = format!("{}@example.org", "a".repeat(MAX_EMAIL_LEN));
    for (email, why) in [
        ("", InvalidEmail::Length),
        (long.as_str(), InvalidEmail::Length),
        ("a/../b@example.org", InvalidEmail::Character),
        ("../hkRQx2Wq9VbN3mZpL7aTcY4e", InvalidEmail::Character),
        ("ada@example.org/../../roles", InvalidEmail::Character),
        ("%2e%2e", InvalidEmail::Character),
        ("ada%40example.org", InvalidEmail::Character),
        ("a%2Fb@example.org", InvalidEmail::Character),
        ("ada@example.org\n", InvalidEmail::Character),
        ("ada\0@example.org", InvalidEmail::Character),
        ("ada\u{7f}@example.org", InvalidEmail::Character),
        ("ada\u{85}@example.org", InvalidEmail::Character),
        ("j\u{fc}rgen/@example.org", InvalidEmail::Character),
        (".", InvalidEmail::Form),
        ("..", InvalidEmail::Form),
        ("hkRQx2Wq9VbN3mZpL7aTcY4e", InvalidEmail::Form),
        ("example.org", InvalidEmail::Form),
        ("@example.org", InvalidEmail::Form),
        ("ada@", InvalidEmail::Form),
    ] {
        assert_eq!(check_email(email), Err(why), "{email:?}");
        let lookup = client.get_user_by_email(email).await;
        assert!(matches!(lookup, Err(e) if e == why), "{email:?}");
        assert_eq!(
            user_by_email_url(&client.issuer, email),
            Err(EmailUrlError::InvalidEmail(why)),
            "{email:?}"
        );
    }
    // The longest address that is taken.
    let longest = format!("{}@example.org", "a".repeat(MAX_EMAIL_LEN - 12));
    assert_eq!(longest.len(), MAX_EMAIL_LEN);
    assert_eq!(check_email(&longest), Ok(()));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_address_outside_ascii_is_refused_without_a_request() {
    let (issuer, seen) = stand_in(|_| json(200, &account(ID))).await;
    let client = client(issuer);
    for email in [
        "j\u{fc}rgen@example.org",
        "ada@b\u{fc}cher.example",
        // A capital sharp s, a Kelvin sign and a full-width `@`: what
        // lower-casing or a normal form could turn into ASCII.
        "stra\u{1e9e}e@example.org",
        "\u{212a}elvin@example.org",
        "ada\u{ff20}example.org",
        "\u{65e5}\u{672c}@example.org",
    ] {
        assert_eq!(check_email(email), Err(InvalidEmail::NotAscii), "{email}");
        let lookup = client.get_user_by_email(email).await;
        assert!(
            matches!(lookup, Err(InvalidEmail::NotAscii)),
            "{email}: {lookup:?}"
        );
        assert_eq!(
            user_by_email_url(&client.issuer, email),
            Err(EmailUrlError::InvalidEmail(InvalidEmail::NotAscii))
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn another_address_in_the_answer_is_not_found() {
    for other in [
        "grace@example.org",
        "ada@example.com",
        "ada@example.org.example",
        " ada@example.org",
        "",
    ] {
        let lookup = lookup_email_once(json(200, &account_of(ID, other))).await;
        assert!(matches!(lookup, Lookup::NotFound), "{other:?}: {lookup:?}");
    }
    // No address at all.
    let mut body = account(ID);
    body.as_object_mut().unwrap().remove("email").unwrap();
    let lookup = lookup_email_once(json(200, &body)).await;
    assert!(matches!(lookup, Lookup::NotFound), "{lookup:?}");
}

#[tokio::test]
async fn the_answers_address_is_compared_in_lower_case() {
    for (asked, answered) in [
        ("Ada@Example.ORG", "ada@example.org"),
        ("ada@example.org", "ADA@example.org"),
    ] {
        let (issuer, _) = stand_in(move |_| json(200, &account_of(ID, answered))).await;
        let lookup = client(issuer).get_user_by_email(asked).await;
        assert!(
            matches!(lookup, Ok(Lookup::Found(_))),
            "{asked}: {lookup:?}"
        );
    }
}

#[tokio::test]
async fn by_address_rauthys_404_is_not_found_and_a_foreign_one_unavailable() {
    let lookup = lookup_email_once(rauthy_not_found()).await;
    assert!(matches!(lookup, Lookup::NotFound), "{lookup:?}");
    let lookup = lookup_email_once(answer(404, "text/html", "<html>404</html>")).await;
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Foreign(s)) if s == StatusCode::NOT_FOUND),
        "{lookup:?}"
    );
}

#[tokio::test]
async fn by_address_errors_print_no_address_or_url() {
    // A refused key.
    for (status, error) in [(401, "Unauthorized"), (403, "Forbidden")] {
        let lookup = lookup_email_once(json(
            status,
            &serde_json::json!({ "error": error, "message": format!("no {EMAIL}") }),
        ))
        .await;
        assert!(
            matches!(lookup, Lookup::Unauthorized(s) if s.as_u16() == status),
            "{lookup:?}"
        );
        assert_no_secrets(&format!("{lookup:?}"));
    }
    // A page of something in front, a 5xx and a 429, each quoting the
    // address.
    for status in [401, 403, 404, 429, 500, 502, 503] {
        let lookup =
            lookup_email_once(answer(status, "text/html", format!("<p>{EMAIL}</p>"))).await;
        let Lookup::Unavailable(e) = lookup else {
            panic!("{status}: {lookup:?}");
        };
        assert!(
            matches!(&e, Unavailable::Foreign(s) | Unavailable::Status(s) if s.as_u16() == status),
            "{e:?}"
        );
        assert_no_secrets(&printed(&e));
    }
    // A 200 that is no account.
    let lookup = lookup_email_once(answer(200, "text/html", format!("<p>{EMAIL}</p>"))).await;
    let Lookup::Unavailable(e @ Unavailable::Malformed) = lookup else {
        panic!("{lookup:?}");
    };
    assert_no_secrets(&printed(&e));
    // No answer: a port nobody listens on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let issuer = Url::parse(&format!("http://{address}/auth/v1/")).unwrap();
    let lookup = client(issuer).get_user_by_email(EMAIL).await.unwrap();
    let Lookup::Unavailable(e @ Unavailable::Request(_)) = lookup else {
        panic!("{lookup:?}");
    };
    assert_no_secrets(&printed(&e));
    // An answer that breaks off.
    let issuer = raw_server(
        b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\nconnection: close\r\n\r\n{\"id\":".to_vec(),
    )
    .await;
    let lookup = client(issuer).get_user_by_email(EMAIL).await.unwrap();
    let Lookup::Unavailable(e @ Unavailable::Request(_)) = lookup else {
        panic!("{lookup:?}");
    };
    assert_no_secrets(&printed(&e));
    // A user found prints no address, and neither does "not found".
    let found = lookup_email_once(json(200, &account(ID))).await;
    assert!(matches!(found, Lookup::Found(_)));
    assert_no_secrets(&format!("{found:?}"));
    // The crate's own refusals.
    for e in [
        InvalidEmail::Length,
        InvalidEmail::Character,
        InvalidEmail::NotAscii,
        InvalidEmail::Form,
    ] {
        assert_no_secrets(&printed(&e));
        assert_no_secrets(&printed(&EmailUrlError::InvalidEmail(e)));
    }
    let plain = Url::parse("http://example.org/auth/v1/").unwrap();
    let Err(e) = user_by_email_url(&plain, EMAIL) else {
        panic!("built");
    };
    assert_eq!(e, EmailUrlError::Issuer(IssuerError::PlainHttp));
    assert_no_secrets(&printed(&e));
}

#[tokio::test]
async fn by_address_a_redirect_is_not_followed() {
    let (issuer, seen) = stand_in(|path| {
        if path.ends_with(EMAIL_SEGMENT) {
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
    let lookup = client(issuer).get_user_by_email(EMAIL).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::Status(s)) if s.as_u16() == 302),
        "{lookup:?}"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen[0].path,
        format!("/auth/v1/users/email/{EMAIL_SEGMENT}")
    );
}

#[tokio::test]
async fn by_address_an_answer_over_the_cap_is_unavailable() {
    let body = account(ID).to_string();
    for (max, fits) in [(body.len(), true), (body.len() - 1, false), (64, false)] {
        let (issuer, _) = stand_in(|_| json(200, &account(ID))).await;
        let client = Client::new(Config::new(issuer, key(), USER_AGENT).max_body(max)).unwrap();
        let lookup = client.get_user_by_email(EMAIL).await.unwrap();
        if fits {
            assert!(matches!(lookup, Lookup::Found(_)), "{max}: {lookup:?}");
        } else {
            assert!(
                matches!(lookup, Lookup::Unavailable(Unavailable::TooLarge(m)) if m == max),
                "{max}: {lookup:?}"
            );
        }
    }
    // Chunked, without a Content-Length.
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
    let lookup = small.get_user_by_email(EMAIL).await.unwrap();
    assert!(
        matches!(lookup, Lookup::Unavailable(Unavailable::TooLarge(10_000))),
        "{lookup:?}"
    );
}
