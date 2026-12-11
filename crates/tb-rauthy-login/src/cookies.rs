//! The service's cookies: their names, `Set-Cookie` values, and reading
//! one from a request.

use http::header::{self, HeaderMap, HeaderValue};
use url::Url;

/// The login cookie's kind ([`Cookies::name`]): the login's state for
/// [`crate::LOGIN_LIFETIME`].
pub const LOGIN: &str = "login";

/// The session cookie's kind: the ID token, until it expires.
pub const SESSION: &str = "session";

/// The longest service name of [`Cookies::new`] (the test
/// `login_cookie_size`).
pub const MAX_SERVICE: usize = 16;

/// The names and `Set-Cookie` values of a service's cookies: `HttpOnly`,
/// `SameSite=Lax`, for the whole host (`Path=/`). On https they are
/// `Secure` and their names have the `__Host-` prefix, which browsers
/// accept only from this host over https; plain http, which only tests
/// use, has neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookies {
    service: String,
    https: bool,
}

impl Cookies {
    /// The cookies of `service` (`app`: `__Host-app_session`), served
    /// at `public_url`. `service` is 1 to [`MAX_SERVICE`] ASCII letters,
    /// digits, `-` and `_`: the login cookie then stays within browsers'
    /// 4 KB.
    ///
    /// # Panics
    ///
    /// `service` is empty, longer or has other characters.
    #[must_use]
    pub fn new(service: &str, public_url: &Url) -> Cookies {
        assert!(
            (1..=MAX_SERVICE).contains(&service.len())
                && service
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "a service's cookie names start with 1 to {MAX_SERVICE} ASCII letters, digits, `-` or `_`"
        );
        Cookies {
            service: service.to_owned(),
            https: public_url.scheme() == "https",
        }
    }

    /// The name of the cookie of `kind` ([`LOGIN`], [`SESSION`] or the
    /// service's own).
    #[must_use]
    pub fn name(&self, kind: &str) -> String {
        if self.https {
            format!("__Host-{}_{kind}", self.service)
        } else {
            format!("{}_{kind}", self.service)
        }
    }

    /// The `Set-Cookie` value that sets the cookie of `kind` to `value` for
    /// `max_age` seconds; `None` when that is no header value.
    #[must_use]
    pub fn set(&self, kind: &str, value: &str, max_age: u64) -> Option<HeaderValue> {
        let secure = if self.https { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
            self.name(kind)
        ))
        .ok()
    }

    /// The `Set-Cookie` value that removes the cookie of `kind`.
    #[must_use]
    pub fn clear(&self, kind: &str) -> Option<HeaderValue> {
        self.set(kind, "", 0)
    }

    /// The value of the cookie of `kind` in a request ([`cookie_value`]).
    #[must_use]
    pub fn get<'a>(&self, headers: &'a HeaderMap, kind: &str) -> Option<&'a str> {
        cookie_value(headers, &self.name(kind))
    }
}

/// The value of the cookie `name` in the request's `Cookie` headers;
/// `None` when it is missing or there more than once (an older browser
/// lets a sibling host send a look-alike, `=__Host-…=…`).
#[must_use]
pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        // A `Cookie` header is `name=value` pairs separated by `; `
        // (RFC 6265, 4.2.1), which no library of ours parses.
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(n, v)| (n == name).then_some(v));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
        headers.append(header::COOKIE, HeaderValue::from_static("c=x=y"));
        assert_eq!(cookie_value(&headers, "b"), Some("2"));
        assert_eq!(cookie_value(&headers, "c"), Some("x=y"));
        assert_eq!(cookie_value(&headers, "d"), None);
        headers.append(header::COOKIE, HeaderValue::from_static("b=3"));
        assert_eq!(cookie_value(&headers, "b"), None);
    }

    #[test]
    fn names_and_attributes() {
        let https = Cookies::new("app", &Url::parse("https://app.example/").unwrap());
        assert_eq!(https.name(SESSION), "__Host-app_session");
        assert_eq!(
            https.set(LOGIN, "v", 600).unwrap(),
            "__Host-app_login=v; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(
            https.clear(SESSION).unwrap(),
            "__Host-app_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
        );
        let http = Cookies::new("app", &Url::parse("http://127.0.0.1:8080/").unwrap());
        assert_eq!(http.name(LOGIN), "app_login");
        assert_eq!(
            http.set(LOGIN, "v", 1).unwrap(),
            "app_login=v; Path=/; Max-Age=1; HttpOnly; SameSite=Lax"
        );
        assert_eq!(http.set(LOGIN, "a\nb", 1), None);

        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("app_login=x; __Host-app_session=t"),
        );
        assert_eq!(https.get(&headers, SESSION), Some("t"));
        assert_eq!(https.get(&headers, LOGIN), None);
        assert_eq!(http.get(&headers, LOGIN), Some("x"));
    }

    #[test]
    fn service_names() {
        let url = Url::parse("https://a.example/").unwrap();
        let _ = Cookies::new("a-b_C9", &url);
        let _ = Cookies::new(&"x".repeat(MAX_SERVICE), &url);
        for bad in ["", "a b", "a=b", "a;b", "ä", &"x".repeat(MAX_SERVICE + 1)] {
            assert!(
                std::panic::catch_unwind(|| Cookies::new(bad, &url)).is_err(),
                "{bad}"
            );
        }
    }
}
