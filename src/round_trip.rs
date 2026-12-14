//! A try at signing in, carried from `start` to `finish` in a cookie: the
//! state that ties the provider's answer to this browser, the nonce that ties
//! the ID token to this try, PKCE's verifier, and where to go after.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The try's cookie. `__Host-` keeps it to the app's own host, over https
/// only, so another site under the same domain can't set one.
const COOKIE_SECURE: &str = "__Host-sign-in";
/// Its name for an app served over plain http, which can't use `__Host-`.
const COOKIE_PLAIN: &str = "sign-in";

/// How long a try lasts, in seconds.
const LIFETIME: u32 = 10 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Try {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub then: String,
}

impl Try {
    pub fn new(then: &str) -> Self {
        Self {
            state: random(),
            nonce: random(),
            verifier: random(),
            then: then.to_owned(),
        }
    }

    /// PKCE's S256 challenge for the verifier (RFC 7636, 4.2).
    pub fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()))
    }

    /// A `Set-Cookie` value carrying the try.
    pub fn cookie(&self, secure: bool) -> String {
        let json = serde_json::to_vec(self).expect("a try serializes");
        cookie(secure, &URL_SAFE_NO_PAD.encode(json), LIFETIME)
    }

    /// A `Set-Cookie` value that clears it.
    pub fn clear(secure: bool) -> String {
        cookie(secure, "", 0)
    }

    /// The try whose state is `state`, among the request's cookies.
    pub fn from_cookies(headers: &http::HeaderMap, secure: bool, state: &str) -> Option<Self> {
        let name = if secure { COOKIE_SECURE } else { COOKIE_PLAIN };
        headers
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(key, _)| *key == name)
            .filter_map(|(_, value)| URL_SAFE_NO_PAD.decode(value).ok())
            .filter_map(|json| serde_json::from_slice::<Self>(&json).ok())
            .find(|tried| {
                tried.state == state && local_path(&tried.then).as_ref() == Some(&tried.then)
            })
    }
}

fn cookie(secure: bool, value: &str, max_age: u32) -> String {
    let (name, secure) = if secure {
        (COOKIE_SECURE, "; Secure")
    } else {
        (COOKIE_PLAIN, "")
    };
    // Lax, as the provider's redirect back is a top-level GET from its site.
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

/// 32 random bytes, base64url: a state, a nonce or a verifier.
fn random() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the system's random numbers");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `path` ready to go on to after signing in, if it's a path on the app's own
/// site: it starts with one slash, not two or a backslash (which browsers read
/// as a slash), and holds no control characters (browsers drop tabs and line
/// breaks from addresses, so `/\t/elsewhere` leads elsewhere). Spaces and
/// anything not ASCII come back percent-encoded, so it fits in a `Location`
/// header. A query is fine.
pub fn local_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix('/')?;
    if rest.starts_with(['/', '\\']) || path.chars().any(char::is_control) {
        return None;
    }
    let mut ready = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_ascii_graphic() {
            ready.push(c);
        } else {
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                ready.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    Some(ready)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_challenge_is_rfc_7636s() {
        // Appendix B.
        let tried = Try {
            verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
            ..Try::new("/")
        };
        assert_eq!(
            tried.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn tries_are_random() {
        let (a, b) = (Try::new("/"), Try::new("/"));
        assert_ne!(a.state, b.state);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.verifier, b.verifier);
        assert_ne!(a.state, a.nonce);
        // 32 bytes, unpadded.
        assert_eq!(a.verifier.len(), 43);
    }

    fn headers(cookies: &[&str]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for cookie in cookies {
            headers.append(http::header::COOKIE, cookie.parse().unwrap());
        }
        headers
    }

    /// The `name=value` part of a `Set-Cookie` value.
    fn sent(set_cookie: &str) -> &str {
        set_cookie.split(';').next().unwrap()
    }

    #[test]
    fn a_try_comes_back_from_its_cookie() {
        let tried = Try::new("/games?sort=new");
        let set = tried.cookie(true);
        assert!(set.starts_with("__Host-sign-in="), "{set}");
        for part in [
            "Path=/",
            "Max-Age=600",
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
        ] {
            assert!(set.contains(part), "{set} lacks {part}");
        }
        let back = |cookies: &[&str], secure, state: &str| {
            Try::from_cookies(&headers(cookies), secure, state)
        };
        let ours = sent(&set);
        assert_eq!(back(&[ours], true, &tried.state), Some(tried.clone()));
        // Among others, in one header or several (HTTP/2 splits them).
        let among = format!("a=1; {ours}; b=2");
        assert_eq!(back(&[&among], true, &tried.state), Some(tried.clone()));
        assert_eq!(
            back(&["a=1", ours], true, &tried.state),
            Some(tried.clone())
        );
        // Another try's state, no cookie, or the plain name on a secure app.
        assert_eq!(back(&[ours], true, &Try::new("/").state), None);
        assert_eq!(back(&["a=1"], true, &tried.state), None);
        let plain = tried.cookie(false);
        assert!(
            plain.starts_with("sign-in=") && !plain.contains("Secure"),
            "{plain}"
        );
        assert_eq!(back(&[sent(&plain)], true, &tried.state), None);
        assert_eq!(
            back(&[sent(&plain)], false, &tried.state),
            Some(tried.clone())
        );
        // Garbage under the name is passed over.
        let garbage = "__Host-sign-in=not-base64!";
        assert_eq!(back(&[garbage, ours], true, &tried.state), Some(tried));
    }

    #[test]
    fn a_cookie_leading_elsewhere_is_no_try() {
        let mut tried = Try::new("/");
        tried.then = "//elsewhere.example".into();
        let headers = headers(&[sent(&tried.cookie(true))]);
        assert_eq!(Try::from_cookies(&headers, true, &tried.state), None);
    }

    #[test]
    fn clearing() {
        let clear = Try::clear(true);
        assert!(clear.starts_with("__Host-sign-in=;"), "{clear}");
        assert!(clear.contains("Max-Age=0"), "{clear}");
    }

    #[test]
    fn only_the_apps_own_paths() {
        for own in ["/", "/games", "/a/b.c?x=1&y=%2F", "/t/answer#here", "/a\\b"] {
            assert_eq!(local_path(own).as_deref(), Some(own));
        }
        // Spaces and letters past ASCII are encoded, as a browser would.
        for (given, ready) in [
            (
                "/search?q=Pokémon Legends",
                "/search?q=Pok%C3%A9mon%20Legends",
            ),
            ("/\u{a0}/x", "/%C2%A0/x"),
        ] {
            assert_eq!(local_path(given).as_deref(), Some(ready));
        }
        for other in [
            "",
            "games",
            "//elsewhere.example",
            "/\\elsewhere.example",
            "https://elsewhere.example/",
            "/\t/elsewhere.example",
            "/a\r\nSet-Cookie: x=1",
            "/\u{85}",
        ] {
            assert_eq!(local_path(other), None, "{other:?}");
        }
    }
}
