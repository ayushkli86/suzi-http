//! Redirect policy helpers for requests that carry credentials or captured values.

use reqwest::blocking::Response;
use url::{Host, Url};

pub(super) fn same_origin(left: &Url, right: &Url) -> bool {
    left.origin() == right.origin()
}

/// Return a safe origin label for a cross-origin redirect response. Never include its path,
/// query, fragment, or userinfo: any of those may contain credentials.
pub(super) fn blocked_redirect_origin(response: &Response) -> Option<String> {
    if !response.status().is_redirection() {
        return None;
    }
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)?
        .to_str()
        .ok()?;
    let target = response.url().join(location).ok()?;
    if same_origin(response.url(), &target) {
        return None;
    }
    Some(origin_label(&target))
}

fn origin_label(url: &Url) -> String {
    let host = match url.host() {
        Some(Host::Domain(host)) => host.to_string(),
        Some(Host::Ipv4(host)) => host.to_string(),
        Some(Host::Ipv6(host)) => format!("[{host}]"),
        None => "unknown host".to_string(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    format!("{}://{authority}", url.scheme())
}

pub(super) fn blocked_redirect_message(origin: &str) -> String {
    format!(
        "blocked redirect to `{origin}` because this request carries sensitive values or transport credentials (such as session cookies or a client certificate identity); review the request's secrets, captures, session, and client-certificate settings, or send it directly to the trusted origin"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_comparison_includes_scheme_host_and_port() {
        let base = Url::parse("https://api.example.test:8443/path?token=hidden").unwrap();
        assert!(same_origin(
            &base,
            &Url::parse("https://api.example.test:8443/next").unwrap()
        ));
        for other in [
            "http://api.example.test:8443/next",
            "https://other.example.test:8443/next",
            "https://api.example.test:9443/next",
        ] {
            assert!(!same_origin(&base, &Url::parse(other).unwrap()), "{other}");
        }
    }

    #[test]
    fn blocked_redirect_message_explains_transport_credentials() {
        let message = blocked_redirect_message("https://attacker.example:9443");
        assert!(message.contains("sensitive values or transport credentials"));
        assert!(message.contains("session cookies"));
        assert!(message.contains("client certificate identity"));
    }

    #[test]
    fn origin_label_never_contains_redirect_path_or_query() {
        let url =
            Url::parse("https://user:pass@attacker.example:9443/collect?token=hidden#fragment")
                .unwrap();
        assert_eq!(origin_label(&url), "https://attacker.example:9443");
    }
}
