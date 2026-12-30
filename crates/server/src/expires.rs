//! `mod_expires` subset: `ExpiresActive`, `ExpiresDefault` and
//! `ExpiresByType`, with Apache's `access plus N units` / `M<seconds>` forms.

use crate::config::Scope;
use crate::http::Response;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpiryDuration {
    seconds: i64,
    modification: bool,
}

const MAX_EXPIRY_SECONDS: i64 = 100 * 365 * 86_400;

fn bounded_duration(seconds: i64, modification: bool) -> Option<ExpiryDuration> {
    (0..=MAX_EXPIRY_SECONDS)
        .contains(&seconds)
        .then_some(ExpiryDuration {
            seconds,
            modification,
        })
}

fn duration(spec: &str) -> Option<ExpiryDuration> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix('M') {
        if let Ok(seconds) = rest.trim().parse() {
            return bounded_duration(seconds, true);
        }
    }
    if let Some(rest) = spec.strip_prefix('A') {
        if let Ok(seconds) = rest.trim().parse() {
            return bounded_duration(seconds, false);
        }
    }
    let words: Vec<&str> = spec.split_whitespace().collect();
    let mut i = 0;
    let mut base_mod = false;
    if words
        .get(i)
        .map(|w| w.eq_ignore_ascii_case("access") || w.eq_ignore_ascii_case("now"))
        == Some(true)
    {
        i += 1;
    } else if words.get(i).map(|w| w.eq_ignore_ascii_case("modification")) == Some(true) {
        base_mod = true;
        i += 1;
    } else {
        return None;
    }
    if words.get(i).map(|w| w.eq_ignore_ascii_case("plus")) == Some(true) {
        i += 1;
    }
    let n: i64 = words.get(i)?.parse().ok()?;
    let unit = words.get(i + 1)?.to_ascii_lowercase();
    if i + 2 != words.len() {
        return None;
    }
    let seconds = match unit.trim_end_matches('s') {
        "second" => 1,
        "minute" => 60,
        "hour" => 3600,
        "day" => 86_400,
        "week" => 7 * 86_400,
        "month" => 30 * 86_400,
        "year" => 365 * 86_400,
        _ => return None,
    };
    let n = n.checked_mul(seconds)?;
    bounded_duration(n, base_mod)
}

/// Configuration-time grammar check shared by main configuration and
/// access-file compilers. Invalid expiry syntax must not be accepted and then
/// silently omitted when a response is generated.
pub(crate) fn valid_spec(spec: &str) -> bool {
    duration(spec).is_some()
}

fn header<'a>(resp: &'a Response, name: &str) -> Option<&'a [u8]> {
    resp.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

fn set(resp: &mut Response, name: &'static str, value: Vec<u8>) {
    resp.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    resp.headers.push((std::borrow::Cow::Borrowed(name), value));
}

pub fn apply(scope: &Scope, resp: &mut Response) {
    if scope.header_policy.expires_active != Some(true) {
        return;
    }
    if scope.header_policy.nginx_status_semantics {
        if !scope.header_policy.ordinary_response_status(resp.status) {
            return;
        }
    } else if resp.status == 204 || resp.status == 205 || (100..200).contains(&resp.status) {
        return;
    }
    let media = header(resp, "content-type").map(|v| {
        String::from_utf8_lossy(v)
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    });
    let spec = media
        .as_deref()
        .and_then(|m| {
            scope
                .header_policy
                .expires_by_type
                .iter()
                .find(|(t, _)| t == m || t == "*")
                .map(|(_, s)| s.as_str())
        })
        .or(scope.header_policy.expires_default.as_deref());
    let Some(spec) = spec else { return };
    let Some(duration) = duration(spec) else {
        return;
    };
    let Ok(cache_control) = crate::http::response_cache_control(resp) else {
        // A malformed backend cache policy is not permission for a filter to
        // replace it with a locally cacheable one.
        return;
    };
    if cache_control
        .iter()
        .any(|directive| directive.name == "no-store")
    {
        return;
    }
    let base = if duration.modification {
        header(resp, "last-modified")
            .and_then(crate::util::parse_http_date)
            .unwrap_or_else(crate::util::unix_now)
    } else {
        crate::util::unix_now()
    };
    let expires = base.saturating_add(duration.seconds);
    set(
        resp,
        "Expires",
        crate::util::http_date(expires).into_bytes(),
    );
    let max_age = duration.seconds;
    if !cache_control
        .iter()
        .any(|directive| directive.name == "max-age")
    {
        // Multiple Cache-Control field lines are one list. Append our own
        // directive instead of replacing the backend's other lines and
        // potentially erasing private/no-cache/no-transform metadata.
        resp.headers.push((
            std::borrow::Cow::Borrowed("Cache-Control"),
            format!("max-age={max_age}").into_bytes(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Scope;
    use crate::http::{Body, Response};
    use crate::util::http_date_now;

    #[test]
    fn parses_apache_duration_forms() {
        assert_eq!(
            duration("access plus 1 day"),
            bounded_duration(86_400, false)
        );
        assert_eq!(
            duration("Access plus 1 day"),
            bounded_duration(86_400, false)
        );
        assert_eq!(duration("A3600"), bounded_duration(3600, false));
        assert_eq!(duration("M60"), bounded_duration(60, true));
        assert!(duration("bogus").is_none());
        assert_eq!(
            duration("modification plus 2 weeks"),
            bounded_duration(1_209_600, true)
        );
        assert_eq!(duration("now 1 month"), bounded_duration(2_592_000, false));
        assert_eq!(
            duration("access 1 year"),
            bounded_duration(31_536_000, false)
        );
        assert!(duration("A-1").is_none());
        assert!(duration("M4611686018427387904").is_none());
        assert!(duration("access 1 fortnight").is_none());
        assert!(duration("access nope seconds").is_none());
        assert!(duration("access plus 1 hour garbage").is_none());
        assert!(duration("access 9223372036854775807 years").is_none());
    }

    #[test]
    fn applies_type_and_default_rules() {
        let mut scope = Scope::default();
        scope.header_policy.expires_active = Some(true);
        scope.header_policy.expires_default = Some("access plus 1 hour".into());
        scope
            .header_policy
            .expires_by_type
            .push(("text/html".into(), "access plus 1 day".into()));
        let mut r = Response::new(200);
        r.headers.push((
            std::borrow::Cow::Borrowed("Content-Type"),
            b"text/html".to_vec(),
        ));
        r.body = Body::Bytes(b"x".to_vec());
        apply(&scope, &mut r);
        assert!(r.headers.iter().any(|(n, _)| n == "Expires"));
        let cc = r
            .headers
            .iter()
            .find(|(n, _)| n == "Cache-Control")
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap();
        assert!(cc.contains("max-age=86400"));
        let _ = http_date_now();
    }

    #[test]
    fn compact_modification_duration_uses_last_modified_time() {
        let modified = crate::util::unix_now() - 86_400;
        let mut response = Response::new(200);
        response.headers.push((
            std::borrow::Cow::Borrowed("Last-Modified"),
            crate::util::http_date(modified).into_bytes(),
        ));
        apply(&active_scope(Some("M3600")), &mut response);
        let expires = header(&response, "expires").and_then(crate::util::parse_http_date);
        assert_eq!(expires, Some(modified + 3600));
    }

    fn active_scope(spec: Option<&str>) -> Scope {
        let mut scope = Scope::default();
        scope.header_policy.expires_active = Some(true);
        scope.header_policy.expires_default = spec.map(str::to_string);
        scope
    }

    #[test]
    fn apply_covers_inactive_status_invalid_and_cache_control_edges() {
        let mut response = Response::new(200);
        apply(&Scope::default(), &mut response);
        assert!(header(&response, "Expires").is_none());

        for status in [101, 204, 205] {
            let mut response = Response::new(status);
            apply(&active_scope(Some("A60")), &mut response);
            assert!(header(&response, "Expires").is_none());
        }

        let mut response = Response::new(200);
        apply(&active_scope(None), &mut response);
        assert!(header(&response, "Expires").is_none());
        apply(&active_scope(Some("invalid")), &mut response);
        assert!(header(&response, "Expires").is_none());

        let mut response = Response::new(200);
        response.headers.push((
            std::borrow::Cow::Borrowed("Last-Modified"),
            http_date_now().into_bytes(),
        ));
        response.headers.push((
            std::borrow::Cow::Borrowed("Cache-Control"),
            b"public".to_vec(),
        ));
        apply(
            &active_scope(Some("modification plus 1 second")),
            &mut response,
        );
        assert!(response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("cache-control") && value == b"max-age=1"
        }));

        let mut response = Response::new(200);
        response.headers.push((
            std::borrow::Cow::Borrowed("Cache-Control"),
            b"private, no-store".to_vec(),
        ));
        apply(&active_scope(Some("A60")), &mut response);
        assert_eq!(
            header(&response, "Cache-Control"),
            Some(&b"private, no-store"[..])
        );
        assert!(header(&response, "Expires").is_none());

        let mut split = Response::new(200);
        split.headers.extend([
            (
                std::borrow::Cow::Borrowed("Cache-Control"),
                b"public".to_vec(),
            ),
            (
                std::borrow::Cow::Borrowed("Cache-Control"),
                b"private, no-transform".to_vec(),
            ),
        ]);
        apply(&active_scope(Some("A60")), &mut split);
        assert_eq!(
            split
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
                .count(),
            3
        );
        assert!(split
            .headers
            .iter()
            .any(|(_, value)| value == b"private, no-transform"));

        let mut malformed = Response::new(200);
        malformed.headers.push((
            std::borrow::Cow::Borrowed("Cache-Control"),
            b"public, extension=\"unterminated".to_vec(),
        ));
        apply(&active_scope(Some("A60")), &mut malformed);
        assert!(header(&malformed, "Expires").is_none());
        assert_eq!(
            malformed
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
                .count(),
            1
        );

        let mut response = Response::new(200);
        response.headers.push((
            std::borrow::Cow::Borrowed("Cache-Control"),
            b"max-age=7".to_vec(),
        ));
        apply(&active_scope(Some("A60")), &mut response);
        assert_eq!(header(&response, "Cache-Control"), Some(&b"max-age=7"[..]));
    }
}
