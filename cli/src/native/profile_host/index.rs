//! The export's index: one entry per origin a unit holds cookies or
//! IndexedDB for, derived from the unit itself (contract
//! `browser-profile-custody.md`, "The answer carries the index"). It names
//! origins and times only, never a cookie's name or value.

use super::{sqlite, unit};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Entry {
    pub origin: String,
    /// The latest last access of the origin's cookies, if any is known.
    pub last_accessed_at: Option<String>,
    /// The latest expiry of the origin's lasting cookies; none for
    /// session-only cookies and for storage alone.
    pub expires_at: Option<String>,
}

const COOKIES: &str = "profile/Default/Cookies";
const INDEXED_DB: &str = "profile/Default/IndexedDB/";
const QUERY: &str = "SELECT host_key, is_secure, source_scheme, last_access_utc, \
                     expires_utc, has_expires, is_persistent FROM cookies";

/// The index of `archive`, reading its cookie database through a private
/// copy in `scratch` that is removed before this returns.
pub(crate) fn entries(archive: &mut File, scratch: &Path) -> Result<Vec<Entry>, String> {
    let copy = scratch.join(format!("cookies-{}", uuid::Uuid::new_v4().simple()));
    let mut origins: BTreeMap<String, Times> = BTreeMap::new();
    let mut copied = false;
    let listed = unit::for_each(archive, |path, content| {
        if let Some(origin) = path
            .strip_prefix(INDEXED_DB)
            .and_then(|directory| directory.strip_suffix('/'))
            .and_then(indexeddb_origin)
        {
            origins.entry(origin).or_default();
        }
        if let (COOKIES, Some(content)) = (path, content) {
            io::copy(content, &mut unit::private_file(&copy)?)?;
            copied = true;
        }
        Ok(())
    });
    let rows = match (&listed, copied) {
        (Ok(()), true) => sqlite::rows(&copy, QUERY).map_err(str::to_owned),
        (Ok(()), false) => Ok(Vec::new()),
        (Err(_), _) => Err("the unit could not be read for its index".to_owned()),
    };
    let _ = std::fs::remove_file(&copy);
    for row in rows? {
        if let Some((origin, times)) = cookie(&row) {
            origins.entry(origin).or_default().merge(times);
        }
    }
    Ok(origins
        .into_iter()
        .map(|(origin, times)| Entry {
            origin,
            last_accessed_at: iso(times.last_access),
            expires_at: times.expires.and_then(iso),
        })
        .collect())
}

#[derive(Default)]
struct Times {
    last_access: i64,
    expires: Option<i64>,
}

impl Times {
    fn merge(&mut self, other: Times) {
        self.last_access = self.last_access.max(other.last_access);
        self.expires = self.expires.max(other.expires);
    }
}

/// A cookie row's origin (its domain under the scheme it is sent on) and
/// times. A row whose domain is not a plain host is left out.
fn cookie(row: &[sqlite::Column]) -> Option<(String, Times)> {
    use sqlite::Column::{Integer, Text};
    let [Text(host), Integer(secure), Integer(source_scheme), Integer(last_access), Integer(expires), Integer(has_expires), Integer(persistent)] =
        row
    else {
        return None;
    };
    let host = host.trim_start_matches('.').to_ascii_lowercase();
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:[]".contains(&byte));
    if !plain {
        return None;
    }
    // Chrome's source scheme 2 is secure.
    let scheme = if *secure == 1 || *source_scheme == 2 {
        "https"
    } else {
        "http"
    };
    Some((
        format!("{scheme}://{host}"),
        Times {
            last_access: *last_access,
            expires: (*has_expires == 1 && *persistent == 1).then_some(*expires),
        },
    ))
}

/// The origin an IndexedDB directory such as `https_a.test_0.indexeddb.leveldb`
/// belongs to (`<scheme>_<host>_<port>`, port 0 the scheme's default).
fn indexeddb_origin(directory: &str) -> Option<String> {
    let identifier = directory
        .strip_suffix(".indexeddb.leveldb")
        .or_else(|| directory.strip_suffix(".indexeddb.blob"))?;
    let (scheme, rest) = identifier.split_once('_')?;
    let (host, port) = rest.rsplit_once('_')?;
    let port: u16 = port.parse().ok()?;
    let web = matches!(scheme, "http" | "https");
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
    (web && plain).then(|| match port {
        0 => format!("{scheme}://{host}"),
        port => format!("{scheme}://{host}:{port}"),
    })
}

/// Chrome's time (microseconds since 1601) as ISO 8601; none for zero.
fn iso(chrome_micros: i64) -> Option<String> {
    const UNIX_FROM_WINDOWS_EPOCH: i64 = 11_644_473_600_000_000;
    if chrome_micros <= 0 {
        return None;
    }
    chrono::DateTime::from_timestamp_micros(chrome_micros - UNIX_FROM_WINDOWS_EPOCH)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlite::Column::{Integer, Text};

    #[test]
    fn a_cookie_is_listed_under_the_scheme_it_is_sent_on_without_its_name_or_value() {
        let row = |host: &str, secure, scheme, persistent| {
            vec![
                Text(host.into()),
                Integer(secure),
                Integer(scheme),
                Integer(13_400_000_000_000_000),
                Integer(13_500_000_000_000_000),
                Integer(persistent),
                Integer(persistent),
            ]
        };
        let (origin, times) = cookie(&row(".A.test", 1, 0, 1)).unwrap();
        assert_eq!(origin, "https://a.test");
        assert_eq!(
            iso(times.last_access).as_deref(),
            Some("2025-08-18T14:13:20.000Z")
        );
        assert!(times.expires.is_some());
        assert_eq!(cookie(&row("b.test", 0, 2, 0)).unwrap().0, "https://b.test");
        let (origin, session) = cookie(&row("c.test", 0, 1, 0)).unwrap();
        assert_eq!((origin.as_str(), session.expires), ("http://c.test", None));
        assert!(cookie(&row("a b", 1, 0, 1)).is_none());
        assert!(cookie(&[Text("a.test".into())]).is_none());
    }

    #[test]
    fn an_indexeddb_directory_names_its_origin() {
        assert_eq!(
            indexeddb_origin("https_a.test_0.indexeddb.leveldb").as_deref(),
            Some("https://a.test")
        );
        assert_eq!(
            indexeddb_origin("http_localhost_4501.indexeddb.blob").as_deref(),
            Some("http://localhost:4501")
        );
        for other in [
            "chrome-extension_abc_0.indexeddb.leveldb",
            "https_a.test_0.leveldb",
            "https__0.indexeddb.leveldb",
            "https_a.test_x.indexeddb.leveldb",
        ] {
            assert_eq!(indexeddb_origin(other), None, "{other}");
        }
    }
}
