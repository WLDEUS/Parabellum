//! The transfer link: `parabellum://receive#v=1&o=<onion>&k=<key>`, `…&u=<https address>&k=<key>`, or neither
//! `o` nor `u` when the encrypted file travels by other means.
//!
//! Any web page can open such a link, so the parser accepts exactly what [`TransferLink::to_secret_url`] writes
//! (parameter order aside) and nothing else.

use std::fmt;
use std::str::FromStr;

use age::secrecy::{ExposeSecret, SecretString};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use sha3::{Digest, Sha3_256};
use url::{Host, Url};

use crate::{Result, TransferError};

const PREFIX: &str = "parabellum://receive";
const VERSION: &str = "1";
/// Longest link accepted or produced, in bytes.
pub const MAX_LINK_LEN: usize = 4096;

/// The secret key of one transfer. `Debug` is masked and there is no `Display`: the only way out is
/// [`TransferKey::to_secret_string`].
#[derive(Clone)]
pub struct TransferKey(age::pq::Identity);

impl TransferKey {
    pub fn generate() -> Self {
        Self(age::pq::Identity::generate())
    }

    /// The `AGE-SECRET-KEY-PQ-1…` text, as the `age` tool reads it.
    pub fn to_secret_string(&self) -> SecretString {
        self.0.to_string()
    }

    pub(crate) fn identity(&self) -> &age::pq::Identity {
        &self.0
    }
}

impl fmt::Debug for TransferKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransferKey(***)")
    }
}

impl FromStr for TransferKey {
    type Err = TransferError;

    fn from_str(text: &str) -> Result<Self> {
        text.parse()
            .map(Self)
            .map_err(|_| TransferError::InvalidKey)
    }
}

/// Where the encrypted file is. The values are checked when a link is parsed AND when it is written; build them
/// with [`Source::onion`] and [`Source::https`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `<56 base32 characters>.onion`, lowercase.
    Onion(String),
    Https(Url),
    /// Handed over by the user (USB key, message…).
    File,
}

impl Source {
    pub fn onion(address: &str) -> Result<Self> {
        check_onion(address).map(Self::Onion)
    }

    pub fn https(address: &str) -> Result<Self> {
        check_https(address).map(Self::Https)
    }
}

#[derive(Debug, Clone)]
pub struct TransferLink {
    pub source: Source,
    pub key: TransferKey,
}

impl TransferLink {
    /// The full link, key included: whoever reads it can open the file.
    pub fn to_secret_url(&self) -> Result<SecretString> {
        let source = match &self.source {
            Source::Onion(address) => format!("&o={}", check_onion(address)?),
            Source::Https(url) => {
                let url = check_https(url.as_str())?;
                format!("&u={}", utf8_percent_encode(url.as_str(), NON_ALPHANUMERIC))
            }
            Source::File => String::new(),
        };
        let key = self.key.to_secret_string();
        let link = format!("{PREFIX}#v={VERSION}{source}&k={}", key.expose_secret());
        if link.len() > MAX_LINK_LEN {
            return Err(TransferError::InvalidLink("adresse trop longue"));
        }
        Ok(SecretString::from(link))
    }
}

impl FromStr for TransferLink {
    type Err = TransferError;

    fn from_str(text: &str) -> Result<Self> {
        let invalid = TransferError::InvalidLink;
        let text = text.trim();
        if text.len() > MAX_LINK_LEN {
            return Err(invalid("lien trop long"));
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid("caractère interdit"));
        }
        let rest = text
            .strip_prefix(PREFIX)
            .ok_or(invalid("ce n'est pas un lien parabellum://receive"))?;
        // Some programs add the "/" of an empty path when they pass a URL on.
        let params = rest
            .strip_prefix('/')
            .unwrap_or(rest)
            .strip_prefix('#')
            .ok_or(invalid("ce n'est pas un lien parabellum://receive"))?;

        let (mut version, mut onion, mut https, mut key) = (None, None, None, None);
        for param in params.split('&') {
            let (name, value) = param
                .split_once('=')
                .ok_or(invalid("paramètre mal formé"))?;
            let slot = match name {
                "v" => &mut version,
                "o" => &mut onion,
                "u" => &mut https,
                "k" => &mut key,
                _ => return Err(invalid("paramètre inconnu")),
            };
            if slot.replace(value).is_some() {
                return Err(invalid("paramètre répété"));
            }
        }

        match version {
            Some(VERSION) => {}
            Some(v) if v.parse::<u32>().is_ok_and(|v| v > 1) => {
                return Err(TransferError::UnsupportedLinkVersion)
            }
            _ => return Err(invalid("version absente ou incorrecte")),
        }
        let source = match (onion, https) {
            (Some(_), Some(_)) => return Err(invalid("deux adresses à la fois")),
            (Some(address), None) => Source::onion(address)?,
            (None, Some(address)) => Source::https(&percent_decode_strict(address)?)?,
            (None, None) => Source::File,
        };
        let key = key
            .ok_or(invalid("clé absente"))?
            .parse()
            .map_err(|_| invalid("clé incorrecte"))?;
        Ok(Self { source, key })
    }
}

/// `percent_decode_str` keeps a broken `%` sequence as is; here it is an error.
fn percent_decode_strict(text: &str) -> Result<String> {
    let invalid = TransferError::InvalidLink("adresse mal encodée");
    let well_formed = text
        .split('%')
        .skip(1)
        .all(|s| s.len() >= 2 && s.bytes().take(2).all(|b| b.is_ascii_hexdigit()));
    if !well_formed {
        return Err(invalid);
    }
    match percent_decode_str(text).decode_utf8() {
        Ok(decoded) => Ok(decoded.into_owned()),
        Err(_) => Err(invalid),
    }
}

/// Checks a v3 onion address (rend-spec-v3 §6: base32(public key | checksum | version)) and lowercases it.
fn check_onion(address: &str) -> Result<String> {
    let invalid = || TransferError::InvalidLink("adresse .onion incorrecte");
    let address = address.to_ascii_lowercase();
    let label = address.strip_suffix(".onion").ok_or_else(invalid)?;
    if label.len() != 56 {
        return Err(invalid());
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(label.to_ascii_uppercase().as_bytes())
        .map_err(|_| invalid())?;
    let (public_key, tail) = bytes.split_at_checked(32).ok_or_else(invalid)?;
    let version = 3u8;
    let checksum = Sha3_256::new()
        .chain_update(b".onion checksum")
        .chain_update(public_key)
        .chain_update([version])
        .finalize();
    if tail != [checksum[0], checksum[1], version] {
        return Err(invalid());
    }
    Ok(address)
}

/// An https address on a public domain name: no credentials, fragment, other port, IP address or local name.
fn check_https(address: &str) -> Result<Url> {
    let invalid = TransferError::InvalidLink;
    // `Url::parse` silently drops tabs and newlines and turns `\` into `/`: refuse them first.
    if address.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
        return Err(invalid("adresse https incorrecte"));
    }
    let url = Url::parse(address).map_err(|_| invalid("adresse https incorrecte"))?;
    if url.scheme() != "https" {
        return Err(invalid("l'adresse doit commencer par https://"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("l'adresse contient un identifiant"));
    }
    if url.fragment().is_some() {
        return Err(invalid("l'adresse contient un fragment (#)"));
    }
    // The default port (443) is reported as `None`.
    if url.port().is_some() {
        return Err(invalid("seul le port 443 est accepté"));
    }
    let Some(Host::Domain(host)) = url.host() else {
        return Err(invalid("l'adresse doit utiliser un nom de domaine"));
    };
    let labels: Vec<&str> = host.split('.').collect();
    let local = [
        "localhost",
        "local",
        "onion",
        "internal",
        "lan",
        "home",
        "arpa",
    ];
    if labels.len() < 2
        || labels.contains(&"")
        || labels.last().is_some_and(|tld| local.contains(tld))
    {
        return Err(invalid("l'adresse doit utiliser un nom de domaine public"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Published addresses: DuckDuckGo and the Tor Project.
    const ONION: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    const ONION_2: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn key_text() -> String {
        TransferKey::generate()
            .to_secret_string()
            .expose_secret()
            .to_owned()
    }

    fn parse(params: &str) -> Result<TransferLink> {
        format!("parabellum://receive#{params}").parse()
    }

    #[test]
    fn round_trip_every_source() {
        let sources = [
            Source::onion(ONION).unwrap(),
            Source::onion(ONION_2).unwrap(),
            Source::https(
                "https://github.com/a/b/releases/download/v1/transfert-0a1b2c3d.age?x=1&y=%20é+z",
            )
            .unwrap(),
            Source::File,
        ];
        for source in sources {
            let link = TransferLink {
                source,
                key: TransferKey::generate(),
            };
            let text = link.to_secret_url().unwrap();
            let text = text.expose_secret();
            assert!(text.starts_with("parabellum://receive#v=1&"));
            let parsed: TransferLink = text.parse().unwrap();
            assert_eq!(parsed.source, link.source);
            assert_eq!(
                parsed.key.to_secret_string().expose_secret(),
                link.key.to_secret_string().expose_secret()
            );
            assert_eq!(parsed.to_secret_url().unwrap().expose_secret(), text);
        }
    }

    #[test]
    fn debug_never_shows_the_key() {
        let link = TransferLink {
            source: Source::File,
            key: TransferKey::generate(),
        };
        let shown = format!("{link:?}");
        assert!(
            shown.contains("***") && !shown.contains("AGE-SECRET"),
            "{shown}"
        );
    }

    #[test]
    fn tolerated_variants() {
        let k = key_text();
        for text in [
            format!("  parabellum://receive#v=1&k={k}\n"),
            format!("parabellum://receive/#v=1&k={k}"),
            format!("parabellum://receive#k={k}&v=1"),
        ] {
            assert_eq!(text.parse::<TransferLink>().unwrap().source, Source::File);
        }
        let upper = parse(&format!("v=1&o={}&k={k}", ONION.to_uppercase())).unwrap();
        assert_eq!(upper.source, Source::Onion(ONION.into()));
    }

    #[test]
    fn hostile_links_are_refused() {
        let k = key_text();
        for text in [
            String::new(),
            format!("parabellum:receive#v=1&k={k}"),
            format!("PARABELLUM://receive#v=1&k={k}"),
            format!("parabellum://receive.evil#v=1&k={k}"),
            format!("parabellum://x@receive#v=1&k={k}"),
            format!("parabellum://receive:1#v=1&k={k}"),
            format!("parabellum://receive//#v=1&k={k}"),
            format!("parabellum://receive/x#v=1&k={k}"),
            format!("parabellum://receive?a=b#v=1&k={k}"),
            format!("parabellum://receive?v=1&k={k}"),
            format!("https://receive#v=1&k={k}"),
        ] {
            assert_eq!(
                text.parse::<TransferLink>().unwrap_err().code(),
                "invalid_link",
                "{text}"
            );
        }
        for params in [
            String::new(),
            format!("k={k}"),
            format!("v=&k={k}"),
            format!("v=01&k={k}x"),
            format!("v=0&k={k}"),
            "v=1".into(),
            "v=1&k=".into(),
            format!("v=1&k={}", k.to_lowercase()),
            format!("v=1&k={}", &k[..k.len() - 1]),
            "v=1&k=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
                .into(),
            format!("v=1&k={k}&k={k}"),
            format!("v=1&v=1&k={k}"),
            format!("v=1&k={k}&"),
            format!("v=1&k={k}&x=1"),
            format!("v=1&K={k}"),
            format!("v=1&k={k} "),
            format!("v=1&k={k}&o"),
            format!("v=1&k={k}&o="),
            format!("v=1&k={k}&u="),
            format!("v=1&o={ONION}&u=https%3A%2F%2Fexample%2Ecom%2F&k={k}"),
            format!("v=1&k={k}&u=https%3A%2F%2Fexample.com%2F%"),
            format!("v=1&k={k}&u=https%3A%2F%2Fexample.com%2F%zz"),
            format!("v=1&k={k}&u=https%3A%2F%2Fexample.com%2F%ff"),
            format!("v=1&k={k}&u=https%3A%2F%2Fexample.com%0A%2F"),
            format!("v=1&k={k}\u{202e}"),
        ] {
            // A trailing space is trimmed: that one alone is valid.
            let result = parse(&params);
            if params.ends_with(' ') {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().code(), "invalid_link", "{params}");
            }
        }
        assert_eq!(
            parse(&format!("v=2&k={k}")).unwrap_err().code(),
            "unsupported_link_version"
        );
    }

    #[test]
    fn length_limit() {
        let k = key_text();
        let base = "https://example.com/";
        let encoded =
            |n: usize| format!("v=1&u=https%3A%2F%2Fexample.com%2F{}&k={k}", "a".repeat(n));
        let room = MAX_LINK_LEN - "parabellum://receive#".len() - encoded(0).len();
        assert!(parse(&encoded(room)).is_ok());
        assert!(parse(&encoded(room + 1)).is_err());
        let link = TransferLink {
            source: Source::https(&format!("{base}{}", "a".repeat(MAX_LINK_LEN))).unwrap(),
            key: TransferKey::generate(),
        };
        assert!(link.to_secret_url().is_err());
    }

    #[test]
    fn onion_addresses() {
        assert!(Source::onion(ONION).is_ok() && Source::onion(ONION_2).is_ok());
        // One wrong character breaks the checksum; also: v2, subdomain, port, no suffix, trailing dot.
        let altered = ONION.replacen("duck", "dudk", 1);
        for bad in [
            altered.as_str(),
            "expyuzz4wqqyqhjn.onion",
            &format!("www.{ONION}"),
            &format!("{ONION}:80"),
            &format!("{ONION}."),
            ONION.trim_end_matches(".onion"),
            ".onion",
            "",
        ] {
            assert!(Source::onion(bad).is_err(), "{bad}");
        }
        // A right checksum over another version number.
        let mut bytes = vec![7u8; 32];
        let sum = Sha3_256::new()
            .chain_update(b".onion checksum")
            .chain_update(&bytes)
            .chain_update([4u8])
            .finalize();
        bytes.extend([sum[0], sum[1], 4]);
        let v4 = format!("{}.onion", data_encoding::BASE32_NOPAD.encode(&bytes));
        assert!(Source::onion(&v4).is_err());
    }

    #[test]
    fn https_addresses() {
        for good in [
            "https://example.com",
            "https://example.com:443/x.age",
            "https://exämple.com/é",
            "https://objects.githubusercontent.com/a?b=c",
        ] {
            assert!(Source::https(good).is_ok(), "{good}");
        }
        for bad in [
            "http://example.com/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "https://",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://example.com/#x",
            "https://example.com/#",
            "https://example.com:8443/",
            "https://127.0.0.1/",
            "https://0x7f.1/",
            "https://2130706433/",
            "https://[::1]/",
            "https://localhost/",
            "https://LOCALHOST/",
            "https://localhost./",
            "https://a.localhost/",
            "https://printer.local/",
            "https://printer.local./",
            "https://intranet/",
            "https://router.lan/",
            &format!("https://{ONION}/"),
            "https:\\\\example.com\\",
            "https://exam\tple.com/",
            " https://example.com/",
        ] {
            assert!(Source::https(bad).is_err(), "{bad}");
        }
        // A `Source` built by hand is still checked when the link is written.
        let link = TransferLink {
            source: Source::Https(Url::parse("http://127.0.0.1/").unwrap()),
            key: TransferKey::generate(),
        };
        assert!(link.to_secret_url().is_err());
    }
}
