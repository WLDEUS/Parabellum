//! Parsing of one raw message (RFC 5322 / MIME) into the few fields the agent needs. Everything here is
//! untrusted input written by a third party: lengths are bounded and control characters dropped.

use mail_parser::MessageParser;
use sha2::{Digest, Sha256};

/// Characters of the text body kept for classification.
pub const MAX_BODY_CHARS: usize = 6000;

/// The fields of one answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedMail {
    pub uid: u32,
    pub message_id: Option<String>,
    /// `In-Reply-To` + `References` ids.
    pub refs: Vec<String>,
    /// Lowercase sender address.
    pub from: String,
    pub from_domain: String,
    pub subject: String,
    pub date: Option<i64>,
    /// Plain text (HTML converted by the parser), truncated to [`MAX_BODY_CHARS`].
    pub body: String,
    /// `Auto-Submitted: auto-replied`, `X-Autoreply`, out-of-office subjects.
    pub auto_reply: bool,
    /// Delivery status notification (`multipart/report; report-type=delivery-status`, mailer-daemon).
    pub bounce: bool,
    /// The sender is not authenticated: the mail provider's Authentication-Results at the top of the
    /// message (the topmost header only, except for iCloud) show `dmarc=fail`, or neither `dmarc=pass` for the From domain's site nor a passing DKIM
    /// signature of that site, or the topmost such header is not the provider's (or there is none). A
    /// `dkim=pass` for some other domain proves nothing (audit NET-1, PRIV-2).
    pub auth_failed: bool,
    /// The topmost Authentication-Results is not the mail provider's (missing, or another `authserv-id`).
    pub unverified: bool,
    /// `To` or `Cc` carries one of your addresses (not `Delivered-To`: your provider adds it to anything it
    /// delivers, a replayed message included).
    pub addressed: bool,
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect()
}

fn one_line(s: &str, max: usize) -> String {
    clean(s, max * 2)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
}

fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@')
        .map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

const AUTO_REPLY_SUBJECTS: &[&str] = &[
    "out of office",
    "out-of-office",
    "automatic reply",
    "auto reply",
    "autoreply",
    "réponse automatique",
    "reponse automatique",
    "absence",
    "abwesenheit",
    "automatische antwort",
];

/// Which `authserv-id`s are the mail provider's, told from the IMAP host.
enum Provider {
    /// Providers whose `authserv-id` is not on the IMAP host's site: exact values only.
    Ids(&'static [&'static str]),
    /// Any host of this registrable domain.
    Site(String),
    /// `mail_agent.authserv_id`.
    Exact(String),
}

impl Provider {
    /// The configured `authserv_id` alone when set; else told from the IMAP host, `None` (nothing is
    /// authenticated) for an empty host, an IP address or a single-label name.
    fn of(imap_host: &str, authserv_id: Option<&str>) -> Option<Self> {
        if let Some(id) = authserv_id {
            let id = id.trim().trim_end_matches('.').to_ascii_lowercase();
            return (!id.is_empty()).then_some(Self::Exact(id));
        }
        let host = imap_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
            return None;
        }
        Some(match super::classify::base_domain(&host).as_str() {
            "gmail.com" | "googlemail.com" => Self::Ids(&["mx.google.com"]),
            "me.com" | "mac.com" | "icloud.com" => Self::Ids(&[
                "dmarc.icloud.com",
                "dkim-verifier.icloud.com",
                "spf.icloud.com",
                "arc.icloud.com",
                "bimi.icloud.com",
            ]),
            "zoho.com" | "zoho.eu" => Self::Ids(&["mx.zohomail.com", "mx.zohomail.eu"]),
            "aol.com" => Self::Site("mail.yahoo.com".into()),
            "fastmail.com" | "fastmail.fm" => Self::Site("messagingengine.com".into()),
            site => Self::Site(site.into()),
        })
    }

    /// iCloud splits its verdict over several headers. Elsewhere the topmost header is the whole verdict:
    /// one just below with the same `authserv-id` may be the sender's.
    fn headers(&self) -> usize {
        match self {
            Self::Ids(ids) if ids.contains(&"dmarc.icloud.com") => ids.len(),
            _ => 1,
        }
    }

    fn owns(&self, authserv_id: &str) -> bool {
        match self {
            Self::Ids(ids) => ids.contains(&authserv_id),
            Self::Site(site) => super::classify::same_site(authserv_id, site),
            Self::Exact(id) => authserv_id == id,
        }
    }
}

/// [`parse_for`] with the mailbox of the test fixtures (`mx.example.fr`).
#[cfg(test)]
pub fn parse(uid: u32, raw: &[u8]) -> Option<ParsedMail> {
    parse_for(uid, raw, "imap.example.fr", None, &[])
}

/// Parse a raw message fetched from `imap_host`; `own` are your addresses. `None` when it is not a message
/// at all.
pub fn parse_for(
    uid: u32,
    raw: &[u8],
    imap_host: &str,
    authserv_id_override: Option<&str>,
    own: &[&str],
) -> Option<ParsedMail> {
    let m = MessageParser::default().parse(raw)?;
    let from = m
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(|a| a.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut refs: Vec<String> = Vec::new();
    for v in [m.in_reply_to(), m.references()] {
        if let Some(list) = v.as_text_list() {
            for r in list.iter().take(50) {
                refs.push(one_line(r, 300));
            }
        }
    }
    let subject = one_line(m.subject().unwrap_or(""), 300);
    let mut body: String = m
        .body_text(0)
        .map(|b| clean(&b, MAX_BODY_CHARS))
        .unwrap_or_default();
    if body.trim().is_empty() {
        body = m
            .body_html(0)
            .map(|b| clean(&strip_tags(&b), MAX_BODY_CHARS))
            .unwrap_or_default();
    }
    let header = |name: &str| m.header_raw(name).map(|v| v.trim().to_ascii_lowercase());
    let auto_submitted = header("Auto-Submitted").unwrap_or_default();
    let lower_subject = subject.to_lowercase();
    let auto_reply = auto_submitted.starts_with("auto-replied")
        || header("X-Autoreply").is_some_and(|v| v.starts_with("yes"))
        || header("X-Autorespond").is_some()
        || AUTO_REPLY_SUBJECTS
            .iter()
            .any(|s| lower_subject.starts_with(s));
    let report = m
        .header("Content-Type")
        .and_then(|h| h.as_content_type())
        .is_some_and(|ct| {
            ct.ctype().eq_ignore_ascii_case("multipart")
                && ct
                    .subtype()
                    .is_some_and(|s| s.eq_ignore_ascii_case("report"))
                && ct
                    .attribute("report-type")
                    .is_some_and(|r| r.eq_ignore_ascii_case("delivery-status"))
        });
    let local = from.split('@').next().unwrap_or("");
    let daemon_sender = matches!(local, "mailer-daemon" | "postmaster");
    let bounce = report
        || (daemon_sender
            && [
                "undeliver",
                "delivery status",
                "delivery failure",
                "failure notice",
                "non remis",
                "échec de la remise",
                "returned mail",
            ]
            .iter()
            .any(|w| lower_subject.contains(w)));
    // Only the provider's Authentication-Results at the top count: a header further down may be the
    // sender's. A repeated `authserv-id` ends the block. (`header_raw` returns the last occurrence: walk the
    // headers in order instead.)
    let verdicts: Vec<String> = Provider::of(imap_host, authserv_id_override)
        .map(|p| {
            let is_result = |name: &str| name.eq_ignore_ascii_case("Authentication-Results");
            let mut seen = Vec::new();
            m.headers_raw()
                .skip_while(|(name, _)| !is_result(name))
                .map_while(|(name, v)| {
                    let v = v.trim().to_ascii_lowercase();
                    let id = authserv_id(&segments(&v));
                    if !is_result(name) || !p.owns(&id) || seen.contains(&id) {
                        return None;
                    }
                    seen.push(id);
                    Some(v)
                })
                .take(p.headers())
                .collect()
        })
        .unwrap_or_default();
    let auth_failed = !authenticated_block(&verdicts, &domain_of(&from));
    // `to` / `cc` read the last such header, the one a DKIM signature covers.
    let addressed = [m.to(), m.cc()]
        .into_iter()
        .flatten()
        .flat_map(|a| a.iter())
        .filter_map(|a| a.address())
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .any(|a| own.iter().any(|o| o.trim().eq_ignore_ascii_case(a)));
    // Without a Message-ID, the headers identify the message (read twice, it is applied once).
    let message_id = m
        .message_id()
        .map(|i| one_line(i, 300))
        .filter(|i| !i.is_empty())
        .or_else(|| {
            let end = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or(raw.len());
            Some(format!(
                "sha256:{}",
                hex::encode(Sha256::digest(&raw[..end]))
            ))
        });
    Some(ParsedMail {
        uid,
        message_id,
        refs,
        from_domain: domain_of(&from),
        from,
        subject,
        date: m.date().map(|d| d.to_timestamp()),
        body,
        auto_reply,
        bounce,
        auth_failed,
        unverified: verdicts.is_empty(),
        addressed,
    })
}

/// Tokens of an Authentication-Results value, one list per `;`-separated part (RFC 8601 / 5322). Comments
/// (nested, with quoted-pairs) are dropped; a quoted string stays inside its token, quotes included, so
/// nothing it contains is read as a separator, a method or a property.
fn segments(value: &str) -> Vec<Vec<String>> {
    let mut parts: Vec<Vec<String>> = vec![Vec::new()];
    let mut word = String::new();
    let (mut depth, mut quoted) = (0u32, false);
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if quoted {
            word.push(c);
            match c {
                '\\' => word.extend(chars.next()),
                '"' => quoted = false,
                _ => {}
            }
        } else if depth > 0 {
            match c {
                '\\' => {
                    chars.next();
                }
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
        } else if c == '"' {
            quoted = true;
            word.push(c);
        } else if c == '(' || c == ';' || c.is_whitespace() {
            if !word.is_empty() {
                if let Some(p) = parts.last_mut() {
                    p.push(std::mem::take(&mut word));
                }
            }
            if c == '(' {
                depth = 1;
            } else if c == ';' {
                parts.push(Vec::new());
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        if let Some(p) = parts.last_mut() {
            p.push(word);
        }
    }
    parts
}

/// First word before the first `;`. A value that starts with a result has no `authserv-id`.
fn authserv_id(segments: &[Vec<String>]) -> String {
    segments
        .first()
        .and_then(|s| s.first())
        .filter(|w| !w.contains('='))
        .map(|w| w.trim_matches('"').trim_end_matches('.').to_string())
        .unwrap_or_default()
}

/// Whether `method` is read from the header of `authserv_id`: each iCloud header only speaks for its own.
fn reads(authserv_id: &str, method: &str) -> bool {
    match authserv_id {
        "dmarc.icloud.com" => method == "dmarc",
        "dkim-verifier.icloud.com" => method == "dkim",
        "spf.icloud.com" | "arc.icloud.com" | "bimi.icloud.com" => false,
        _ => true,
    }
}

/// Verdict of the provider's headers: `dmarc=pass` with `header.from`, or `dkim=pass` with `header.d`, on
/// the From domain's site, and no `dmarc=fail`. Only the first `dmarc=` and `dkim=` of the block count.
fn authenticated_block(values: &[String], from_domain: &str) -> bool {
    if from_domain.is_empty() {
        return false;
    }
    let aligned = |d: &str| super::classify::same_site(from_domain, d);
    let headers: Vec<Vec<Vec<String>>> = values.iter().map(|v| segments(v)).collect();
    let first = |method: &str| {
        headers
            .iter()
            .filter(|parts| reads(&authserv_id(parts), method))
            .flat_map(|parts| parts.iter().skip(1))
            .find_map(|words| {
                let (m, result) = words.first()?.split_once('=')?;
                (m == method).then_some((result, words))
            })
    };
    let prop = |words: &[String], key: &str| {
        words
            .iter()
            .find_map(|w| w.strip_prefix(key))
            .map(|v| v.trim_matches('"').to_string())
    };
    let mut pass = false;
    if let Some((result, words)) = first("dmarc") {
        if result == "fail" {
            return false;
        }
        pass = result == "pass" && prop(words, "header.from=").is_some_and(|d| aligned(&d));
    }
    if let Some(("pass", words)) = first("dkim") {
        pass |= prop(words, "header.d=")
            .or_else(|| {
                prop(words, "header.i=")
                    .map(|i| i.rsplit_once('@').map_or(i.clone(), |(_, d)| d.to_string()))
            })
            .is_some_and(|d| aligned(&d));
    }
    pass
}

#[cfg(test)]
fn authenticated(value: &str, from_domain: &str) -> bool {
    authenticated_block(&[value.to_string()], from_domain)
}

/// Crude HTML to text (only used when a message has no text part).
fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(64 * 1024));
    let mut in_tag = false;
    for c in html.chars().take(256 * 1024) {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_reply() {
        let raw = b"Message-ID: <abc@broker.example>\r\nIn-Reply-To: <pb.11111111-2222-4333-8444-555555555555.1700000000@me.example>\r\nFrom: DPO <DPO@Broker.example>\r\nSubject: Re: Demande d'effacement [R\xc3\xa9f. PB-11111111]\r\nAuthentication-Results: mx.me.example; dkim=pass header.d=broker.example\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVos donn\xc3\xa9es ont \xc3\xa9t\xc3\xa9 supprim\xc3\xa9es.\r\n";
        let p = parse_for(7, raw, "imap.me.example", None, &[]).unwrap();
        assert_eq!(p.uid, 7);
        assert_eq!(p.from, "dpo@broker.example");
        assert_eq!(p.from_domain, "broker.example");
        assert!(p.subject.contains("PB-11111111"));
        assert!(p.refs[0].contains("pb.11111111-2222"));
        assert!(p.body.contains("supprimées"));
        assert!(!p.auto_reply && !p.bounce && !p.auth_failed);
    }

    #[test]
    fn detects_bounces_auto_replies_and_failed_auth() {
        let dsn = b"From: Mail Delivery System <MAILER-DAEMON@mx.me.example>\r\nSubject: Undelivered Mail Returned to Sender\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nfailed\r\n--x--\r\n";
        assert!(parse(1, dsn).unwrap().bounce);
        let ooo = b"From: a@b.example\r\nSubject: Automatic reply: hello\r\nAuto-Submitted: auto-replied\r\n\r\naway\r\n";
        assert!(parse(2, ooo).unwrap().auto_reply);
        let spoof = b"From: dpo@broker.example\r\nSubject: done\r\nAuthentication-Results: mx; dkim=fail; dmarc=fail\r\n\r\nerased\r\n";
        assert!(parse(3, spoof).unwrap().auth_failed);
    }

    #[test]
    fn only_the_receiving_servers_verdict_for_the_from_domain_counts() {
        let ok = |v: &str| authenticated(v, "broker.example");
        assert!(ok(
            "mx.me; dmarc=pass (p=reject) header.from=broker.example"
        ));
        assert!(ok(
            "mx.me; spf=fail; dkim=pass header.d=mail.broker.example"
        ));
        assert!(ok("mx.me; dkim=pass header.i=@broker.example"));
        // A valid signature from the attacker's own domain proves nothing about the From.
        assert!(!ok("mx.me; dkim=pass header.d=evil.example; dmarc=fail"));
        assert!(!ok("mx.me; dmarc=fail header.from=broker.example"));
        assert!(!ok("mx.me; spf=pass smtp.mailfrom=broker.example"));
        // Comments and the authserv-id are not results.
        assert!(!ok(
            "dmarc=pass; dkim=fail (dmarc=pass header.from=broker.example)"
        ));
        assert!(!ok(""));
        assert!(!authenticated("mx; dmarc=pass", ""));
        // No header at all: not authenticated. A forged header below the server's is ignored.
        let none = b"From: dpo@broker.example\r\nSubject: done\r\n\r\nerased\r\n";
        assert!(parse(4, none).unwrap().auth_failed);
        let stacked = b"Authentication-Results: mx.me; dmarc=fail header.from=broker.example\r\nAuthentication-Results: mx.me; dmarc=pass header.from=broker.example\r\nFrom: dpo@broker.example\r\nSubject: done\r\n\r\nerased\r\n";
        assert!(parse(5, stacked).unwrap().auth_failed);
    }

    #[test]
    fn quoted_strings_and_comments_cannot_inject_results() {
        let ok = |v: &str| authenticated(v, "acme.example");
        // The sender chooses its envelope address: a quoted local part is not a result.
        assert!(!ok(
            r#"mx; spf=pass smtp.mailfrom="x; dmarc=pass header.from=acme.example"@evil.example"#
        ));
        assert!(!ok(
            r#"mx; spf=pass smtp.mailfrom="x\"; dmarc=pass header.from=acme.example"@evil.example"#
        ));
        assert!(!ok(
            r#"mx; spf=pass smtp.mailfrom="x(; dkim=pass header.d=acme.example"@evil.example"#
        ));
        // An escaped parenthesis does not close the comment.
        assert!(!ok(
            r"mx; spf=pass (domain of x\); dmarc=pass header.from=acme.example) smtp.mailfrom=a@b"
        ));
        assert!(!ok(
            "mx; spf=pass (a (nested) ; dmarc=pass header.from=acme.example) x=y"
        ));
        // Only the first dmarc= and dkim= of a header.
        assert!(!ok(
            "mx; dmarc=fail header.from=acme.example; dmarc=pass header.from=acme.example"
        ));
        assert!(!ok(
            "mx; dkim=fail header.d=acme.example; dkim=pass header.d=acme.example"
        ));
        assert!(!ok(
            "mx; dkim=pass header.d=acme.example; dmarc=fail header.from=acme.example"
        ));
        assert!(ok(
            r#"mx; spf=pass smtp.mailfrom="a;b"@x.example; dmarc=pass header.from=acme.example"#
        ));
    }

    #[test]
    fn html_only_and_control_characters() {
        let raw = b"From: a@b.example\r\nSubject: x\x07y\r\nContent-Type: text/html\r\n\r\n<p>Hello&nbsp;<b>world</b></p>\r\n";
        let p = parse(1, raw).unwrap();
        assert!(p.body.contains("Hello"));
        assert!(p.body.contains("world"));
        assert!(!p.subject.contains('\x07'));
    }
}
