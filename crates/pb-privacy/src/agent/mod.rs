//! Mail agent: reads the brokers' answers in a dedicated mailbox and updates the GDPR requests.
//!
//! ```text
//! IMAP (EXAMINE, BODY.PEEK) ──> parse ──> match to a request (reference in the subject, our Message-ID in
//!   In-Reply-To/References, else the broker's domain when unambiguous) ──> label (headers, else the local
//!   model on the answer without our quoted letter: JSON schema with closed enums) ──> triage (a closing
//!   label needs a citation found in the message and a second yes) ──> decide (fixed table below)
//!   ──> request status + alert
//! ```
//!
//! Safety rules, whatever a message says:
//! * the agent never sends a mail, never answers a broker and never reveals data: asking for an identity
//!   document, more information or a web form always ends with **you** (`needs_you` / `needs_form`);
//! * messages that match no request are not shown to the model at all;
//! * a message your mail provider did not authenticate (DKIM/DMARC) is ignored (spoofed sender), except a
//!   bounce quoting the Message-ID of one of your letters;
//! * the model alone never closes a request: a citation that is not in the message, or a second look that
//!   does not agree, leaves the answer for you to read ([`triage`]);
//! * a closed request (erased, refused, failed) is never reopened by a message.

pub mod classify;
pub mod imap;
pub mod ollama;
pub mod parse;
pub mod text;
pub mod triage;
pub mod vault;

use crate::requests::StoredRequest;
use pb_core::model::{MailAgentEvent, RemovalStatus, ReplyKind};
use serde::{Deserialize, Serialize};

/// Events kept (newest first).
pub const MAX_EVENTS: usize = 200;
const MAX_SEEN: usize = 5000;

/// `agent.json` (root-only, in the privacy directory).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentFile {
    pub format: u32,
    /// Mailbox identity: `host|user|mailbox` (a change restarts from scratch).
    pub mailbox_key: String,
    pub uid_validity: Option<u32>,
    pub last_uid: u32,
    pub last_run_at: Option<i64>,
    pub last_error: Option<String>,
    pub last_fetched: u32,
    pub last_matched: u32,
    pub last_updated: u32,
    pub events: Vec<MailAgentEvent>,
    /// Answers ignored for lack of the provider's authentication, since the last authenticated one.
    pub unverified_ignored: u32,
    /// Message-IDs already handled (a message copied or re-delivered is not applied twice).
    pub seen: Vec<String>,
    /// Message on which the model failed last, and how many times in a row.
    pub stuck_uid: Option<u32>,
    pub stuck_count: u32,
}

impl AgentFile {
    pub fn record(&mut self, e: MailAgentEvent) {
        self.events.insert(0, e);
        self.events.truncate(MAX_EVENTS);
    }

    pub fn mark_seen(&mut self, id: &str) {
        if !id.is_empty() && !self.seen.iter().any(|s| s == id) {
            self.seen.push(id.to_string());
            if self.seen.len() > MAX_SEEN {
                let drop = self.seen.len() - MAX_SEEN;
                self.seen.drain(..drop);
            }
        }
    }

    pub fn was_seen(&self, id: &str) -> bool {
        !id.is_empty() && self.seen.iter().any(|s| s == id)
    }
}

/// Reference put in the subject of every letter (`[Réf. PB-1a2b3c4d]`).
pub fn reference(request_id: &str) -> String {
    let short: String = request_id
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    format!("PB-{short}")
}

/// Message-ID of the letters sent by SMTP: `<pb.<request id>.<ts>@<sender domain>>`.
pub fn message_id(request_id: &str, ts: i64, from_address: &str) -> String {
    let domain = from_address
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "parabellum.invalid".into());
    format!("<pb.{request_id}.{ts}@{domain}>")
}

fn subject_reference(subject: &str) -> Option<String> {
    let lower = subject.to_ascii_lowercase();
    let i = lower.find("pb-")?;
    let hex: String = lower[i + 3..].chars().take(8).collect();
    (hex.len() == 8 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

pub(crate) fn ref_request_id(r: &str) -> Option<String> {
    let lower = r.to_ascii_lowercase();
    let i = lower.find("pb.")?;
    let rest = &lower[i + 3..];
    let id: String = rest.chars().take(36).collect();
    let ok = id.len() == 36
        && id.char_indices().all(|(k, c)| {
            if matches!(k, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    ok.then_some(id)
}

/// How a message was tied to its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchBy {
    MessageId,
    Reference,
    Domain,
}

impl MatchBy {
    /// Provenance of a form link found in a message matched this way.
    pub fn form_source(self) -> crate::forms::FormSource {
        use crate::forms::FormSource;
        match self {
            Self::MessageId => FormSource::MailMessageId,
            Self::Reference => FormSource::MailReference,
            Self::Domain => FormSource::MailDomain,
        }
    }
}

fn broker_domain(r: &StoredRequest) -> String {
    r.req
        .broker_email
        .as_deref()
        .and_then(|e| e.rsplit_once('@'))
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Free mail domains: anyone gets an address there, so only the broker's exact address counts.
fn is_free_mail(domain: &str) -> bool {
    let site = classify::base_domain(domain);
    matches!(
        site.split('.').next(),
        Some("gmail" | "googlemail" | "outlook" | "hotmail" | "live" | "yahoo" | "gmx")
    ) || matches!(
        site.as_str(),
        "msn.com"
            | "icloud.com"
            | "me.com"
            | "mac.com"
            | "aol.com"
            | "free.fr"
            | "orange.fr"
            | "wanadoo.fr"
            | "sfr.fr"
            | "neuf.fr"
            | "bbox.fr"
            | "laposte.net"
            | "web.de"
            | "mail.com"
            | "proton.me"
            | "protonmail.com"
            | "yandex.com"
            | "zoho.com"
            | "zoho.eu"
            | "zohomail.com"
            | "mail.ru"
            | "tutanota.com"
            | "tuta.io"
            | "hey.com"
            | "fastmail.com"
            | "fastmail.fm"
    )
}

/// The sender belongs to the broker of this request: same site, or the very address on free mail.
fn from_broker(m: &parse::ParsedMail, r: &StoredRequest) -> bool {
    let d = broker_domain(r);
    if is_free_mail(&d) {
        let email = r.req.broker_email.as_deref().unwrap_or("");
        return m.from.eq_ignore_ascii_case(email.trim());
    }
    !d.is_empty() && classify::same_site(&m.from_domain, &d)
}

/// Dated before the request was sent (with an hour of clock skew): it cannot answer it.
fn predates(m: &parse::ParsedMail, r: &StoredRequest) -> bool {
    matches!((m.date, r.req.sent_at), (Some(d), Some(s)) if d < s.saturating_sub(3600))
}

/// Closing a request on a match by reference or domain also needs your address in `To` / `Cc`: a real,
/// signed confirmation the broker sent to someone else can be replayed to you.
pub fn restrain(kind: ReplyKind, by: MatchBy, addressed: bool) -> ReplyKind {
    let closes = matches!(
        kind,
        ReplyKind::Erased | ReplyKind::NoData | ReplyKind::Refused | ReplyKind::Bounce
    );
    if closes && by != MatchBy::MessageId && !addressed {
        ReplyKind::Other
    } else {
        kind
    }
}

/// Index of the request this message answers.
pub fn match_request(m: &parse::ParsedMail, reqs: &[StoredRequest]) -> Option<(usize, MatchBy)> {
    // 1. Our Message-ID in In-Reply-To / References.
    for r in &m.refs {
        if let Some(id) = ref_request_id(r) {
            if let Some(i) = reqs.iter().position(|x| x.req.id.eq_ignore_ascii_case(&id)) {
                return Some((i, MatchBy::MessageId));
            }
        }
    }
    // 2. Reference in the subject, if it designates exactly one request of a broker from that sender's site
    //    (a reference is guessable: it must also come from the broker).
    if let Some(short) = subject_reference(&m.subject) {
        let hits: Vec<usize> = reqs
            .iter()
            .enumerate()
            .filter(|(_, x)| reference(&x.req.id) == format!("PB-{short}"))
            .map(|(i, _)| i)
            .collect();
        if let [i] = hits[..] {
            let r = &reqs[i];
            if !predates(m, r) && (broker_domain(r).is_empty() || from_broker(m, r)) {
                return Some((i, MatchBy::Reference));
            }
        }
    }
    // 3. Sender domain: only when one open request comes from that site.
    if m.from_domain.is_empty() {
        return None;
    }
    let open: Vec<usize> = reqs
        .iter()
        .enumerate()
        .filter(|(_, x)| crate::requests::is_open(x.req.status) && x.req.sent_at.is_some())
        .filter(|(_, x)| from_broker(m, x) && !predates(m, x))
        .map(|(i, _)| i)
        .collect();
    match open[..] {
        [i] => Some((i, MatchBy::Domain)),
        _ => None,
    }
}

/// [`match_request`] for a message that may be acted on. An unauthenticated message is refused, unless it is
/// a bounce (servers rarely sign them) quoting our unguessable Message-ID of an existing request.
pub fn accept(m: &parse::ParsedMail, reqs: &[StoredRequest]) -> Option<(usize, MatchBy)> {
    match_request(m, reqs)
        .filter(|&(_, by)| !m.auth_failed || (m.bounce && by == MatchBy::MessageId))
}

/// Status note for the answers ignored because the provider's authentication was not found.
pub fn ignored_note(count: u32) -> String {
    format!(
        "{count} courriel(s) ignoré(s) : authentification du fournisseur absente ou non reconnue \
         (régler mail_agent.authserv_id)."
    )
}

/// What a label does to a request: the only place where the agent changes anything.
pub fn decide(current: RemovalStatus, kind: ReplyKind) -> Option<RemovalStatus> {
    if matches!(
        current,
        RemovalStatus::Completed | RemovalStatus::Refused | RemovalStatus::Failed
    ) {
        return None; // closed requests are never reopened by a message
    }
    match kind {
        ReplyKind::Erased | ReplyKind::NoData => Some(RemovalStatus::Completed),
        ReplyKind::IdentityRequested | ReplyKind::InfoRequested | ReplyKind::Other => {
            Some(RemovalStatus::NeedsYou)
        }
        ReplyKind::FormRequired => Some(RemovalStatus::NeedsForm),
        ReplyKind::Refused => Some(RemovalStatus::Refused),
        ReplyKind::Bounce => Some(RemovalStatus::Failed),
        ReplyKind::Acknowledged | ReplyKind::AutoReply => None,
    }
    .filter(|s| *s != current)
}

/// Apply a labelled answer to its request. Returns the new status when it changed.
pub fn apply(
    r: &mut StoredRequest,
    kind: ReplyKind,
    summary: &str,
    form_url: Option<(String, crate::forms::FormSource)>,
    now: i64,
) -> Option<RemovalStatus> {
    r.req.last_reply_at = Some(now);
    r.req.last_reply_kind = Some(kind);
    r.req.last_reply_summary = (!summary.is_empty()).then(|| summary.to_string());
    let new = decide(r.req.status, kind)?;
    r.req.status = new;
    match new {
        RemovalStatus::Completed | RemovalStatus::Refused | RemovalStatus::Failed => {
            r.req.closed_at = Some(now);
            r.next_attempt_at = None;
            if new == RemovalStatus::Failed {
                r.req.last_error = Some("l'adresse de l'organisme a rejeté le message".into());
            }
        }
        RemovalStatus::NeedsForm => {
            if let Some((u, source)) = form_url {
                r.req.opt_out_url = Some(u);
                r.form_source = Some(source);
            }
        }
        _ => {}
    }
    Some(new)
}

/// One event for the log.
pub fn event(
    r: &StoredRequest,
    kind: ReplyKind,
    by: &str,
    summary: &str,
    new_status: Option<RemovalStatus>,
    now: i64,
) -> MailAgentEvent {
    MailAgentEvent {
        ts: now,
        request_id: Some(r.req.id.clone()),
        broker_name: r.req.broker_name.clone(),
        kind,
        classified_by: by.to_string(),
        summary: summary.to_string(),
        new_status,
    }
}

/// Default summary of a label decided by the headers.
pub fn header_summary(kind: ReplyKind) -> &'static str {
    match kind {
        ReplyKind::Bounce => "Le message n'a pas pu être remis à l'organisme.",
        ReplyKind::AutoReply => "Réponse automatique (absence).",
        _ => "",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::requests::StoredRequest;
    use pb_core::model::RemovalRequest;

    pub(crate) fn stored(id: &str, email: &str, status: RemovalStatus) -> StoredRequest {
        StoredRequest {
            req: RemovalRequest {
                id: id.into(),
                broker_id: email.into(),
                broker_name: email.into(),
                broker_email: Some(email.into()),
                status,
                created_at: 1,
                sent_at: Some(2),
                due_at: None,
                reminded_at: None,
                closed_at: None,
                opt_out_url: None,
                draft_path: None,
                note: None,
                last_error: None,
                last_reply_at: None,
                last_reply_kind: None,
                last_reply_summary: None,
            },
            region: "eu".into(),
            website: None,
            attempts: 0,
            next_attempt_at: None,
            escalated_at: None,
            form_source: None,
            reply_needs: Vec::new(),
            reply_ground: None,
            reply_ticket: None,
            reply_drafted: false,
        }
    }

    fn mail(from: &str, subject: &str, refs: &[&str]) -> parse::ParsedMail {
        parse::ParsedMail {
            from: from.into(),
            from_domain: from.rsplit_once('@').unwrap().1.into(),
            subject: subject.into(),
            refs: refs.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    const A: &str = "aaaaaaaa-1111-4111-8111-111111111111";
    const B: &str = "bbbbbbbb-2222-4222-8222-222222222222";

    #[test]
    fn matching() {
        let reqs = vec![
            stored(A, "dpo@acme.example", RemovalStatus::Sent),
            stored(B, "privacy@other.example", RemovalStatus::Sent),
        ];
        let id = message_id(B, 5, "me@mine.example");
        assert_eq!(id, format!("<pb.{B}.5@mine.example>"));
        assert_eq!(
            match_request(&mail("x@random.example", "Re: x", &[&id]), &reqs),
            Some((1, MatchBy::MessageId))
        );
        let subj = format!("Re: demande [Réf. {}]", reference(A));
        assert_eq!(reference(A), "PB-aaaaaaaa");
        assert_eq!(
            match_request(&mail("support@help.acme.example", &subj, &[]), &reqs),
            Some((0, MatchBy::Reference))
        );
        // A guessed reference from another site does not match by reference.
        assert_eq!(
            match_request(&mail("x@evil.example", &subj, &[]), &reqs),
            None
        );
        assert_eq!(
            match_request(
                &mail("noreply@mail.other.example", "Votre demande", &[]),
                &reqs
            ),
            Some((1, MatchBy::Domain))
        );
        // Two open requests on the same site: ambiguous.
        let mut two = reqs.clone();
        two.push(stored(
            "cccccccc-3333-4333-8333-333333333333",
            "legal@acme.example",
            RemovalStatus::Sent,
        ));
        assert_eq!(
            match_request(&mail("x@acme.example", "Hello", &[]), &two),
            None
        );
    }

    #[test]
    fn forged_bounce_and_foreign_auth_results_are_refused() {
        let reqs = vec![stored(A, "dpo@acme.example", RemovalStatus::Sent)];
        let read = |host: &str, headers: &str, from: &str| {
            let raw = format!(
                "{headers}From: {from}\r\nSubject: Undelivered Mail [{}]\r\n\r\nx\r\n",
                reference(A)
            );
            parse::parse_for(1, raw.as_bytes(), host, None, &[]).unwrap()
        };
        let quoting = |id: &str| format!("In-Reply-To: {}\r\n", message_id(id, 5, "me@gmail.com"));
        let gmail = "imap.gmail.com";

        // PRIV-1: an unauthenticated bounce quoting any `pb.<uuid>` must not fall back to the reference or
        // the domain, both guessable.
        for from in ["mailer-daemon@acme.example", "dpo@acme.example"] {
            let m = read(gmail, &quoting(B), from);
            assert!(m.auth_failed && match_request(&m, &reqs).is_some());
            assert_eq!(accept(&m, &reqs), None);
        }
        let m = read(gmail, "", "mailer-daemon@acme.example");
        assert!(m.bounce && accept(&m, &reqs).is_none());
        // Our Message-ID of an existing request: the only way in, and for bounces only.
        let m = read(gmail, &quoting(A), "mailer-daemon@googlemail.com");
        assert_eq!(accept(&m, &reqs), Some((0, MatchBy::MessageId)));
        let m = read(gmail, &quoting(A), "dpo@acme.example");
        assert!(!m.bounce && accept(&m, &reqs).is_none());

        // PRIV-2: only the provider's Authentication-Results counts.
        let ar = |id: &str, res: &str| format!("Authentication-Results: {id}; {res}\r\n");
        let pass = "dmarc=pass header.from=acme.example";
        let failed =
            |host: &str, headers: &str| read(host, headers, "dpo@acme.example").auth_failed;
        assert!(!failed(gmail, &ar("mx.google.com", pass)));
        // The topmost header must be the provider's: further down, anything may be the sender's.
        assert!(failed(
            gmail,
            &(ar("evil.example", "dmarc=fail") + &ar("mx.google.com", pass))
        ));
        let forged_below = ar("mx.real-id.example", "dmarc=fail") + &ar("mx1.free.fr", pass);
        let m = read("imap.free.fr", &forged_below, "dpo@acme.example");
        assert!(m.auth_failed && m.unverified);
        // Split verdicts of one provider are read together, up to the first other header.
        let icloud = "imap.mail.me.com";
        let spf = ar("spf.icloud.com", "spf=pass");
        assert!(!failed(
            icloud,
            &(spf.clone() + &ar("dmarc.icloud.com", pass))
        ));
        assert!(failed(
            icloud,
            &(spf.clone() + "X-Other: 1\r\n" + &ar("dmarc.icloud.com", pass))
        ));
        assert!(failed(
            icloud,
            &(ar("dmarc.icloud.com", "dmarc=fail") + &ar("dkim-verifier.icloud.com", pass))
        ));
        // A header forged just below the provider's, under its `authserv-id`, adds nothing.
        let dkim = "dkim=pass header.d=acme.example";
        for (host, id) in [
            (gmail, "mx.google.com"),
            ("imap.free.fr", "mx1-g20.free.fr"),
        ] {
            for real in ["spf=pass; dkim=none", "spf=pass", "dkim=fail"] {
                for forged in [pass, dkim] {
                    assert!(failed(host, &(ar(id, real) + &ar(id, forged))), "{real}");
                }
            }
        }
        for (real, forged) in [("dkim-verifier", "dkim-verifier"), ("dmarc", "dmarc")] {
            let headers = ar(&format!("{real}.icloud.com"), "dkim=fail; dmarc=none")
                + &ar(&format!("{forged}.icloud.com"), &format!("{dkim}; {pass}"));
            assert!(failed(icloud, &headers), "{real}");
        }
        // Each iCloud header only speaks for its own method.
        assert!(failed(
            icloud,
            &ar("spf.icloud.com", &format!("{dkim}; {pass}"))
        ));
        assert!(failed(icloud, &ar("dmarc.icloud.com", dkim)));
        assert!(!failed(
            icloud,
            &(ar("dmarc.icloud.com", "dmarc=none") + &ar("dkim-verifier.icloud.com", dkim))
        ));
        assert!(!failed("imap.zoho.com", &ar("mx.zohomail.com", pass)));
        assert!(!failed("imap.zoho.eu", &ar("mx.zohomail.eu", pass)));
        assert!(!failed("imap.aol.com", &ar("mta1.mail.yahoo.com", pass)));
        assert!(failed(gmail, &ar("evil.example", pass)));
        assert!(failed(gmail, &ar("x.google.com", pass)));
        assert!(failed(gmail, &ar("evil.example (mx.google.com)", pass)));
        assert!(failed(
            gmail,
            &(ar("mx.google.com", "dmarc=fail header.from=acme.example")
                + &ar("mx.google.com", pass))
        ));
        assert!(failed(gmail, &ar("mx.google.com", "dmarc=pass")));
        assert!(failed(
            gmail,
            &ar("mx.google.com", "dmarc=pass header.from=evil.example")
        ));
        // No authserv-id, or a provider that cannot be told from the host: refused.
        assert!(failed(
            gmail,
            &format!("Authentication-Results: {pass}\r\n")
        ));
        for host in ["", "localhost", "127.0.0.1", "::1"] {
            assert!(failed(host, &ar("mx.google.com", pass)), "{host}");
        }
        // Other providers: same site as the IMAP host, or their known identifiers.
        for (host, id) in [
            ("imap.free.fr", "mx1-g20.free.fr"),
            ("imap.mail.me.com", "dmarc.icloud.com"),
            ("imap.fastmail.com", "mx4.messagingengine.com"),
        ] {
            assert!(!failed(host, &ar(id, pass)), "{host}");
            assert!(failed(host, &ar("mx.google.com", pass)), "{host}");
        }
    }

    struct NoHooks;
    impl crate::PrivacyHooks for NoHooks {
        fn alert(&self, _: crate::PrivacyAlert) {}
    }

    /// Ignored messages must never reach the model.
    struct NoModel;
    #[async_trait::async_trait]
    impl classify::Classifier for NoModel {
        fn name(&self) -> String {
            "none".into()
        }
        async fn classify(
            &self,
            _: &classify::ClassifyInput<'_>,
        ) -> Result<classify::Classification, String> {
            panic!("called for an unauthenticated message")
        }
        async fn confirm(
            &self,
            _: &classify::ClassifyInput<'_>,
            _: classify::Claim,
        ) -> Result<bool, String> {
            panic!("called for an unauthenticated message")
        }
    }

    #[tokio::test]
    async fn ignored_unverified_answers_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let svc = crate::PrivacyService::new(
            pb_core::paths::Paths::with_root(dir.path()),
            std::sync::Arc::new(NoHooks),
        );
        svc.state.lock().await.requests.requests =
            vec![stored(A, "dpo@acme.example", RemovalStatus::Sent)];
        let read = |uid, headers: &str, from: &str, authserv_id| {
            let raw = format!("{headers}From: {from}\r\nSubject: Re\r\n\r\nx\r\n");
            let m = parse::parse_for(uid, raw.as_bytes(), "imap.free.fr", authserv_id, &[]);
            (uid, m)
        };
        let ar = |id: &str, res: &str| format!("Authentication-Results: {id}; {res}\r\n");
        let pass = "dmarc=pass header.from=acme.example";
        // The option replaces what the IMAP host says, and only the exact value counts.
        let option = Some("mx.hoster.example");
        let ok = |id: &str| {
            !read(1, &ar(id, pass), "dpo@acme.example", option)
                .1
                .unwrap()
                .auth_failed
        };
        assert!(ok("mx.hoster.example") && ok("MX.Hoster.example 1"));
        assert!(!ok("mx1.free.fr") && !ok("a.mx.hoster.example") && !ok("hoster.example"));
        // Microsoft gives no authserv-id: refused, option or not.
        for option in [None, option] {
            let raw = format!("Authentication-Results: spf=pass; {pass}\r\n");
            let m = read(1, &raw, "dpo@acme.example", option).1.unwrap();
            assert!(m.auth_failed && m.unverified);
        }

        let items = vec![
            read(1, "", "dpo@acme.example", None),
            read(2, &ar("mx.other.example", pass), "dpo@acme.example", None),
            // The provider's own "fail" is a spoof, not a setting to fix; unrelated mail is not counted.
            read(
                3,
                &ar("mx1.free.fr", "dmarc=fail"),
                "dpo@acme.example",
                None,
            ),
            read(4, "", "news@shop.example", None),
        ];
        let cancel = std::sync::atomic::AtomicBool::new(false);
        svc.agent_process("k", 1, items, &NoModel, &cancel, 9).await;
        let status = svc.agent_status(Default::default()).await;
        assert_eq!(status.last_error, Some(ignored_note(2)));
        assert!(status.events.is_empty());
        assert_eq!(svc.state.lock().await.agent.last_uid, 4);
        // Still shown after a run with nothing new, until an authenticated answer is read.
        svc.agent_process("k", 1, vec![], &NoModel, &cancel, 10)
            .await;
        let status = svc.agent_status(Default::default()).await;
        assert_eq!(status.last_error, Some(ignored_note(2)));
        let bounce = format!(
            "In-Reply-To: {}\r\n{}",
            message_id(A, 5, "me@free.fr"),
            ar("mx1.free.fr", pass)
        );
        let ok = read(5, &bounce, "dpo@acme.example", None);
        let ok = (ok.0, ok.1.map(|m| parse::ParsedMail { bounce: true, ..m }));
        svc.agent_process("k", 1, vec![ok], &NoModel, &cancel, 11)
            .await;
        let status = svc.agent_status(Default::default()).await;
        assert_eq!(status.last_error, None);
    }

    #[test]
    fn replays_and_free_mail_do_not_close_requests() {
        use ReplyKind as K;
        // Signed by the broker but addressed to someone else: only our Message-ID closes.
        let read = |to: &str| {
            let raw = format!(
                "Authentication-Results: mx1.free.fr; dmarc=pass header.from=acme.example\r\nDelivered-To: me@free.fr\r\nTo: {to}\r\nFrom: dpo@acme.example\r\nSubject: done\r\n\r\nx\r\n"
            );
            parse::parse_for(1, raw.as_bytes(), "imap.free.fr", None, &["me@free.fr"]).unwrap()
        };
        assert!(!read("attacker@evil.example").addressed);
        assert!(!read("me@free.fr\r\nTo: attacker@evil.example").addressed);
        assert!(read("Me <ME@free.fr>").addressed);
        // An unset address of yours matches nothing, not even an empty one.
        for to in ["x <>", "<>", ""] {
            let raw = format!("To: {to}\r\nCc: x <>\r\nFrom: a@b.example\r\n\r\nx\r\n");
            let m = parse::parse_for(1, raw.as_bytes(), "imap.free.fr", None, &["", " "]).unwrap();
            assert!(!m.addressed, "{to:?}");
        }
        for by in [MatchBy::Domain, MatchBy::Reference] {
            for k in [K::Erased, K::NoData, K::Refused, K::Bounce] {
                assert_eq!(restrain(k, by, false), K::Other);
                assert_eq!(restrain(k, by, true), k);
            }
            assert_eq!(restrain(K::FormRequired, by, false), K::FormRequired);
        }
        assert_eq!(restrain(K::Erased, MatchBy::MessageId, false), K::Erased);

        // A broker writing from a free mail domain: its exact address only.
        let reqs = vec![stored(A, "acme.privacy@gmail.com", RemovalStatus::Sent)];
        let subject = format!("Re [{}]", reference(A));
        for s in ["Re", subject.as_str()] {
            assert_eq!(match_request(&mail("evil@gmail.com", s, &[]), &reqs), None);
            assert!(match_request(&mail("acme.privacy@gmail.com", s, &[]), &reqs).is_some());
        }
    }

    #[test]
    fn old_messages_do_not_match_newer_requests() {
        let mut r = stored(A, "dpo@acme.example", RemovalStatus::Sent);
        r.req.sent_at = Some(1_000_000);
        let reqs = vec![r];
        let subject = format!("Re [{}]", reference(A));
        for s in ["Re", subject.as_str()] {
            let mut m = mail("dpo@acme.example", s, &[]);
            m.date = Some(900_000);
            assert_eq!(match_request(&m, &reqs), None);
            m.date = Some(1_000_100);
            assert!(match_request(&m, &reqs).is_some());
        }
        // Without a Message-ID, the same message keeps the same key.
        let raw = b"From: a@b.example\r\nSubject: x\r\n\r\ny\r\n";
        let id = parse::parse(1, raw).unwrap().message_id.unwrap();
        assert!(id.starts_with("sha256:"));
        assert_eq!(parse::parse(2, raw).unwrap().message_id, Some(id));
    }

    #[test]
    fn decisions_never_reopen_or_send() {
        use RemovalStatus as S;
        assert_eq!(decide(S::Sent, ReplyKind::Erased), Some(S::Completed));
        assert_eq!(
            decide(S::Reminded, ReplyKind::IdentityRequested),
            Some(S::NeedsYou)
        );
        assert_eq!(decide(S::Sent, ReplyKind::Acknowledged), None);
        assert_eq!(decide(S::Completed, ReplyKind::Refused), None);
        assert_eq!(decide(S::Refused, ReplyKind::Erased), None);
        assert_eq!(decide(S::Sent, ReplyKind::Bounce), Some(S::Failed));
        let mut r = stored(A, "dpo@acme.example", S::Sent);
        assert_eq!(
            apply(
                &mut r,
                ReplyKind::FormRequired,
                "form",
                Some((
                    "https://acme.example/f".into(),
                    crate::forms::FormSource::MailMessageId
                )),
                9
            ),
            Some(S::NeedsForm)
        );
        assert_eq!(r.req.opt_out_url.as_deref(), Some("https://acme.example/f"));
        assert_eq!(r.req.last_reply_at, Some(9));
        assert_eq!(
            apply(&mut r, ReplyKind::Erased, "ok", None, 10),
            Some(S::Completed)
        );
        assert_eq!(r.req.closed_at, Some(10));
    }

    #[test]
    fn seen_ids_are_bounded() {
        let mut f = AgentFile::default();
        for i in 0..(MAX_SEEN + 10) {
            f.mark_seen(&format!("<{i}>"));
        }
        assert_eq!(f.seen.len(), MAX_SEEN);
        assert!(!f.was_seen("<0>") && f.was_seen(&format!("<{}>", MAX_SEEN + 9)));
    }
}
