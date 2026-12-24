//! Privacy features of Parabellum — the open-source "Incogni" part.
//!
//! - GDPR erasure campaign ([`PrivacyService`]): the signed broker list from the threat DB
//!   (`privacy/brokers.json`: Datenanfragen CC0 + Eraser MIT), letters adapted from the Datenanfragen CC0
//!   templates (French / English: art. 17 erasure + art. 21 objection, art. 12(3) one-month deadline, art. 19
//!   recipients), sending through the user's SMTP account (rate-limited) or drafts the app/CLI hands to the
//!   user's mail app, deadline tracking, formal reminder, CNIL complaint text, periodic re-runs.
//! - Breach monitoring: XposedOrNot (free) or Have I Been Pwned (API key) for the configured addresses.
//! - Email aliases: addy.io / SimpleLogin API (both open source, self-hostable).
//! - [`pwned`]: Pwned Passwords range API (k-anonymity: only 5 hex chars of the SHA-1 leave the Mac), used by
//!   the CLI and the app — passwords never reach the daemon.
//! - [`metadata`]: removes EXIF/XMP/IPTC/GPS (JPEG, PNG, WebP) and document properties (docx/xlsx/pptx) into
//!   a cleaned copy; other formats through `exiftool` when installed. Used by the CLI (runs as the user).
//!
//! State lives in `paths.privacy_dir()` (root-only, written atomically, mode 0600): `profile.json`
//! ([`IdentityProfile`]), `requests.json` ([`requests::RequestsFile`]), `breaches.json` ([`BreachesFile`]),
//! `aliases.json` ([`AliasesFile`]), `outbox.json` ([`requests::Outbox`], daily quota).
//!
//! Daemon integration (`pb-daemon/src/privacy.rs`):
//! ```text
//! let privacy = PrivacyService::new(paths.clone(), hooks);   // hooks: alerts
//! tokio::spawn(privacy.clone().run(config_rx, shutdown_rx)); // quota sender, reminders, breach checks
//! // IPC: get_profile / set_profile / brokers / requests / summary / start_removal / update_request /
//! //      draft / complaint / breaches / check_breaches / aliases / create_alias
//! ```
#![forbid(unsafe_code)]

pub mod agent;
pub mod aliases;
pub mod breach;
pub mod brokers;
pub mod forms;
mod http;
pub mod letters;
pub mod mail;
pub mod metadata;
pub mod pwned;
pub mod replies;
pub mod requests;
mod store;
pub mod visibility;

use async_trait::async_trait;
use chrono::TimeZone;
use letters::Lang;
use mail::{LettreSender, MailSender, OutgoingMail, SmtpSettings};
use pb_core::config::{is_email, Config, SendMode};
use pb_core::model::{
    BreachFinding, BrokerInfo, ComplaintDraft, EmailAlias, IdentityProfile, MailAgentStatus,
    MailDraft, RemovalRequest, RemovalStatus, RemovalSummary, ReplyKind, Severity,
    VisibilityReport,
};
use pb_core::paths::Paths;
use requests::{Outbox, RequestsFile, StoredRequest};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrivacyError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Failed(String),
}

/// Outcome of one mail-agent run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentRunReport {
    pub fetched: u32,
    pub matched: u32,
    pub updated: u32,
    pub needs_you: Vec<String>,
    pub refused: Vec<String>,
    pub bounced: Vec<String>,
    pub completed: Vec<String>,
    /// The model failed (the remaining messages are retried next run).
    pub error: Option<String>,
}

/// Alert raised by the privacy service (kind `privacy`), deduplicated by the daemon on `key` for 24 h.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyAlert {
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub key: String,
}

#[async_trait]
pub trait PrivacyHooks: Send + Sync + 'static {
    fn alert(&self, alert: PrivacyAlert);
}

// ---------------------------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------------------------

fn mask_word(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(first) => {
            let rest = c.count();
            format!("{first}{}", "*".repeat(rest))
        }
        None => String::new(),
    }
}

fn mask_email(e: &str) -> String {
    match e.rsplit_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "***".into(),
    }
}

fn mask_phone(p: &str) -> String {
    let digits: Vec<char> = p.chars().filter(char::is_ascii_digit).collect();
    if digits.len() <= 2 {
        return "**".into();
    }
    let tail: String = digits[digits.len() - 2..].iter().collect();
    format!("{}{tail}", "*".repeat(digits.len() - 2))
}

/// Masked copy of an identity for display without administrator approval
/// (`Camille Martin` -> `C****** M*****`, `c.m@example.com` -> `c***@example.com`).
pub fn mask_profile(p: &IdentityProfile) -> IdentityProfile {
    let masked_text = |s: &str| {
        if s.trim().is_empty() {
            String::new()
        } else {
            "***".into()
        }
    };
    IdentityProfile {
        full_name: p
            .full_name
            .split_whitespace()
            .map(mask_word)
            .collect::<Vec<_>>()
            .join(" "),
        emails: p.emails.iter().map(|e| mask_email(e)).collect(),
        phones: p.phones.iter().map(|e| mask_phone(e)).collect(),
        postal_address: masked_text(&p.postal_address),
        previous_addresses: p
            .previous_addresses
            .iter()
            .map(|a| masked_text(a))
            .collect(),
        birth_date: if p.birth_date.trim().is_empty() {
            String::new()
        } else {
            "****-**-**".into()
        },
        country: p.country.clone(),
    }
}

fn single_line(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Validate and normalise an identity (trimmed, deduplicated, bounded).
pub fn validate_profile(p: IdentityProfile) -> Result<IdentityProfile, PrivacyError> {
    let bad = |m: &str| Err(PrivacyError::Invalid(m.into()));
    let full_name = single_line(&p.full_name, 200)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if full_name.is_empty() {
        return bad("nom complet requis");
    }
    let mut emails: Vec<String> = Vec::new();
    for e in &p.emails {
        let e = e.trim().to_string();
        if e.is_empty() {
            continue;
        }
        if !is_email(&e) {
            return Err(PrivacyError::Invalid(format!(
                "adresse e-mail invalide : {e}"
            )));
        }
        if !emails.iter().any(|x| x.eq_ignore_ascii_case(&e)) {
            emails.push(e);
        }
    }
    if emails.is_empty() {
        return bad("au moins une adresse e-mail requise");
    }
    if emails.len() > 10 {
        return bad("10 adresses e-mail au plus");
    }
    let mut phones = Vec::new();
    for ph in &p.phones {
        let ph = ph.trim().to_string();
        if ph.is_empty() {
            continue;
        }
        if ph.len() > 32
            || !ph
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '(' | ')' | '.' | '-'))
        {
            return Err(PrivacyError::Invalid(format!(
                "numéro de téléphone invalide : {ph}"
            )));
        }
        phones.push(ph);
    }
    if phones.len() > 5 {
        return bad("5 numéros de téléphone au plus");
    }
    let multi = |s: &str| -> String {
        s.lines()
            .map(|l| single_line(l, 200))
            .filter(|l| !l.is_empty())
            .take(8)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let postal_address = multi(&p.postal_address);
    let previous_addresses: Vec<String> = p
        .previous_addresses
        .iter()
        .map(|a| multi(a))
        .filter(|a| !a.is_empty())
        .collect();
    if previous_addresses.len() > 10 {
        return bad("10 anciennes adresses au plus");
    }
    let birth_date = p.birth_date.trim().to_string();
    if !birth_date.is_empty() && chrono::NaiveDate::parse_from_str(&birth_date, "%Y-%m-%d").is_err()
    {
        return bad("date de naissance au format AAAA-MM-JJ");
    }
    let country = p.country.trim().to_ascii_uppercase();
    let country = if country.is_empty() {
        "FR".to_string()
    } else {
        country
    };
    if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
        return bad("pays : code ISO à deux lettres (FR)");
    }
    Ok(IdentityProfile {
        full_name,
        emails,
        phones,
        postal_address,
        previous_addresses,
        birth_date,
        country,
    })
}

fn profile_ready(p: &IdentityProfile) -> bool {
    !p.full_name.trim().is_empty() && !p.emails.is_empty()
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

/// Last successful leak lookup of one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakCheck {
    pub at: i64,
    pub provider: pb_core::config::BreachProvider,
}

/// `breaches.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BreachesFile {
    pub format: u32,
    /// Last completed check (Unix time).
    pub last_check: i64,
    /// Lower-case address -> its last successful lookup, watched addresses only.
    pub checked: BTreeMap<String, LeakCheck>,
    pub findings: Vec<BreachFinding>,
}

/// `aliases.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AliasesFile {
    pub format: u32,
    pub aliases: Vec<EmailAlias>,
}

const PROFILE_FILE: &str = "profile.json";
const REQUESTS_FILE: &str = "requests.json";
const BREACHES_FILE: &str = "breaches.json";
const ALIASES_FILE: &str = "aliases.json";
const OUTBOX_FILE: &str = "outbox.json";
const AGENT_FILE: &str = "agent.json";
const FORMS_FILE: &str = "forms.json";
/// Append-only log of every form run (see [`forms::AuditEntry`]).
pub const FORM_AUDIT_FILE: &str = "form-audit.jsonl";

#[derive(Debug, Default)]
struct State {
    profile: IdentityProfile,
    requests: RequestsFile,
    breaches: BreachesFile,
    aliases: AliasesFile,
    outbox: Outbox,
    agent: agent::AgentFile,
    forms: forms::FormsFile,
    /// Plans handed to the app and not yet reported (a result is checked against the daemon's own plan).
    form_plans: std::collections::HashMap<String, forms::FormPlan>,
}

/// Alert for a form run that needs you: a page that left its verified origins (form filling is paused), or
/// a form sent without a visible confirmation.
fn form_alert(
    plan: &forms::FormPlan,
    res: &forms::FormResult,
    outcome: forms::Outcome,
) -> Option<PrivacyAlert> {
    match outcome {
        forms::Outcome::Offsite => {
            let target = forms::origin_of(&res.final_url)
                .unwrap_or_else(|| "une adresse non vérifiable".into());
            let sent = if res.submitted {
                "Le formulaire avait déjà été envoyé : vérifie sur le site de l'organisme."
            } else {
                "Rien n'a été envoyé."
            };
            Some(PrivacyAlert {
                severity: Severity::High,
                title: format!("RGPD : formulaire de {} interrompu", plan.broker_name),
                message: format!(
                    "La page a voulu ouvrir {target}, hors des adresses vérifiées pour cet organisme. {sent} \
Le remplissage des formulaires est en pause."
                ),
                key: format!("privacy:form:offsite:{}", plan.request_id),
            })
        }
        forms::Outcome::Unconfirmed => Some(PrivacyAlert {
            severity: Severity::Medium,
            title: format!("RGPD : envoi à vérifier chez {}", plan.broker_name),
            message:
                "Le formulaire a été envoyé mais la page n'a affiché aucune confirmation reconnue. \
Vérifie sur le site de l'organisme, puis marque la demande."
                    .into(),
            key: format!("privacy:form:unconfirmed:{}", plan.request_id),
        }),
        forms::Outcome::Sent | forms::Outcome::NotSent => None,
    }
}

/// Local calendar day `YYYY-MM-DD` of `ts`.
fn local_day(ts: i64) -> String {
    chrono::Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// Start of the next local day after `ts`.
fn next_local_midnight(ts: i64) -> i64 {
    let Some(d) = chrono::Local.timestamp_opt(ts, 0).single() else {
        return ts + requests::DAY;
    };
    let tomorrow = d
        .date_naive()
        .succ_opt()
        .and_then(|n| n.and_hms_opt(0, 0, 0));
    tomorrow
        .and_then(|t| chrono::Local.from_local_datetime(&t).earliest())
        .map(|t| t.timestamp())
        .unwrap_or(ts + requests::DAY)
}

fn short_hash(parts: &[String]) -> String {
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    hex::encode(&h.finalize()[..8])
}

// ---------------------------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------------------------

/// Which letter a request needs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LetterKind {
    Initial,
    Reminder,
}

/// Check again the stored form URLs that are not the broker's current URL in the signed list (see
/// [`agent::classify::check_form_url`]); one that no longer passes is replaced by the listed URL, or
/// removed. `true` when something changed.
fn check_stored_form_urls(file: &mut RequestsFile, paths: &Paths) -> bool {
    let brokers = brokers::load(&paths.db_current()).unwrap_or_default();
    let mut changed = false;
    for r in &mut file.requests {
        let Some(url) = r.req.opt_out_url.as_deref() else {
            continue;
        };
        // Only the current signed list vouches for a URL: a stored source is not proof of origin.
        let current = brokers
            .iter()
            .find(|b| b.id == r.req.broker_id)
            .and_then(|b| b.opt_out_url.clone());
        if current.as_deref() == Some(url) {
            continue;
        }
        let domain = r
            .req
            .broker_email
            .as_deref()
            .and_then(|e| e.rsplit_once('@'))
            .map_or("", |(_, d)| d);
        let checked = agent::classify::check_form_url(url, domain);
        if checked.as_deref() == Some(url) {
            continue;
        }
        let checked = match checked {
            Some(u) => Some(u),
            None => {
                tracing::warn!(request = %r.req.id, broker = %r.req.broker_id, "stored form URL replaced: it does not pass the current checks");
                r.form_source = None;
                current
            }
        };
        r.req.opt_out_url = checked;
        changed = true;
    }
    changed
}

pub struct PrivacyService {
    paths: Paths,
    hooks: Arc<dyn PrivacyHooks>,
    sender: Arc<dyn MailSender>,
    endpoints: breach::Endpoints,
    state: tokio::sync::Mutex<State>,
    /// One sending loop at a time.
    send_lock: tokio::sync::Mutex<()>,
    /// Last configuration seen (for `update_request`, which gets none).
    config: std::sync::Mutex<Arc<Config>>,
    /// Pause between two emails (30 s; shorter in tests).
    spacing: Duration,
    /// Wakes the background loop now (campaign started, identity saved, settings changed) instead of at
    /// its next 10-minute pass.
    kick: tokio::sync::Notify,
}

impl PrivacyService {
    pub fn new(paths: Paths, hooks: Arc<dyn PrivacyHooks>) -> Arc<Self> {
        Self::with_sender(paths, hooks, Arc::new(LettreSender))
    }

    /// Same as [`PrivacyService::new`] with another mail transport (tests, dry runs).
    pub fn with_sender(
        paths: Paths,
        hooks: Arc<dyn PrivacyHooks>,
        sender: Arc<dyn MailSender>,
    ) -> Arc<Self> {
        Arc::new(Self::build(paths, hooks, sender))
    }

    fn build(paths: Paths, hooks: Arc<dyn PrivacyHooks>, sender: Arc<dyn MailSender>) -> Self {
        let dir = paths.privacy_dir();
        let mut state = State {
            profile: store::load_json(&dir.join(PROFILE_FILE)),
            requests: store::load_json(&dir.join(REQUESTS_FILE)),
            breaches: store::load_json(&dir.join(BREACHES_FILE)),
            aliases: store::load_json(&dir.join(ALIASES_FILE)),
            outbox: store::load_json(&dir.join(OUTBOX_FILE)),
            agent: store::load_json(&dir.join(AGENT_FILE)),
            forms: store::load_json(&dir.join(FORMS_FILE)),
            form_plans: std::collections::HashMap::new(),
        };
        if check_stored_form_urls(&mut state.requests, &paths) {
            if let Err(e) = store::save_json(&dir.join(REQUESTS_FILE), &state.requests) {
                tracing::error!(file = REQUESTS_FILE, error = %e, "cannot save privacy state");
            }
        }
        Self {
            paths,
            hooks,
            sender,
            endpoints: breach::Endpoints::default(),
            state: tokio::sync::Mutex::new(state),
            send_lock: tokio::sync::Mutex::new(()),
            config: std::sync::Mutex::new(Arc::new(Config::default())),
            spacing: Duration::from_secs(requests::SEND_SPACING_SECS as u64),
            kick: tokio::sync::Notify::new(),
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.paths.privacy_dir().join(name)
    }

    fn save<T: Serialize>(&self, name: &str, v: &T) {
        if let Err(e) = store::save_json(&self.file(name), v) {
            tracing::error!(file = name, error = %e, "cannot save privacy state");
        }
    }

    fn remember_config(&self, cfg: &Config) {
        let mut g = self.config.lock().unwrap_or_else(|e| e.into_inner());
        if **g != *cfg {
            *g = Arc::new(cfg.clone());
        }
    }

    fn last_config(&self) -> Arc<Config> {
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Background work until shutdown: sends queued requests within `data_removal.max_emails_per_day`
    /// (SMTP mode), moves overdue requests to reminders and escalations (alerts), re-queues brokers every
    /// `repeat_every_days`, checks breaches every `breach.check_interval_hours`.
    pub async fn run(
        self: Arc<Self>,
        mut config: watch::Receiver<Arc<Config>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut wait = Duration::from_secs(60);
        loop {
            // Un arrêt déjà signalé (et marqué « vu » par un `changed()` interne à `tick`) ne
            // réveillerait plus le `select` ci-dessous : on le contrôle explicitement.
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.kick.notified() => {}
                r = config.changed() => {
                    if r.is_err() {
                        return;
                    }
                    // Only privacy settings matter here; anything else waits for the regular pass.
                    let cfg = config.borrow().clone();
                    let prev = self.last_config();
                    if cfg.data_removal == prev.data_removal && cfg.breach == prev.breach {
                        continue;
                    }
                }
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        return;
                    }
                    continue;
                }
            }
            if *shutdown.borrow() {
                return;
            }
            wait = Duration::from_secs(600);
            let cfg = config.borrow().clone();
            self.remember_config(&cfg);
            self.tick(&cfg, pb_core::now_ts(), &mut shutdown).await;
            if *shutdown.borrow() {
                return;
            }
        }
    }

    /// One pass of the background work (public for tests and for a manual "run now").
    pub async fn tick(&self, cfg: &Config, now: i64, shutdown: &mut watch::Receiver<bool>) {
        if cfg.data_removal.enabled {
            self.housekeeping(cfg, now).await;
            if cfg.data_removal.send_mode == SendMode::Smtp {
                self.send_due(cfg, shutdown).await;
            }
        }
        if cfg.breach.enabled && !cfg.breach.emails.is_empty() {
            let last = self.state.lock().await.breaches.last_check;
            if now - last >= i64::from(cfg.breach.check_interval_hours) * 3600 {
                if let Err(e) = self.check_breaches(cfg).await {
                    tracing::warn!(error = %e, "breach check failed");
                }
            }
        }
    }

    /// Repeats, escalations, "reminders ready" alert (drafts mode).
    async fn housekeeping(&self, cfg: &Config, now: i64) {
        let d = &cfg.data_removal;
        let brokers = brokers::load(&self.paths.db_current())
            .map(|b| brokers::filter(b, &d.regions))
            .unwrap_or_default();
        let mut st = self.state.lock().await;
        let mut changed = false;
        // Repeat: the latest request of a broker was completed long ago.
        if d.repeat_every_days > 0 && !brokers.is_empty() {
            let mut latest: BTreeMap<String, usize> = BTreeMap::new();
            for (i, r) in st.requests.requests.iter().enumerate() {
                let e = latest.entry(r.req.broker_id.clone()).or_insert(i);
                if st.requests.requests[*e].req.created_at <= r.req.created_at {
                    *e = i;
                }
            }
            let due: Vec<String> = latest
                .values()
                .filter(|&&i| {
                    requests::due_for_repeat(&st.requests.requests[i], now, d.repeat_every_days)
                })
                .map(|&i| st.requests.requests[i].req.broker_id.clone())
                .collect();
            if !due.is_empty() {
                let new = requests::plan(&st.requests.requests, &brokers, Some(&due), now);
                if !new.is_empty() {
                    tracing::info!(
                        count = new.len(),
                        "GDPR requests re-queued (periodic repeat)"
                    );
                    st.requests.requests.extend(new);
                    changed = true;
                }
            }
        }
        // Escalations.
        let mut escalated = Vec::new();
        for r in st.requests.requests.iter_mut() {
            if requests::needs_escalation(r, now, d.escalate_after_days) {
                requests::mark_escalated(r, now);
                escalated.push(r.req.broker_name.clone());
                changed = true;
            }
        }
        // Drafts mode: reminders ready.
        let today = local_day(now);
        let overdue: Vec<String> = st
            .requests
            .requests
            .iter()
            .filter(|r| requests::is_overdue(r, now))
            .map(|r| r.req.broker_name.clone())
            .collect();
        let alert_reminders = d.send_mode == SendMode::Drafts
            && !overdue.is_empty()
            && st.requests.reminders_alerted_day != today;
        if alert_reminders {
            st.requests.reminders_alerted_day = today.clone();
            changed = true;
        }
        if changed {
            self.save(REQUESTS_FILE, &st.requests);
        }
        drop(st);
        if !escalated.is_empty() {
            self.hooks.alert(PrivacyAlert {
                severity: Severity::Medium,
                title: format!(
                    "RGPD : {} organisme(s) sans réponse après relance",
                    escalated.len()
                ),
                message: format!(
                    "Aucune réponse malgré la relance : {}. Vous pouvez saisir la CNIL (Parabellum prépare le texte \
de la réclamation).",
                    list_names(&escalated)
                ),
                key: format!("privacy:escalated:{}", short_hash(&escalated)),
            });
        }
        if alert_reminders {
            self.hooks.alert(PrivacyAlert {
                severity: Severity::Low,
                title: format!("RGPD : {} relance(s) à envoyer", overdue.len()),
                message: format!(
                    "Le délai d'un mois est dépassé sans réponse pour : {}. Les relances sont prêtes dans \
Parabellum (Vie privée > Demandes).",
                    list_names(&overdue)
                ),
                key: format!("privacy:reminders:{today}"),
            });
        }
    }

    /// SMTP mode: send what is due (reminders first) within the daily quota, one every 30 s.
    async fn send_due(&self, cfg: &Config, shutdown: &mut watch::Receiver<bool>) {
        let Ok(_guard) = self.send_lock.try_lock() else {
            return;
        };
        let d = &cfg.data_removal;
        loop {
            let now = pb_core::now_ts();
            let today = local_day(now);
            let job = {
                let st = self.state.lock().await;
                if !st.outbox.can_send(&today, now, d.max_emails_per_day) {
                    None
                } else if !profile_ready(&st.profile) {
                    drop(st);
                    self.hooks.alert(PrivacyAlert {
                        severity: Severity::Low,
                        title: "RGPD : identité à compléter".into(),
                        message: "Les demandes d'effacement attendent : renseignez votre nom et votre adresse \
e-mail dans Parabellum (Vie privée)."
                            .into(),
                        key: format!("privacy:profile:{today}"),
                    });
                    None
                } else {
                    st.requests
                        .requests
                        .iter()
                        .find(|r| requests::wants_reminder(r, now))
                        .map(|r| (r, LetterKind::Reminder))
                        .or_else(|| {
                            st.requests
                                .requests
                                .iter()
                                .find(|r| requests::wants_initial(r, now))
                                .map(|r| (r, LetterKind::Initial))
                        })
                        .map(|(r, kind)| {
                            let mut mail = compose(&st.profile, r, kind, &d.language);
                            mail.message_id =
                                Some(agent::message_id(&r.req.id, now, &d.from_address));
                            (r.req.id.clone(), kind, mail, st.profile.full_name.clone())
                        })
                }
            };
            let Some((id, kind, mail, name)) = job else {
                return;
            };
            let smtp = match SmtpSettings::from_config(d, &name) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "SMTP not configured");
                    self.hooks.alert(PrivacyAlert {
                        severity: Severity::Medium,
                        title: "RGPD : compte SMTP incomplet".into(),
                        message: format!(
                            "Les demandes d'effacement attendent : {e}. Complétez Réglages › Effacement (serveur, \
port, identifiant, mot de passe d'application, adresse d'expédition), ou passez en mode Brouillons."
                        ),
                        key: format!("privacy:smtp-config:{today}"),
                    });
                    return;
                }
            };
            let res = self.sender.send(&smtp, &mail).await;
            let now = pb_core::now_ts();
            let mut st = self.state.lock().await;
            st.outbox.record(&today, now);
            if res.is_err() {
                // Failures do not consume the quota, only the spacing.
                st.outbox.sent = st.outbox.sent.saturating_sub(1);
            }
            let reminder_days = d.reminder_after_days;
            if let Some(r) = st.requests.requests.iter_mut().find(|r| r.req.id == id) {
                match &res {
                    Ok(()) => match kind {
                        LetterKind::Initial => requests::mark_sent(r, now, reminder_days),
                        LetterKind::Reminder => requests::mark_reminded(r, now),
                    },
                    Err(e) => requests::mark_send_error(r, now, e),
                }
            }
            self.save(REQUESTS_FILE, &st.requests);
            self.save(OUTBOX_FILE, &st.outbox);
            drop(st);
            match res {
                Ok(()) => tracing::info!(request = %id, ?kind, "GDPR email sent"),
                Err(e) => {
                    tracing::warn!(request = %id, error = %e, "GDPR email failed");
                    self.hooks.alert(PrivacyAlert {
                        severity: Severity::Medium,
                        title: "RGPD : envoi des demandes impossible".into(),
                        message: format!(
                            "Le serveur SMTP a refusé l'envoi ({e}). Vérifiez le compte SMTP (serveur, port, mot \
de passe d'application) dans les réglages ; nouvel essai demain."
                        ),
                        key: format!("privacy:smtp:{today}"),
                    });
                    return;
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(self.spacing) => {}
                r = shutdown.changed() => if r.is_err() || *shutdown.borrow() { return; },
            }
            if *shutdown.borrow() {
                return;
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Mail agent
    // -----------------------------------------------------------------------------------------

    /// Fill the run counters, the events and the "waiting for you" count of `base` (state, model and
    /// Ollama fields come from the daemon).
    pub async fn agent_status(&self, mut base: MailAgentStatus) -> MailAgentStatus {
        let st = self.state.lock().await;
        let a = &st.agent;
        base.last_run_at = a.last_run_at;
        base.last_error = a.last_error.clone().or_else(|| {
            (a.unverified_ignored > 0).then(|| agent::ignored_note(a.unverified_ignored))
        });
        base.last_fetched = a.last_fetched;
        base.last_matched = a.last_matched;
        base.last_updated = a.last_updated;
        base.events = a.events.clone();
        base.needs_you = st
            .requests
            .requests
            .iter()
            .filter(|r| {
                matches!(
                    r.req.status,
                    RemovalStatus::NeedsYou | RemovalStatus::NeedsForm
                )
            })
            .count() as u32;
        base
    }

    /// Record a failed run (IMAP or model unavailable) without touching the cursor.
    pub async fn agent_error(&self, error: &str) {
        let mut st = self.state.lock().await;
        st.agent.last_run_at = Some(pb_core::now_ts());
        st.agent.last_error = Some(single_line(error, 300));
        self.save(AGENT_FILE, &st.agent);
    }

    /// One full run: fetch the new messages of the dedicated mailbox, then [`Self::agent_process`].
    pub async fn agent_run(
        &self,
        cfg: &Config,
        classifier: &dyn agent::classify::Classifier,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<AgentRunReport, PrivacyError> {
        let a = &cfg.mail_agent;
        let settings = agent::imap::ImapSettings::from_config(a).map_err(PrivacyError::Invalid)?;
        let mut key = format!(
            "{}|{}|{}",
            settings.host, settings.username, settings.mailbox
        );
        // Setting it reads the ignored answers again.
        let authserv_id = a.authserv_id.as_deref();
        if let Some(id) = authserv_id {
            key = format!("{key}|{}", id.trim());
        }
        let (validity, last_uid) = {
            let st = self.state.lock().await;
            if st.agent.mailbox_key == key {
                (st.agent.uid_validity, st.agent.last_uid)
            } else {
                (None, 0)
            }
        };
        let now = pb_core::now_ts();
        let fetched = match agent::imap::fetch_new(
            &settings,
            validity,
            last_uid,
            a.max_messages_per_run as usize,
            now,
        )
        .await
        {
            Ok(f) => f,
            Err(e) => {
                self.agent_error(&e).await;
                return Err(PrivacyError::Unavailable(e));
            }
        };
        // Replies go to the sending address, possibly forwarded to the mailbox read.
        let own = [
            cfg.data_removal.from_address.as_str(),
            settings.username.as_str(),
        ];
        let own: Vec<&str> = own.into_iter().filter(|a| !a.trim().is_empty()).collect();
        let items: Vec<(u32, Option<agent::parse::ParsedMail>)> = fetched
            .messages
            .iter()
            .map(|(uid, raw)| {
                let mail = agent::parse::parse_for(*uid, raw, &settings.host, authserv_id, &own);
                (*uid, mail)
            })
            .collect();
        let report = self
            .agent_process(&key, fetched.uid_validity, items, classifier, cancel, now)
            .await;
        Ok(report)
    }

    /// Match, label and apply already fetched messages (`(uid, parsed)`, ascending uid). The state lock is
    /// not held while the model works. Stops at the first model failure (those messages are retried next
    /// run; after 3 failures on the same message it is left for you as `needs_you`).
    pub async fn agent_process(
        &self,
        mailbox_key: &str,
        uid_validity: u32,
        items: Vec<(u32, Option<agent::parse::ParsedMail>)>,
        classifier: &dyn agent::classify::Classifier,
        cancel: &std::sync::atomic::AtomicBool,
        now: i64,
    ) -> AgentRunReport {
        use agent::classify::{by_headers, Classification, ClassifyInput};
        use std::sync::atomic::Ordering;
        struct Job {
            uid: u32,
            mail: agent::parse::ParsedMail,
            request_id: String,
            broker_name: String,
            broker_domain: String,
            matched_by: agent::MatchBy,
        }
        let fetched = items.len() as u32;
        // Phase 1: match (under the lock).
        let (jobs, mut done_uids, ignored, stuck) = {
            let st = self.state.lock().await;
            let mut jobs = Vec::new();
            let mut done = Vec::new(); // uids needing no model call (unmatched, seen, spoofed, unparsable)
            let mut ignored = Vec::new(); // answers without the provider's authentication
            let mut own_letters = std::collections::HashMap::new(); // request id -> letters we may have sent
            for (uid, mail) in items {
                let Some(mut mail) = mail else {
                    done.push(uid);
                    continue;
                };
                let id = mail.message_id.clone().unwrap_or_default();
                if st.agent.was_seen(&id) {
                    done.push(uid);
                    continue;
                }
                match agent::accept(&mail, &st.requests.requests) {
                    Some((i, matched_by)) => {
                        let r = &st.requests.requests[i];
                        // The model reads what the organisation wrote, not our own letter quoted back.
                        let letters = own_letters
                            .entry(r.req.id.clone())
                            .or_insert_with(|| own_letters_of(&st.profile, r));
                        mail.body = agent::text::without_own_letter(&mail.body, letters);
                        jobs.push(Job {
                            uid,
                            matched_by,
                            request_id: r.req.id.clone(),
                            broker_name: r.req.broker_name.clone(),
                            broker_domain: r
                                .req
                                .broker_email
                                .as_deref()
                                .and_then(|e| e.rsplit_once('@'))
                                .map(|(_, d)| d.to_ascii_lowercase())
                                .unwrap_or_default(),
                            mail,
                        });
                    }
                    None => {
                        if mail.unverified
                            && agent::match_request(&mail, &st.requests.requests).is_some()
                        {
                            ignored.push(uid);
                        }
                        done.push(uid);
                    }
                }
            }
            let stuck = (st.agent.stuck_uid, st.agent.stuck_count);
            (jobs, done, ignored, stuck)
        };
        // Phase 2: label (no lock). `results`: (job index, label, by).
        let mut results = Vec::new();
        let mut failure: Option<(u32, String)> = None;
        for (i, j) in jobs.iter().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            if let Some(kind) = by_headers(&j.mail) {
                let c = Classification::plain(kind, agent::header_summary(kind));
                results.push((i, c, "règles".to_string()));
                continue;
            }
            let input = ClassifyInput {
                broker_name: &j.broker_name,
                broker_domain: &j.broker_domain,
                subject: &j.mail.subject,
                body: &j.mail.body,
            };
            match agent::triage::triage(classifier, &input).await {
                Ok(c) => results.push((i, c, classifier.name())),
                // Interrupted between two questions: not a failure of the model on this message.
                Err(_) if cancel.load(Ordering::SeqCst) => break,
                Err(e) => {
                    let count = if stuck.0 == Some(j.uid) {
                        stuck.1 + 1
                    } else {
                        1
                    };
                    if count >= 3 {
                        let c = Classification::plain(
                            ReplyKind::Other,
                            "Réponse que l'agent n'a pas pu analyser : à lire.",
                        );
                        results.push((i, c, "règles".to_string()));
                        continue;
                    }
                    failure = Some((j.uid, e));
                    break;
                }
            }
        }
        // Phase 3: apply (under the lock).
        let mut st = self.state.lock().await;
        let mut report = AgentRunReport {
            fetched,
            matched: jobs.len() as u32,
            ..Default::default()
        };
        let mut applied = false;
        for (i, mut c, by) in results {
            let j = &jobs[i];
            // A real answer to someone else, replayed: its case number is not yours.
            if j.matched_by != agent::MatchBy::MessageId && !j.mail.addressed {
                c.ticket = None;
            }
            done_uids.push(j.uid);
            let Some(r) = st
                .requests
                .requests
                .iter_mut()
                .find(|r| r.req.id == j.request_id)
            else {
                continue;
            };
            let summary = agent::triage::display_summary(&c);
            let form_url = c.form_url.map(|u| (u, j.matched_by.form_source()));
            let kind = agent::restrain(c.kind, j.matched_by, j.mail.addressed);
            // What the label comes with goes with it.
            let (summary, needs, ground) = if kind == c.kind {
                (summary, c.needs, c.ground)
            } else {
                let s = format!("À vérifier (message non adressé à toi) : {summary}");
                (s, Vec::new(), None)
            };
            let new = agent::apply(r, kind, &summary, form_url, now);
            applied = true;
            r.reply_needs = needs;
            r.reply_ground = ground;
            if c.ticket.is_some() {
                r.reply_ticket = c.ticket;
            }
            let ev = agent::event(r, kind, &by, &summary, new, now);
            if let Some(s) = new {
                report.updated += 1;
                match s {
                    RemovalStatus::NeedsYou | RemovalStatus::NeedsForm => {
                        report.needs_you.push(r.req.broker_name.clone())
                    }
                    RemovalStatus::Refused => report.refused.push(r.req.broker_name.clone()),
                    RemovalStatus::Failed => report.bounced.push(r.req.broker_name.clone()),
                    RemovalStatus::Completed => report.completed.push(r.req.broker_name.clone()),
                    _ => {}
                }
            }
            st.agent.record(ev);
            if let Some(id) = &j.mail.message_id {
                st.agent.mark_seen(id);
            }
        }
        // Cursor: highest uid such that every uid up to it is handled.
        let mut all: Vec<u32> = jobs
            .iter()
            .map(|j| j.uid)
            .chain(done_uids.iter().copied())
            .collect();
        all.sort_unstable();
        all.dedup();
        done_uids.sort_unstable();
        let mut cursor =
            if st.agent.mailbox_key == mailbox_key && st.agent.uid_validity == Some(uid_validity) {
                st.agent.last_uid
            } else {
                0
            };
        for u in all {
            if done_uids.binary_search(&u).is_ok() {
                cursor = cursor.max(u);
            } else {
                break;
            }
        }
        // Behind the cursor only: the others are fetched again and would be reported twice.
        let ignored = ignored.iter().filter(|u| **u <= cursor).count();
        let verified = jobs.iter().any(|j| !j.mail.auth_failed);
        if st.agent.mailbox_key != mailbox_key || verified {
            st.agent.unverified_ignored = 0;
        }
        if ignored > 0 {
            tracing::warn!(
                ignored,
                "mail ignored: no authentication by the mail provider"
            );
            st.agent.unverified_ignored =
                st.agent.unverified_ignored.saturating_add(ignored as u32);
        }
        st.agent.mailbox_key = mailbox_key.to_string();
        st.agent.uid_validity = Some(uid_validity);
        st.agent.last_uid = cursor;
        st.agent.last_run_at = Some(now);
        st.agent.last_fetched = report.fetched;
        st.agent.last_matched = report.matched;
        st.agent.last_updated = report.updated;
        match &failure {
            Some((uid, e)) => {
                if st.agent.stuck_uid == Some(*uid) {
                    st.agent.stuck_count += 1;
                } else {
                    st.agent.stuck_uid = Some(*uid);
                    st.agent.stuck_count = 1;
                }
                st.agent.last_error = Some(single_line(e, 300));
                report.error = Some(e.clone());
            }
            None => {
                st.agent.stuck_uid = None;
                st.agent.stuck_count = 0;
                st.agent.last_error = None;
            }
        }
        // An acknowledgement changes no status but is worth keeping too (`last_reply_*`).
        if applied {
            self.save(REQUESTS_FILE, &st.requests);
        }
        self.save(AGENT_FILE, &st.agent);
        drop(st);
        self.agent_alerts(&report);
        report
    }

    fn agent_alerts(&self, r: &AgentRunReport) {
        if !r.needs_you.is_empty() {
            self.hooks.alert(PrivacyAlert {
                severity: Severity::Medium,
                title: format!("RGPD : {} organisme(s) attendent ta réponse", r.needs_you.len()),
                message: format!(
                    "{} demande(nt) une pièce d'identité, une information ou un formulaire. L'agent ne répond \
jamais à ta place : lis leur message dans la boîte RGPD. Pour une pièce d'identité ou une information, Parabellum \
prépare une réponse à relire et à envoyer toi-même (Vie privée › Demandes) ; change ensuite le statut.",
                    list_names(&r.needs_you)
                ),
                key: format!("privacy:agent:needs-you:{}", short_hash(&r.needs_you)),
            });
        }
        if !r.refused.is_empty() {
            self.hooks.alert(PrivacyAlert {
                severity: Severity::Medium,
                title: format!("RGPD : {} refus", r.refused.len()),
                message: format!(
                    "{} refuse(nt) l'effacement. Tu peux saisir la CNIL : Parabellum prépare le texte de la \
réclamation (Vie privée › Demandes).",
                    list_names(&r.refused)
                ),
                key: format!("privacy:agent:refused:{}", short_hash(&r.refused)),
            });
        }
        if !r.bounced.is_empty() {
            self.hooks.alert(PrivacyAlert {
                severity: Severity::Low,
                title: format!("RGPD : {} adresse(s) rejetée(s)", r.bounced.len()),
                message: format!(
                    "Le message n'a pas pu être remis à : {}. Passe par leur formulaire ou une autre adresse.",
                    list_names(&r.bounced)
                ),
                key: format!("privacy:agent:bounced:{}", short_hash(&r.bounced)),
            });
        }
    }

    /// Stored identity; masked unless `reveal`.
    pub async fn get_profile(&self, reveal: bool) -> IdentityProfile {
        let st = self.state.lock().await;
        if reveal {
            st.profile.clone()
        } else {
            mask_profile(&st.profile)
        }
    }

    /// Validate and store; returns the masked profile.
    pub async fn set_profile(
        &self,
        profile: IdentityProfile,
    ) -> Result<IdentityProfile, PrivacyError> {
        let p = validate_profile(profile)?;
        let mut st = self.state.lock().await;
        st.profile = p;
        store::save_json(&self.file(PROFILE_FILE), &st.profile)
            .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        self.kick.notify_one();
        Ok(mask_profile(&st.profile))
    }

    /// Brokers of the configured regions from `db/current/privacy/brokers.json`.
    pub async fn brokers(&self, cfg: &Config) -> Vec<BrokerInfo> {
        self.remember_config(cfg);
        match brokers::load(&self.paths.db_current()) {
            Ok(b) => brokers::filter(b, &cfg.data_removal.regions),
            Err(e) => {
                tracing::debug!(error = %e, "no broker list");
                vec![]
            }
        }
    }

    /// Newest first.
    pub async fn requests(&self) -> Vec<RemovalRequest> {
        let st = self.state.lock().await;
        let mut v: Vec<RemovalRequest> =
            st.requests.requests.iter().map(|r| r.req.clone()).collect();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then(a.broker_name.cmp(&b.broker_name))
        });
        v
    }

    pub async fn summary(&self, cfg: &Config) -> RemovalSummary {
        self.remember_config(cfg);
        let now = pb_core::now_ts();
        let d = &cfg.data_removal;
        let st = self.state.lock().await;
        let queued = st
            .requests
            .requests
            .iter()
            .any(|r| requests::wants_initial(r, now) || requests::wants_reminder(r, now));
        let next = (d.enabled && d.send_mode == SendMode::Smtp && queued).then(|| {
            let today = local_day(now);
            st.outbox
                .next_send_at(&today, now, d.max_emails_per_day, next_local_midnight(now))
        });
        requests::summary(&st.requests.requests, now, d.escalate_after_days, next)
    }

    /// Queue requests for every broker of the configured regions (or `broker_ids`) without an open request.
    pub async fn start_removal(
        &self,
        cfg: &Config,
        broker_ids: Option<Vec<String>>,
    ) -> Result<RemovalSummary, PrivacyError> {
        self.remember_config(cfg);
        if !cfg.data_removal.enabled {
            return Err(PrivacyError::Invalid(
                "activez d'abord la suppression des données (data_removal.enabled)".into(),
            ));
        }
        if !profile_ready(&self.state.lock().await.profile) {
            return Err(PrivacyError::Invalid(
                "renseignez d'abord votre identité (nom et adresse e-mail)".into(),
            ));
        }
        let all = brokers::load(&self.paths.db_current()).map_err(PrivacyError::Unavailable)?;
        let list = brokers::filter(all, &cfg.data_removal.regions);
        if let Some(ids) = &broker_ids {
            let unknown: Vec<&String> = ids
                .iter()
                .filter(|i| !list.iter().any(|b| &b.id == *i))
                .collect();
            if !unknown.is_empty() {
                return Err(PrivacyError::NotFound(format!(
                    "organisme(s) inconnu(s) dans les régions choisies : {}",
                    unknown
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        let now = pb_core::now_ts();
        {
            let mut st = self.state.lock().await;
            let new = requests::plan(&st.requests.requests, &list, broker_ids.as_deref(), now);
            tracing::info!(count = new.len(), "GDPR erasure requests queued");
            st.requests.requests.extend(new);
            st.requests.format = 1;
            store::save_json(&self.file(REQUESTS_FILE), &st.requests)
                .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        }
        // First emails leave within seconds, not at the next 10-minute pass.
        self.kick.notify_one();
        Ok(self.summary(cfg).await)
    }

    pub async fn update_request(
        &self,
        id: &str,
        status: RemovalStatus,
        note: Option<String>,
    ) -> Result<RemovalRequest, PrivacyError> {
        let reminder_days = self.last_config().data_removal.reminder_after_days;
        let mut st = self.state.lock().await;
        let r = st
            .requests
            .requests
            .iter_mut()
            .find(|r| r.req.id == id)
            .ok_or_else(|| PrivacyError::NotFound(format!("demande {id} introuvable")))?;
        requests::apply_user_update(r, status, note, pb_core::now_ts(), reminder_days);
        let out = r.req.clone();
        store::save_json(&self.file(REQUESTS_FILE), &st.requests)
            .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        Ok(out)
    }

    /// Form filling: your choices and counters (`forms.json`).
    pub async fn forms_settings(&self) -> forms::FormsFile {
        self.state.lock().await.forms.clone()
    }

    /// Turn form filling on or off and set, per broker, the data classes allowed on top of name and email.
    /// Turning it on also lifts a pause.
    pub async fn set_forms_settings(
        &self,
        enabled: bool,
        allowed: BTreeMap<String, std::collections::BTreeSet<pb_core::model::DataClass>>,
    ) -> Result<forms::FormsFile, PrivacyError> {
        if allowed.len() > 2000 || allowed.keys().any(|k| k.is_empty() || k.len() > 128) {
            return Err(PrivacyError::Invalid(
                "choix par organisme invalides".into(),
            ));
        }
        let mut st = self.state.lock().await;
        if enabled && !st.forms.enabled {
            st.forms.resume();
        }
        st.forms.enabled = enabled;
        st.forms.allowed = allowed.into_iter().filter(|(_, c)| !c.is_empty()).collect();
        if !enabled {
            st.form_plans.clear();
        }
        store::save_json(&self.file(FORMS_FILE), &st.forms)
            .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        Ok(st.forms.clone())
    }

    /// Lift a pause (after failures or a page that left its verified origins).
    pub async fn resume_forms(&self) -> Result<(), PrivacyError> {
        let mut st = self.state.lock().await;
        st.forms.resume();
        store::save_json(&self.file(FORMS_FILE), &st.forms)
            .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))
    }

    /// Why this request's web form is left to you, if it is. Issues no plan and reveals no value.
    pub async fn form_check(&self, id: &str) -> Result<(), PrivacyError> {
        self.make_plan(id, false).await.map(drop)
    }

    /// The plan for this request's web form, or why it is left to you (see [`forms::plan`]).
    pub async fn form_plan(&self, id: &str) -> Result<forms::FormPlan, PrivacyError> {
        self.make_plan(id, true).await
    }

    /// `issue`: remember the plan, so that the app's result for it is accepted.
    async fn make_plan(&self, id: &str, issue: bool) -> Result<forms::FormPlan, PrivacyError> {
        let brokers = brokers::load(&self.paths.db_current()).map_err(PrivacyError::Unavailable)?;
        let day = local_day(pb_core::now_ts());
        let mut st = self.state.lock().await;
        let r = st
            .requests
            .requests
            .iter()
            .find(|r| r.req.id == id)
            .ok_or_else(|| PrivacyError::NotFound(format!("demande {id} introuvable")))?;
        let plan = forms::plan(&st.forms, r, &brokers, &st.profile, &day)
            .map_err(|e| PrivacyError::Invalid(e.to_string()))?;
        if issue {
            st.form_plans.insert(id.to_string(), plan.clone());
        }
        Ok(plan)
    }

    /// What the app did with a plan: checked against the plan the daemon issued, applied to the request,
    /// written to the audit log.
    pub async fn form_result(
        &self,
        res: forms::FormResult,
    ) -> Result<(forms::Outcome, RemovalRequest), PrivacyError> {
        let reminder_days = self.last_config().data_removal.reminder_after_days;
        let now = pb_core::now_ts();
        let day = local_day(now);
        let mut st = self.state.lock().await;
        let plan = st
            .form_plans
            .remove(&res.request_id)
            .filter(|p| p.recipe_hash == res.recipe_hash)
            .ok_or_else(|| {
                PrivacyError::Invalid("aucun formulaire en cours pour cette demande".into())
            })?;
        let State {
            requests, forms: f, ..
        } = &mut *st;
        let r = requests
            .requests
            .iter_mut()
            .find(|r| r.req.id == plan.request_id)
            .ok_or_else(|| {
                PrivacyError::NotFound(format!("demande {} introuvable", plan.request_id))
            })?;
        if r.req.status != RemovalStatus::NeedsForm {
            return Err(PrivacyError::Invalid(
                "cette demande n'attend plus de formulaire".into(),
            ));
        }
        let (outcome, _) = forms::apply(f, r, &plan, &res, now, &day, reminder_days);
        let out = r.req.clone();
        let entry = forms::audit_entry(&plan, &res, outcome, now);
        if let Err(e) = forms::append_audit(&self.file(FORM_AUDIT_FILE), &entry) {
            tracing::error!(error = %e, "cannot append to the form audit log");
        }
        let saved = store::save_json(&self.file(FORMS_FILE), &st.forms)
            .and_then(|()| store::save_json(&self.file(REQUESTS_FILE), &st.requests));
        drop(st);
        // Alert even when the state could not be written: the page or the broker still needs a look.
        if let Some(alert) = form_alert(&plan, &res, outcome) {
            self.hooks.alert(alert);
        }
        saved.map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        Ok((outcome, out))
    }

    /// The email to send now for this request: first letter, reminder when overdue, or a fixed-text reply
    /// ([`replies`]) when the organisation asks for something or refuses. In drafts mode, handing it out
    /// marks a queued request `draft_ready`; a reply changes nothing.
    pub async fn draft(&self, cfg: &Config, id: &str) -> Result<MailDraft, PrivacyError> {
        self.remember_config(cfg);
        let now = pb_core::now_ts();
        let mut st = self.state.lock().await;
        if !profile_ready(&st.profile) {
            return Err(PrivacyError::Invalid(
                "renseignez d'abord votre identité (nom et adresse e-mail)".into(),
            ));
        }
        let idx = st
            .requests
            .requests
            .iter()
            .position(|r| r.req.id == id)
            .ok_or_else(|| PrivacyError::NotFound(format!("demande {id} introuvable")))?;
        let r = &st.requests.requests[idx];
        let language = &cfg.data_removal.language;
        let letter = |kind| compose(&st.profile, r, kind, language);
        // `None` unless they asked for something or refused: those statuses are errors below.
        let reply = compose_reply(&st.profile, r, language);
        let is_reply = reply.is_some();
        let mail = match reply {
            Some(m) => m,
            None => match r.req.status {
                RemovalStatus::Queued | RemovalStatus::DraftReady | RemovalStatus::Failed => {
                    letter(LetterKind::Initial)
                }
                RemovalStatus::Sent if requests::is_overdue(r, now) => letter(LetterKind::Reminder),
                RemovalStatus::Sent => letter(LetterKind::Initial),
                RemovalStatus::Reminded | RemovalStatus::Escalated => letter(LetterKind::Reminder),
                RemovalStatus::NeedsForm => {
                    return Err(PrivacyError::Invalid(match &r.req.opt_out_url {
                        Some(u) => format!("cet organisme n'accepte que son formulaire web : {u}"),
                        None => "cet organisme n'accepte que son formulaire web".into(),
                    }))
                }
                RemovalStatus::Completed | RemovalStatus::Refused => {
                    return Err(PrivacyError::Invalid("demande close".into()))
                }
                RemovalStatus::NeedsYou => {
                    return Err(PrivacyError::Invalid(
                        "l'organisme a répondu et attend une réponse de ta part : \
lis son message, réponds-lui toi-même, puis change le statut de la demande"
                            .into(),
                    ))
                }
            },
        };
        let to = r.req.broker_email.clone().ok_or_else(|| {
            PrivacyError::Invalid("aucune adresse e-mail pour cet organisme".into())
        })?;
        let drafted =
            r.req.status == RemovalStatus::Queued && cfg.data_removal.send_mode == SendMode::Drafts;
        if drafted || (is_reply && !r.reply_drafted) {
            let r = &mut st.requests.requests[idx];
            if drafted {
                r.req.status = RemovalStatus::DraftReady;
            }
            r.reply_drafted |= is_reply;
            store::save_json(&self.file(REQUESTS_FILE), &st.requests)
                .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        }
        Ok(MailDraft {
            request_id: id.to_string(),
            to,
            subject: mail.subject,
            body: mail.body,
        })
    }

    pub async fn complaint(&self, cfg: &Config, id: &str) -> Result<ComplaintDraft, PrivacyError> {
        self.remember_config(cfg);
        let st = self.state.lock().await;
        if !profile_ready(&st.profile) {
            return Err(PrivacyError::Invalid(
                "renseignez d'abord votre identité (nom et adresse e-mail)".into(),
            ));
        }
        let r = st
            .requests
            .requests
            .iter()
            .find(|r| r.req.id == id)
            .ok_or_else(|| PrivacyError::NotFound(format!("demande {id} introuvable")))?;
        let french = st.profile.country.is_empty() || st.profile.country.eq_ignore_ascii_case("FR");
        let lang = if french || cfg.data_removal.language == "fr" {
            Lang::Fr
        } else {
            Lang::En
        };
        let (authority, url, text) =
            letters::complaint(&st.profile, &r.req, r.website.as_deref(), lang);
        Ok(ComplaintDraft {
            authority,
            url,
            text,
        })
    }

    pub async fn breaches(&self) -> Vec<BreachFinding> {
        let st = self.state.lock().await;
        sorted_findings(&st.breaches.findings)
    }

    pub async fn check_breaches(&self, cfg: &Config) -> Result<Vec<BreachFinding>, PrivacyError> {
        self.remember_config(cfg);
        let b = &cfg.breach;
        let mut emails: Vec<String> = Vec::new();
        for e in &b.emails {
            let e = e.trim().to_ascii_lowercase();
            if is_email(&e) && !emails.contains(&e) {
                emails.push(e);
            }
        }
        if emails.is_empty() {
            return Err(PrivacyError::Invalid(
                "aucune adresse à surveiller (breach.emails)".into(),
            ));
        }
        let pause = match b.provider {
            pb_core::config::BreachProvider::Hibp => Duration::from_millis(6500),
            pb_core::config::BreachProvider::XposedOrNot => Duration::from_millis(1500),
        };
        let mut results: Vec<(String, Vec<breach::Hit>)> = Vec::new();
        let mut error: Option<String> = None;
        for (i, e) in emails.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(pause).await;
            }
            match breach::lookup(b.provider, e, b.hibp_api_key.as_deref(), &self.endpoints).await {
                Ok(h) => results.push((e.clone(), h)),
                Err(err) => {
                    error = Some(err.to_string());
                    break;
                }
            }
        }
        if results.is_empty() {
            return Err(PrivacyError::Unavailable(
                error.unwrap_or_else(|| "aucun résultat".into()),
            ));
        }
        let now = pb_core::now_ts();
        let (findings, new) = {
            let mut st = self.state.lock().await;
            let new = merge_findings(&mut st.breaches.findings, &results, now);
            if error.is_none() {
                st.breaches.last_check = now;
            }
            st.breaches.checked.retain(|e, _| emails.contains(e));
            for (e, _) in &results {
                st.breaches.checked.insert(
                    e.clone(),
                    LeakCheck {
                        at: now,
                        provider: b.provider,
                    },
                );
            }
            st.breaches.format = 1;
            self.save(BREACHES_FILE, &st.breaches);
            (st.breaches.findings.clone(), new)
        };
        if !new.is_empty() {
            let passwords = new
                .iter()
                .any(|f| breach::exposes_passwords(&f.data_classes));
            let lines: Vec<String> = new
                .iter()
                .take(15)
                .map(|f| {
                    let mut l = format!("{} : {}", f.email, f.breach);
                    if let Some(d) = &f.breach_date {
                        l.push_str(&format!(" ({d})"));
                    }
                    if !f.data_classes.is_empty() {
                        l.push_str(&format!(" — {}", f.data_classes.join(", ")));
                    }
                    l
                })
                .collect();
            let mut message = lines.join("\n");
            if new.len() > 15 {
                message.push_str(&format!("\n… et {} autre(s)", new.len() - 15));
            }
            if passwords {
                message.push_str(
                    "\nDes mots de passe ont fuité : changez-les sur ces sites et partout où vous les avez réutilisés, \
puis activez la double authentification.",
                );
            }
            self.hooks.alert(PrivacyAlert {
                severity: if passwords {
                    Severity::High
                } else {
                    Severity::Medium
                },
                title: format!("Fuite de données : {} nouvelle(s) exposition(s)", new.len()),
                message,
                key: format!(
                    "privacy:breach:{}",
                    short_hash(
                        &new.iter()
                            .map(|f| format!("{}|{}", f.email, f.breach))
                            .collect::<Vec<_>>()
                    )
                ),
            });
        }
        if let Some(e) = error {
            tracing::warn!(error = %e, "breach check incomplete");
        }
        Ok(sorted_findings(&findings))
    }

    /// Record that you settled a leak, or take it back. Nothing verifies it.
    pub async fn set_breach_handled(
        &self,
        email: &str,
        breach: &str,
        handled: bool,
    ) -> Result<Vec<BreachFinding>, PrivacyError> {
        let mut st = self.state.lock().await;
        let mut next = st.breaches.clone();
        let f = next
            .findings
            .iter_mut()
            .find(|f| f.email.eq_ignore_ascii_case(email.trim()) && f.breach == breach)
            .ok_or_else(|| PrivacyError::NotFound("fuite inconnue".into()))?;
        f.handled_at = handled.then(pb_core::now_ts);
        f.new &= !handled;
        store::save_json(&self.file(BREACHES_FILE), &next)
            .map_err(|e| PrivacyError::Failed(format!("enregistrement impossible : {e}")))?;
        st.breaches = next;
        Ok(sorted_findings(&st.breaches.findings))
    }

    /// What can be found about you, from the stored state only (docs/VISIBILITY.md).
    pub async fn visibility(&self, cfg: &Config) -> VisibilityReport {
        self.remember_config(cfg);
        let brokers = brokers::load(&self.paths.db_current())
            .ok()
            .filter(|l| !l.is_empty())
            .map(|l| brokers::filter(l, &cfg.data_removal.regions));
        let st = self.state.lock().await;
        visibility::report(&visibility::Input {
            config: cfg,
            profile: &st.profile,
            breaches: &st.breaches,
            requests: &st.requests.requests,
            brokers: brokers.as_deref(),
            now: pb_core::now_ts(),
        })
    }

    pub async fn aliases(&self) -> Vec<EmailAlias> {
        let st = self.state.lock().await;
        let mut v = st.aliases.aliases.clone();
        v.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        v
    }

    pub async fn create_alias(
        &self,
        cfg: &Config,
        label: &str,
    ) -> Result<EmailAlias, PrivacyError> {
        self.remember_config(cfg);
        let alias = aliases::create(&cfg.aliases, label, pb_core::now_ts())
            .await
            .map_err(PrivacyError::Failed)?;
        let mut st = self.state.lock().await;
        st.aliases.format = 1;
        st.aliases
            .aliases
            .retain(|a| !(a.provider == alias.provider && a.id == alias.id));
        st.aliases.aliases.push(alias.clone());
        self.save(ALIASES_FILE, &st.aliases);
        Ok(alias)
    }
}

fn list_names(names: &[String]) -> String {
    let mut v: Vec<&str> = names.iter().map(String::as_str).take(10).collect();
    v.sort_unstable();
    let mut s = v.join(", ");
    if names.len() > 10 {
        s.push_str(&format!(" et {} autre(s)", names.len() - 10));
    }
    s
}

fn compose(
    p: &IdentityProfile,
    r: &StoredRequest,
    kind: LetterKind,
    language: &str,
) -> OutgoingMail {
    let lang = letter_language(r, language);
    let l = match kind {
        LetterKind::Initial => letters::erasure(p, &r.req.broker_name, lang),
        LetterKind::Reminder => letters::reminder(
            p,
            &r.req.broker_name,
            r.req.sent_at.unwrap_or(r.req.created_at),
            lang,
        ),
    };
    outgoing(r, l, lang)
}

/// The fixed-text reply to the last answer, when there is one ([`replies::reply`]).
fn compose_reply(p: &IdentityProfile, r: &StoredRequest, language: &str) -> Option<OutgoingMail> {
    let lang = letter_language(r, language);
    replies::reply(p, r, lang).map(|l| outgoing(r, l, lang))
}

fn letter_language(r: &StoredRequest, language: &str) -> Lang {
    letters::language_for(
        language,
        &r.region,
        r.req.broker_email.as_deref(),
        r.website.as_deref(),
    )
}

/// Addressed to the broker's known address, whoever wrote last, with our reference: it lets the mail agent
/// find the request this broker's answer belongs to.
fn outgoing(r: &StoredRequest, l: letters::Letter, lang: Lang) -> OutgoingMail {
    let reference = agent::reference(&r.req.id);
    let subject = match lang {
        Lang::Fr => format!("{} [Réf. {reference}]", l.subject),
        Lang::En => format!("{} [Ref. {reference}]", l.subject),
    };
    OutgoingMail {
        to: r.req.broker_email.clone().unwrap_or_default(),
        subject,
        body: l.body,
        message_id: None,
    }
}

/// Every letter we may have sent for this request (subject and body), to recognise it quoted in an answer.
fn own_letters_of(p: &IdentityProfile, r: &StoredRequest) -> Vec<String> {
    let mut v = Vec::new();
    for kind in [LetterKind::Initial, LetterKind::Reminder] {
        for language in ["fr", "en"] {
            let m = compose(p, r, kind, language);
            v.push(format!("{}\n{}", m.subject, m.body));
        }
    }
    // The reply handed out for the previous answer (its facts are kept until the next one is applied).
    let answers = [
        (RemovalStatus::NeedsYou, ReplyKind::IdentityRequested),
        (RemovalStatus::NeedsYou, ReplyKind::InfoRequested),
        (RemovalStatus::Refused, ReplyKind::Refused),
    ];
    for (status, answer) in answers.into_iter().filter(|_| r.reply_drafted) {
        let mut then = r.clone();
        then.req.status = status;
        then.req.last_reply_kind = Some(answer);
        for language in ["fr", "en"] {
            let reply = compose_reply(p, &then, language);
            v.extend(reply.map(|m| format!("{}\n{}", m.subject, m.body)));
        }
    }
    v.dedup(); // a broker outside France gets the English letter either way
    v
}

/// Merge lookup results; returns the findings seen for the first time (flag `new` reset on the others).
/// New ones first, then the most recent.
fn sorted_findings(l: &[BreachFinding]) -> Vec<BreachFinding> {
    let mut v = l.to_vec();
    v.sort_by(|a, b| {
        b.new
            .cmp(&a.new)
            .then(b.first_seen.cmp(&a.first_seen))
            .then(a.email.cmp(&b.email))
    });
    v
}

fn merge_findings(
    findings: &mut Vec<BreachFinding>,
    results: &[(String, Vec<breach::Hit>)],
    now: i64,
) -> Vec<BreachFinding> {
    for f in findings.iter_mut() {
        f.new = false;
    }
    let mut seen: HashSet<(String, String)> = findings
        .iter()
        .map(|f| (f.email.to_ascii_lowercase(), f.breach.to_lowercase()))
        .collect();
    let mut new = Vec::new();
    for (email, hits) in results {
        for h in hits {
            let key = (email.to_ascii_lowercase(), h.breach.to_lowercase());
            if let Some(f) = findings
                .iter_mut()
                .find(|f| (f.email.to_ascii_lowercase(), f.breach.to_lowercase()) == key)
            {
                if f.breach_date.is_none() {
                    f.breach_date = h.date.clone();
                }
                let serious = |c: &[String]| {
                    (
                        breach::exposes_passwords(c),
                        visibility::exposes_lasting_data(c),
                    )
                };
                let before = serious(&f.data_classes);
                for c in &h.data_classes {
                    if !f.data_classes.iter().any(|x| x.eq_ignore_ascii_case(c)) {
                        f.data_classes.push(c.clone());
                    }
                }
                // Settled before anyone knew that this leaked too.
                let after = serious(&f.data_classes);
                if (after.0 && !before.0) || (after.1 && !before.1) {
                    f.handled_at = None;
                }
                continue;
            }
            if !seen.insert(key) {
                continue;
            }
            let f = BreachFinding {
                email: email.clone(),
                breach: h.breach.clone(),
                breach_date: h.date.clone(),
                data_classes: h.data_classes.clone(),
                first_seen: now,
                new: true,
                handled_at: None,
            };
            new.push(f.clone());
            findings.push(f);
        }
    }
    new
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stored_url_tests {
    use super::*;

    struct NoHooks;

    impl PrivacyHooks for NoHooks {
        fn alert(&self, _: PrivacyAlert) {}
    }

    fn stored(id: &str, url: &str, source: Option<&str>, replied: bool) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "broker_id": "acme",
            "broker_name": "Acme",
            "broker_email": "privacy@acme.example",
            "status": "needs_form",
            "created_at": 1,
            "opt_out_url": url,
            "form_source": source,
            "last_reply_at": replied.then_some(2),
        })
    }

    #[tokio::test]
    async fn stored_form_urls_are_checked_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(dir.path());
        let odd = "https://evil.example\\.acme.example/f";
        let file = serde_json::json!({ "format": 1, "requests": [
            stored("a", odd, Some("mail_message_id"), true),
            stored("b", odd, None, true),
            stored("c", "https://WWW.acme.example/f", Some("mail_reference"), true),
            stored("d", "https://forms.other.example/f", None, false),
        ]});
        let path = paths.privacy_dir().join(REQUESTS_FILE);
        store::save_json(&path, &file).unwrap();
        let svc = PrivacyService::new(paths, Arc::new(NoHooks));
        let urls: BTreeMap<String, Option<String>> = svc
            .requests()
            .await
            .into_iter()
            .map(|r| (r.id, r.opt_out_url))
            .collect();
        assert_eq!(urls["a"], None);
        assert_eq!(urls["b"], None);
        assert_eq!(urls["c"].as_deref(), Some("https://www.acme.example/f"));
        assert_eq!(urls["d"], None);
        let saved = std::fs::read_to_string(path).unwrap();
        assert!(!saved.contains("evil.example"));
    }
}
