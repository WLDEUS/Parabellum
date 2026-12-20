//! Broker web forms: decides whether Parabellum may fill and submit one, with what, and records what was sent.
//!
//! ```text
//! request needs_form ──> plan(): provenance + signed origin allowlist + recipe + your data choices + rate limits
//!   ──> FormPlan (the app fills it in a throwaway web view, as you) ──> review, or automatic once you confirmed
//!   this broker's recipe ──> FormResult ──> verify(): still on an allowed origin, success marker seen
//!   ──> request sent (deadline starts) + one audit line
//! ```
//!
//! Rules, whatever a page or a message says:
//! * a form is filled only on an origin listed for that broker in the **signed** broker list, compared exactly
//!   (scheme, host, port); a link from an email must also be tied to the request by our Message-ID or the
//!   `PB-` reference (a domain-only match is not enough), and the email must have passed DKIM/DMARC (the mail
//!   agent drops the others before this point);
//! * field values come only from your identity profile, through the signed recipe; name and contact email by
//!   default, phone, postal address and birth date only for the brokers where you allowed them. Nothing from
//!   a broker's message or the local model ever becomes a value;
//! * the first submission to a broker, and any submission after its recipe changed, waits for your review;
//! * at most [`MAX_PER_DAY`] submissions a day, never twice for the same request, and everything stops after
//!   [`MAX_FAILURES_IN_A_ROW`] failures or as soon as a page leaves the allowed origins.
//!
//! The daemon never opens the page: it only builds the plan and checks the result. This module does no I/O
//! except [`append_audit`].

use crate::requests::StoredRequest;
use pb_core::model::{
    BrokerInfo, DataClass, FieldFill, FormRecipe, IdentityKey, IdentityProfile, RemovalStatus,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Submissions per local day, all brokers together.
pub const MAX_PER_DAY: u32 = 10;
/// Failed submissions in a row before form filling pauses until you resume it.
pub const MAX_FAILURES_IN_A_ROW: u32 = 2;
/// Data classes every form may receive without a per-broker choice.
pub const DEFAULT_CLASSES: [DataClass; 2] = [DataClass::Name, DataClass::Email];
/// Limits on a signed recipe (anything larger is dropped when the list is loaded).
pub const MAX_FIELDS: usize = 30;
pub const MAX_ORIGINS: usize = 4;
const MAX_SELECTOR: usize = 200;
const MAX_TEXT: usize = 200;
const MAX_VALUE: usize = 300;
/// Submissions kept in `forms.json` (the audit log keeps everything).
const MAX_HISTORY: usize = 1000;

/// Where the form's URL came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormSource {
    /// `opt_out_url` of the signed broker list.
    SignedList,
    /// A broker's authenticated answer that quotes our Message-ID.
    MailMessageId,
    /// A broker's authenticated answer with our `PB-` reference, from the broker's site.
    MailReference,
    /// A broker's authenticated answer matched by its domain alone: never enough to act on.
    MailDomain,
}

impl FormSource {
    fn trusted(self) -> bool {
        !matches!(self, Self::MailDomain)
    }
}

/// How the app runs a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormMode {
    /// Filled, then shown to you with a screenshot; sent when you press Send.
    Review,
    /// Sent without review: you confirmed this broker's current recipe before.
    Auto,
    /// The page has a CAPTCHA: filled, then opened for you to solve and send.
    Handoff,
}

/// One field as the app must fill it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedField {
    pub selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IdentityKey>,
    pub fill: PlannedValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedValue {
    Text(String),
    Check,
    Choice(String),
}

/// Everything the app needs to fill one form, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormPlan {
    pub request_id: String,
    pub broker_id: String,
    pub broker_name: String,
    pub url: String,
    /// Every navigation, redirect and the form's `action` must stay on one of these (exact origins).
    pub origins: Vec<String>,
    pub source: FormSource,
    pub mode: FormMode,
    pub fields: Vec<PlannedField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_path: Option<String>,
    /// Fingerprint of the recipe and origins (what you confirm).
    pub recipe_hash: String,
}

/// Why a form is left to you.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Disabled,
    Paused(String),
    NotAForm,
    NoUrl,
    UnknownBroker,
    NoRecipe,
    BadUrl,
    OriginNotAllowed(String),
    WeakProvenance,
    DataNotAllowed(DataClass),
    MissingValue(IdentityKey),
    DailyLimit,
    AlreadySubmitted,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "le remplissage des formulaires est désactivé"),
            Self::Paused(why) => write!(f, "remplissage en pause : {why}"),
            Self::NotAForm => write!(f, "cette demande n'attend pas de formulaire"),
            Self::NoUrl => write!(f, "aucune adresse de formulaire"),
            Self::UnknownBroker => write!(f, "organisme absent de la liste signée"),
            Self::NoRecipe => write!(f, "aucune recette vérifiée pour ce formulaire"),
            Self::BadUrl => write!(f, "adresse de formulaire invalide (https uniquement)"),
            Self::OriginNotAllowed(o) => {
                write!(f, "{o} n'est pas une adresse vérifiée pour cet organisme")
            }
            Self::WeakProvenance => write!(
                f,
                "lien reçu par un message rattaché seulement par son domaine : à vérifier par toi"
            ),
            Self::DataNotAllowed(c) => {
                write!(
                    f,
                    "le formulaire demande {} : non autorisé pour cet organisme",
                    class_label(*c)
                )
            }
            Self::MissingValue(k) => {
                write!(f, "valeur absente de ton identité : {}", key_label(*k))
            }
            Self::DailyLimit => write!(f, "limite de {MAX_PER_DAY} formulaires par jour atteinte"),
            Self::AlreadySubmitted => write!(f, "formulaire déjà envoyé pour cette demande"),
        }
    }
}

fn class_label(c: DataClass) -> &'static str {
    match c {
        DataClass::Name => "ton nom",
        DataClass::Email => "ton adresse email",
        DataClass::Phone => "ton téléphone",
        DataClass::Address => "ton adresse postale",
        DataClass::BirthDate => "ta date de naissance",
    }
}

fn key_label(k: IdentityKey) -> &'static str {
    match k {
        IdentityKey::FullName => "nom complet",
        IdentityKey::FirstName => "prénom (nom complet en deux mots)",
        IdentityKey::LastName => "nom de famille (nom complet en deux mots)",
        IdentityKey::Email => "adresse email",
        IdentityKey::Phone => "téléphone",
        IdentityKey::PostalAddress => "adresse postale",
        IdentityKey::Country => "pays",
        IdentityKey::BirthDate => "date de naissance",
    }
}

/// One submission (for the daily limit and "never twice").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    pub ts: i64,
    /// Local day `YYYY-MM-DD`.
    pub day: String,
    pub request_id: String,
    pub broker_id: String,
    pub ok: bool,
}

/// `forms.json` (root-only, in the privacy directory): your choices and the counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormsFile {
    pub format: u32,
    /// Off until you turn it on.
    pub enabled: bool,
    /// Broker id -> fingerprint of the recipe you confirmed. A changed recipe needs a new review.
    pub confirmed: BTreeMap<String, String>,
    /// Broker id -> data classes allowed on top of [`DEFAULT_CLASSES`].
    pub allowed: BTreeMap<String, BTreeSet<DataClass>>,
    pub submissions: Vec<Submission>,
    pub failures_in_a_row: u32,
    /// Set after repeated failures or a page leaving its origins; cleared when you resume.
    pub paused: Option<String>,
}

impl FormsFile {
    pub fn submitted_today(&self, day: &str) -> u32 {
        self.submissions.iter().filter(|s| s.day == day).count() as u32
    }

    pub fn classes_for(&self, broker_id: &str) -> BTreeSet<DataClass> {
        let mut c: BTreeSet<DataClass> = DEFAULT_CLASSES.into_iter().collect();
        if let Some(extra) = self.allowed.get(broker_id) {
            c.extend(extra.iter().copied());
        }
        c
    }

    pub fn record(&mut self, s: Submission) {
        if s.ok {
            self.failures_in_a_row = 0;
        } else {
            self.failures_in_a_row += 1;
            if self.failures_in_a_row >= MAX_FAILURES_IN_A_ROW && self.paused.is_none() {
                self.paused = Some(format!("{MAX_FAILURES_IN_A_ROW} échecs de suite"));
            }
        }
        self.submissions.push(s);
        if self.submissions.len() > MAX_HISTORY {
            let drop = self.submissions.len() - MAX_HISTORY;
            self.submissions.drain(..drop);
        }
    }

    pub fn resume(&mut self) {
        self.paused = None;
        self.failures_in_a_row = 0;
    }
}

/// `https://host[:port]` of an https URL with a domain host (no IP, no user info); the port is kept only
/// when it is not 443. International names come out in their ASCII (punycode) form, so a look-alike never
/// equals a listed origin.
pub fn origin_of(url: &str) -> Option<String> {
    if url.len() > 2048 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let u = reqwest::Url::parse(url).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    u.domain()?; // None for IP addresses
    Some(u.origin().ascii_serialization())
}

/// An allowlist entry: exactly an origin (`https://host` or `https://host:port`, lowercase, no path).
pub fn parse_origin(s: &str) -> Option<String> {
    let s = s.trim();
    let o = origin_of(s)?;
    (o == s.trim_end_matches('/') && o == s.to_ascii_lowercase().trim_end_matches('/')).then_some(o)
}

/// `true` when `url` is on one of `origins`, compared exactly.
pub fn origin_allowed(url: &str, origins: &[String]) -> bool {
    origin_of(url).is_some_and(|o| origins.contains(&o))
}

fn clean_text(s: &str, max: usize) -> Option<String> {
    let t: String = s.trim().to_string();
    (!t.is_empty() && t.chars().count() <= max && !t.chars().any(char::is_control)).then_some(t)
}

/// Normalise the form part of a signed broker entry: invalid origins dropped; the recipe kept only when the
/// broker has at least one origin and the recipe is entirely well formed (no partial recipes).
pub fn sanitize(b: &mut BrokerInfo) {
    let mut origins: Vec<String> = b
        .form_origins
        .iter()
        .filter_map(|o| parse_origin(o))
        .collect();
    origins.sort();
    origins.dedup();
    origins.truncate(MAX_ORIGINS);
    b.form_origins = origins;
    if b.form_origins.is_empty() {
        b.form_recipe = None;
        return;
    }
    if let Some(r) = b.form_recipe.take() {
        b.form_recipe = sanitize_recipe(r);
    }
}

fn sanitize_recipe(mut r: FormRecipe) -> Option<FormRecipe> {
    if r.fields.is_empty() || r.fields.len() > MAX_FIELDS {
        return None;
    }
    for f in &mut r.fields {
        f.selector = clean_text(&f.selector, MAX_SELECTOR)?;
        if let FieldFill::Choice(c) = &mut f.fill {
            *c = clean_text(c, MAX_TEXT)?;
        }
    }
    r.submit = match r.submit {
        Some(s) => Some(clean_text(&s, MAX_SELECTOR)?),
        None => None,
    };
    r.success_text = match r.success_text {
        Some(s) => Some(clean_text(&s, MAX_TEXT)?),
        None => None,
    };
    r.success_path = match r.success_path {
        Some(p) if p.starts_with('/') => Some(clean_text(&p, MAX_TEXT)?),
        Some(_) => return None,
        None => None,
    };
    // Success must be observable, unless you finish the form yourself.
    if r.success_text.is_none() && r.success_path.is_none() && !r.captcha {
        return None;
    }
    Some(r)
}

/// Fingerprint of what you confirm for a broker: its origins and recipe.
pub fn recipe_hash(origins: &[String], recipe: &FormRecipe) -> String {
    let doc = serde_json::json!({ "origins": origins, "recipe": recipe });
    hex::encode(sha2::Sha256::digest(doc.to_string().as_bytes()))
}

fn one_line(s: &str) -> String {
    s.split(['\n', '\r'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE)
        .collect()
}

/// The value of `key` in your profile. First and last name only when the full name is exactly two words
/// (anything else is ambiguous: the form is left to you).
pub fn identity_value(p: &IdentityProfile, key: IdentityKey) -> Option<String> {
    let words: Vec<&str> = p.full_name.split_whitespace().collect();
    let v = match key {
        IdentityKey::FullName => words.join(" "),
        IdentityKey::FirstName => match words[..] {
            [first, _] => first.to_string(),
            _ => return None,
        },
        IdentityKey::LastName => match words[..] {
            [_, last] => last.to_string(),
            _ => return None,
        },
        IdentityKey::Email => p.emails.first().cloned().unwrap_or_default(),
        IdentityKey::Phone => p.phones.first().cloned().unwrap_or_default(),
        IdentityKey::PostalAddress => p.postal_address.clone(),
        IdentityKey::Country => p.country.clone(),
        IdentityKey::BirthDate => p.birth_date.clone(),
    };
    let v = one_line(&v);
    (!v.is_empty()).then_some(v)
}

/// Provenance of the request's current form URL: the signed list when it is the listed `opt_out_url`,
/// otherwise what the mail agent recorded.
pub fn source_of(r: &StoredRequest, broker: &BrokerInfo) -> Option<FormSource> {
    let url = r.req.opt_out_url.as_deref()?;
    if broker.opt_out_url.as_deref() == Some(url) {
        return Some(FormSource::SignedList);
    }
    r.form_source.filter(|s| *s != FormSource::SignedList)
}

/// Decide whether this request's form may be filled, and with what. `day` is the local day of `now`.
pub fn plan(
    file: &FormsFile,
    r: &StoredRequest,
    brokers: &[BrokerInfo],
    profile: &IdentityProfile,
    day: &str,
) -> Result<FormPlan, Refusal> {
    if !file.enabled {
        return Err(Refusal::Disabled);
    }
    if let Some(p) = &file.paused {
        return Err(Refusal::Paused(p.clone()));
    }
    if r.req.status != RemovalStatus::NeedsForm {
        return Err(Refusal::NotAForm);
    }
    let url = r.req.opt_out_url.clone().ok_or(Refusal::NoUrl)?;
    let broker = brokers
        .iter()
        .find(|b| b.id == r.req.broker_id)
        .ok_or(Refusal::UnknownBroker)?;
    let recipe = broker.form_recipe.as_ref().ok_or(Refusal::NoRecipe)?;
    let origin = origin_of(&url).ok_or(Refusal::BadUrl)?;
    if !broker.form_origins.contains(&origin) {
        return Err(Refusal::OriginNotAllowed(origin));
    }
    let source = source_of(r, broker).ok_or(Refusal::WeakProvenance)?;
    if !source.trusted() {
        return Err(Refusal::WeakProvenance);
    }
    if file
        .submissions
        .iter()
        .any(|s| s.ok && s.request_id == r.req.id)
    {
        return Err(Refusal::AlreadySubmitted);
    }
    if file.submitted_today(day) >= MAX_PER_DAY {
        return Err(Refusal::DailyLimit);
    }
    let classes = file.classes_for(&broker.id);
    let mut fields = Vec::with_capacity(recipe.fields.len());
    for f in &recipe.fields {
        let (key, fill) = match &f.fill {
            FieldFill::Identity(k) => {
                if !classes.contains(&k.class()) {
                    return Err(Refusal::DataNotAllowed(k.class()));
                }
                let v = identity_value(profile, *k).ok_or(Refusal::MissingValue(*k))?;
                (Some(*k), PlannedValue::Text(v))
            }
            FieldFill::Check => (None, PlannedValue::Check),
            FieldFill::Choice(c) => (None, PlannedValue::Choice(c.clone())),
        };
        fields.push(PlannedField {
            selector: f.selector.clone(),
            key,
            fill,
        });
    }
    let hash = recipe_hash(&broker.form_origins, recipe);
    let mode = if recipe.captcha {
        FormMode::Handoff
    } else if file.confirmed.get(&broker.id) == Some(&hash) {
        FormMode::Auto
    } else {
        FormMode::Review
    };
    Ok(FormPlan {
        request_id: r.req.id.clone(),
        broker_id: broker.id.clone(),
        broker_name: broker.name.clone(),
        url,
        origins: broker.form_origins.clone(),
        source,
        mode,
        fields,
        submit: recipe.submit.clone(),
        success_text: recipe.success_text.clone(),
        success_path: recipe.success_path.clone(),
        recipe_hash: hash,
    })
}

/// What the app reports after running a plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormResult {
    pub request_id: String,
    /// The recipe fingerprint of the plan that was run.
    pub recipe_hash: String,
    /// `false`: you cancelled the review, or the page check stopped before sending.
    pub submitted: bool,
    /// You pressed Send on the review (confirms this broker's recipe for later automatic runs).
    pub confirmed_by_user: bool,
    /// Page reached after sending.
    pub final_url: String,
    /// The recipe's success text was found on that page.
    pub success_text_seen: bool,
    /// SHA-256 of the server's leaf certificate, hex.
    pub tls_sha256: String,
    /// Why the app stopped (page check, navigation refused, timeout…).
    pub error: Option<String>,
    /// File names of the before/after screenshots (in the privacy directory).
    pub screenshots: Vec<String>,
}

/// The daemon's verdict on a [`FormResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Sent and the success marker was seen on an allowed origin.
    Sent,
    /// Not sent (cancelled, page check, CAPTCHA left to you): the request stays `needs_form`.
    NotSent,
    /// Sent but no success marker: the request goes to `needs_you`.
    Unconfirmed,
    /// The page ended outside the allowed origins: form filling pauses.
    Offsite,
}

/// Check a result against its plan.
pub fn verify(plan: &FormPlan, res: &FormResult) -> Outcome {
    if !res.final_url.is_empty() && !origin_allowed(&res.final_url, &plan.origins) {
        return Outcome::Offsite;
    }
    if !res.submitted {
        return Outcome::NotSent;
    }
    let path_ok = plan.success_path.as_deref().is_some_and(|p| {
        reqwest::Url::parse(&res.final_url).is_ok_and(|u| u.path().starts_with(p))
    });
    let text_ok = plan.success_text.is_some() && res.success_text_seen;
    if path_ok || text_ok {
        Outcome::Sent
    } else {
        Outcome::Unconfirmed
    }
}

/// Check a result ([`verify`]) and apply it to the request and the counters. Returns the verdict and the
/// request's new status.
pub fn apply(
    file: &mut FormsFile,
    r: &mut StoredRequest,
    plan: &FormPlan,
    res: &FormResult,
    now: i64,
    day: &str,
    reminder_after_days: u32,
) -> (Outcome, RemovalStatus) {
    let outcome = verify(plan, res);
    match outcome {
        Outcome::Sent => {
            crate::requests::mark_sent(r, now, reminder_after_days);
            if res.confirmed_by_user || plan.mode == FormMode::Auto {
                file.confirmed
                    .insert(plan.broker_id.clone(), plan.recipe_hash.clone());
            }
        }
        Outcome::NotSent => {
            if let Some(e) = &res.error {
                r.req.last_error = Some(one_line(e));
            }
        }
        Outcome::Unconfirmed => {
            r.req.status = RemovalStatus::NeedsYou;
            r.req.last_error = Some(
                "formulaire envoyé mais aucune confirmation visible : vérifie sur le site".into(),
            );
        }
        Outcome::Offsite => {
            file.paused = Some(format!(
                "la page de {} a quitté les adresses vérifiées",
                plan.broker_name
            ));
            r.req.last_error = Some("la page a quitté les adresses vérifiées".into());
        }
    }
    if res.submitted || outcome == Outcome::Offsite {
        file.record(Submission {
            ts: now,
            day: day.to_string(),
            request_id: plan.request_id.clone(),
            broker_id: plan.broker_id.clone(),
            ok: outcome == Outcome::Sent,
        });
    }
    (outcome, r.req.status)
}

/// One line of `form-audit.jsonl`. Values are kept only as SHA-256: the log proves what was sent without
/// being a second copy of your identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: i64,
    pub request_id: String,
    pub broker_id: String,
    pub url: String,
    pub final_url: String,
    pub source: FormSource,
    pub mode: FormMode,
    pub recipe_hash: String,
    pub tls_sha256: String,
    pub fields: Vec<AuditField>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub screenshots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditField {
    pub selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IdentityKey>,
    pub value_sha256: String,
}

pub fn audit_entry(plan: &FormPlan, res: &FormResult, outcome: Outcome, now: i64) -> AuditEntry {
    let hash = |s: &str| hex::encode(sha2::Sha256::digest(s.as_bytes()));
    AuditEntry {
        ts: now,
        request_id: plan.request_id.clone(),
        broker_id: plan.broker_id.clone(),
        url: plan.url.clone(),
        final_url: res.final_url.chars().take(2048).collect(),
        source: plan.source,
        mode: plan.mode,
        recipe_hash: plan.recipe_hash.clone(),
        tls_sha256: res
            .tls_sha256
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(64)
            .collect(),
        fields: plan
            .fields
            .iter()
            .map(|f| AuditField {
                selector: f.selector.clone(),
                key: f.key,
                value_sha256: match &f.fill {
                    PlannedValue::Text(v) => hash(v),
                    PlannedValue::Check => hash("checked"),
                    PlannedValue::Choice(c) => hash(c),
                },
            })
            .collect(),
        outcome,
        error: res.error.as_deref().map(one_line),
        screenshots: res
            .screenshots
            .iter()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !s.starts_with('.')
            })
            .take(4)
            .cloned()
            .collect(),
    }
}

/// Append one line to the audit log (created 0600, never truncated or rewritten).
pub fn append_audit(path: &Path, e: &AuditEntry) -> std::io::Result<()> {
    use std::io::Write;
    let mut line = serde_json::to_vec(e).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(&line)?;
    f.sync_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::model::FormField;

    const ORIGIN: &str = "https://optout.acme.example";

    fn recipe(fields: Vec<(&str, FieldFill)>) -> FormRecipe {
        FormRecipe {
            fields: fields
                .into_iter()
                .map(|(s, fill)| FormField {
                    selector: s.into(),
                    fill,
                })
                .collect(),
            submit: Some("button[type=submit]".into()),
            success_text: Some("Votre demande a bien été reçue".into()),
            success_path: None,
            captcha: false,
        }
    }

    fn basic_recipe() -> FormRecipe {
        recipe(vec![
            ("#name", FieldFill::Identity(IdentityKey::FullName)),
            ("#email", FieldFill::Identity(IdentityKey::Email)),
            ("#gdpr", FieldFill::Check),
            ("#reason", FieldFill::Choice("Effacement (art. 17)".into())),
        ])
    }

    fn broker() -> BrokerInfo {
        let mut b = crate::brokers::sample("acme", "eu", None);
        b.opt_out_url = Some(format!("{ORIGIN}/rgpd"));
        b.form_origins = vec![ORIGIN.into()];
        b.form_recipe = Some(basic_recipe());
        b
    }

    fn request() -> StoredRequest {
        let mut r = crate::agent::tests::stored(
            "aaaaaaaa-1111-4111-8111-111111111111",
            "dpo@acme.example",
            RemovalStatus::NeedsForm,
        );
        r.req.broker_id = "acme".into();
        r.req.opt_out_url = Some(format!("{ORIGIN}/rgpd"));
        r
    }

    fn profile() -> IdentityProfile {
        IdentityProfile {
            full_name: "Camille Martin".into(),
            emails: vec!["camille@mine.example".into()],
            phones: vec!["+33600000000".into()],
            postal_address: "1 rue X\n75001 Paris".into(),
            previous_addresses: vec![],
            birth_date: String::new(),
            country: "FR".into(),
        }
    }

    fn on() -> FormsFile {
        FormsFile {
            enabled: true,
            ..Default::default()
        }
    }

    const DAY: &str = "2026-12-20";

    #[test]
    fn origins_are_exact() {
        assert_eq!(
            origin_of("https://A.Example/x?y").as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            origin_of("https://a.example:443/").as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            origin_of("https://a.example:8443/").as_deref(),
            Some("https://a.example:8443")
        );
        assert_eq!(origin_of("http://a.example/"), None);
        assert_eq!(origin_of("https://user@a.example/"), None);
        assert_eq!(origin_of("https://192.0.2.1/"), None);
        assert_eq!(origin_of("https://a.example/\n"), None);
        assert_eq!(origin_of("javascript:alert(1)"), None);
        // A Cyrillic "а" look-alike becomes punycode: never equal to the listed ASCII origin.
        let fake = origin_of("https://\u{430}cme.example/").unwrap();
        assert!(fake.starts_with("https://xn--"));
        assert!(!origin_allowed(
            "https://\u{430}cme.example/",
            &["https://acme.example".into()]
        ));
        // Subdomains and parent domains are other origins.
        let allowed = vec![ORIGIN.to_string()];
        assert!(origin_allowed(
            "https://optout.acme.example/rgpd?x=1",
            &allowed
        ));
        assert!(!origin_allowed("https://acme.example/rgpd", &allowed));
        assert!(!origin_allowed(
            "https://evil.optout.acme.example/",
            &allowed
        ));
        assert!(!origin_allowed(
            "https://optout.acme.example.evil.example/",
            &allowed
        ));
        assert!(!origin_allowed(
            "https://optout.acme.example:444/",
            &allowed
        ));
        assert_eq!(
            parse_origin("https://a.example").as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            parse_origin("https://a.example/").as_deref(),
            Some("https://a.example")
        );
        assert_eq!(parse_origin("https://a.example/form"), None);
        assert_eq!(parse_origin("https://A.example"), None);
    }

    #[test]
    fn signed_entries_are_sanitized() {
        let mut b = broker();
        b.form_origins = vec![
            "https://optout.acme.example/".into(),
            "http://acme.example".into(),
            "https://acme.example/path".into(),
        ];
        sanitize(&mut b);
        assert_eq!(b.form_origins, vec![ORIGIN.to_string()]);
        assert!(b.form_recipe.is_some());
        // No origin: no recipe.
        let mut none = broker();
        none.form_origins = vec!["ftp://x".into()];
        sanitize(&mut none);
        assert!(none.form_origins.is_empty() && none.form_recipe.is_none());
        // Success must be observable, paths absolute, selectors bounded.
        for bad in [
            {
                let mut r = basic_recipe();
                r.success_text = None;
                r
            },
            {
                let mut r = basic_recipe();
                r.success_path = Some("done".into());
                r
            },
            {
                let mut r = basic_recipe();
                r.fields[0].selector = "x".repeat(500);
                r
            },
            recipe(vec![]),
        ] {
            let mut b = broker();
            b.form_recipe = Some(bad);
            sanitize(&mut b);
            assert!(b.form_recipe.is_none());
        }
        let mut cap = basic_recipe();
        cap.success_text = None;
        cap.captcha = true;
        let mut b = broker();
        b.form_recipe = Some(cap);
        sanitize(&mut b);
        assert!(b.form_recipe.is_some());
    }

    #[test]
    fn plan_needs_signed_origin_and_strong_provenance() {
        let brokers = vec![broker()];
        let p = plan(&on(), &request(), &brokers, &profile(), DAY).unwrap();
        assert_eq!(p.source, FormSource::SignedList);
        assert_eq!(p.mode, FormMode::Review);
        assert_eq!(p.origins, vec![ORIGIN.to_string()]);
        assert_eq!(
            p.fields.iter().map(|f| f.fill.clone()).collect::<Vec<_>>(),
            vec![
                PlannedValue::Text("Camille Martin".into()),
                PlannedValue::Text("camille@mine.example".into()),
                PlannedValue::Check,
                PlannedValue::Choice("Effacement (art. 17)".into()),
            ]
        );
        assert_eq!(
            plan(&FormsFile::default(), &request(), &brokers, &profile(), DAY),
            Err(Refusal::Disabled)
        );

        // A link from a mail on an allowed origin: only with a Message-ID or reference match.
        let mut r = request();
        r.req.opt_out_url = Some(format!("{ORIGIN}/rgpd/123"));
        assert_eq!(
            plan(&on(), &r, &brokers, &profile(), DAY),
            Err(Refusal::WeakProvenance)
        );
        r.form_source = Some(FormSource::MailDomain);
        assert_eq!(
            plan(&on(), &r, &brokers, &profile(), DAY),
            Err(Refusal::WeakProvenance)
        );
        r.form_source = Some(FormSource::SignedList); // a stored claim is not the signed list
        assert_eq!(
            plan(&on(), &r, &brokers, &profile(), DAY),
            Err(Refusal::WeakProvenance)
        );
        r.form_source = Some(FormSource::MailReference);
        assert_eq!(
            plan(&on(), &r, &brokers, &profile(), DAY).unwrap().source,
            FormSource::MailReference
        );

        // Same site but another origin, even with a strong match: refused.
        r.req.opt_out_url = Some("https://www.acme.example/rgpd".into());
        r.form_source = Some(FormSource::MailMessageId);
        assert_eq!(
            plan(&on(), &r, &brokers, &profile(), DAY),
            Err(Refusal::OriginNotAllowed("https://www.acme.example".into()))
        );

        // No recipe, unknown broker, other statuses.
        let mut bare = broker();
        bare.form_recipe = None;
        assert_eq!(
            plan(&on(), &request(), &[bare], &profile(), DAY),
            Err(Refusal::NoRecipe)
        );
        assert_eq!(
            plan(&on(), &request(), &[], &profile(), DAY),
            Err(Refusal::UnknownBroker)
        );
        let mut sent = request();
        sent.req.status = RemovalStatus::Sent;
        assert_eq!(
            plan(&on(), &sent, &brokers, &profile(), DAY),
            Err(Refusal::NotAForm)
        );
    }

    #[test]
    fn plan_limits_personal_data() {
        let mut b = broker();
        b.form_recipe = Some(recipe(vec![
            ("#first", FieldFill::Identity(IdentityKey::FirstName)),
            ("#last", FieldFill::Identity(IdentityKey::LastName)),
            ("#phone", FieldFill::Identity(IdentityKey::Phone)),
            ("#addr", FieldFill::Identity(IdentityKey::PostalAddress)),
        ]));
        let brokers = vec![b];
        let mut f = on();
        assert_eq!(
            plan(&f, &request(), &brokers, &profile(), DAY),
            Err(Refusal::DataNotAllowed(DataClass::Phone))
        );
        f.allowed
            .insert("acme".into(), [DataClass::Phone, DataClass::Address].into());
        let p = plan(&f, &request(), &brokers, &profile(), DAY).unwrap();
        let texts: Vec<_> = p.fields.iter().map(|f| f.fill.clone()).collect();
        assert_eq!(texts[0], PlannedValue::Text("Camille".into()));
        assert_eq!(texts[1], PlannedValue::Text("Martin".into()));
        assert_eq!(texts[3], PlannedValue::Text("1 rue X, 75001 Paris".into()));
        // Another broker's permission does not carry over.
        assert!(f.classes_for("other").len() == 2);
        // Ambiguous name split: left to you.
        let mut three = profile();
        three.full_name = "Jean Pierre Martin".into();
        assert_eq!(
            plan(&f, &request(), &brokers, &three, DAY),
            Err(Refusal::MissingValue(IdentityKey::FirstName))
        );
        let mut nophone = profile();
        nophone.phones.clear();
        assert_eq!(
            plan(&f, &request(), &brokers, &nophone, DAY),
            Err(Refusal::MissingValue(IdentityKey::Phone))
        );
    }

    fn result(p: &FormPlan, final_url: &str, seen: bool) -> FormResult {
        FormResult {
            request_id: p.request_id.clone(),
            recipe_hash: p.recipe_hash.clone(),
            submitted: true,
            confirmed_by_user: p.mode == FormMode::Review,
            final_url: final_url.into(),
            success_text_seen: seen,
            tls_sha256: "ab".repeat(32),
            error: None,
            screenshots: vec!["form-1-before.png".into(), "../etc/passwd".into()],
        }
    }

    #[test]
    fn confirmation_then_auto_and_recipe_change_needs_review_again() {
        let mut brokers = vec![broker()];
        let mut f = on();
        let mut r = request();
        let p = plan(&f, &r, &brokers, &profile(), DAY).unwrap();
        assert_eq!(p.mode, FormMode::Review);
        let (o, s) = apply(
            &mut f,
            &mut r,
            &p,
            &result(&p, &format!("{ORIGIN}/merci"), true),
            100,
            DAY,
            30,
        );
        assert_eq!((o, s), (Outcome::Sent, RemovalStatus::Sent));
        assert_eq!(r.req.due_at, Some(100 + 30 * crate::requests::DAY));
        assert_eq!(f.confirmed.get("acme"), Some(&p.recipe_hash));
        // Never twice for the same request.
        r.req.status = RemovalStatus::NeedsForm;
        assert_eq!(
            plan(&f, &r, &brokers, &profile(), DAY),
            Err(Refusal::AlreadySubmitted)
        );
        // A new request to the same broker runs automatically.
        let mut r2 = request();
        r2.req.id = "bbbbbbbb-2222-4222-8222-222222222222".into();
        assert_eq!(
            plan(&f, &r2, &brokers, &profile(), DAY).unwrap().mode,
            FormMode::Auto
        );
        // The signed recipe changes: back to review.
        brokers[0]
            .form_recipe
            .as_mut()
            .unwrap()
            .fields
            .push(FormField {
                selector: "#country".into(),
                fill: FieldFill::Identity(IdentityKey::Country),
            });
        f.allowed.insert("acme".into(), [DataClass::Address].into());
        assert_eq!(
            plan(&f, &r2, &brokers, &profile(), DAY).unwrap().mode,
            FormMode::Review
        );
        // CAPTCHA forms are always handed to you.
        brokers[0].form_recipe.as_mut().unwrap().captcha = true;
        assert_eq!(
            plan(&f, &r2, &brokers, &profile(), DAY).unwrap().mode,
            FormMode::Handoff
        );
    }

    #[test]
    fn results_are_verified() {
        let brokers = vec![broker()];
        let p = plan(&on(), &request(), &brokers, &profile(), DAY).unwrap();
        // No success marker: needs you, not success; recipe not confirmed.
        let mut f = on();
        let mut r = request();
        let (o, s) = apply(
            &mut f,
            &mut r,
            &p,
            &result(&p, &format!("{ORIGIN}/"), false),
            1,
            DAY,
            30,
        );
        assert_eq!((o, s), (Outcome::Unconfirmed, RemovalStatus::NeedsYou));
        assert!(f.confirmed.is_empty());
        // Cancelled review: nothing recorded, still a form.
        let mut f = on();
        let mut r = request();
        let mut cancelled = result(&p, "", false);
        cancelled.submitted = false;
        cancelled.error = Some("annulé\npar toi".into());
        let (o, s) = apply(&mut f, &mut r, &p, &cancelled, 1, DAY, 30);
        assert_eq!((o, s), (Outcome::NotSent, RemovalStatus::NeedsForm));
        assert!(f.submissions.is_empty());
        assert_eq!(r.req.last_error.as_deref(), Some("annulé, par toi"));
        // Leaving the allowed origin pauses everything.
        let mut f = on();
        let mut r = request();
        let (o, _) = apply(
            &mut f,
            &mut r,
            &p,
            &result(&p, "https://evil.example/thanks", true),
            1,
            DAY,
            30,
        );
        assert_eq!(o, Outcome::Offsite);
        assert!(f.paused.is_some());
        assert!(matches!(
            plan(&f, &request(), &brokers, &profile(), DAY),
            Err(Refusal::Paused(_))
        ));
        f.resume();
        assert!(plan(&f, &request(), &brokers, &profile(), DAY).is_ok());
        // Success path marker.
        let mut pp = p.clone();
        pp.success_text = None;
        pp.success_path = Some("/rgpd/merci".into());
        assert_eq!(
            verify(
                &pp,
                &result(&pp, &format!("{ORIGIN}/rgpd/merci?id=1"), false)
            ),
            Outcome::Sent
        );
        assert_eq!(
            verify(&pp, &result(&pp, &format!("{ORIGIN}/rgpd/"), false)),
            Outcome::Unconfirmed
        );
    }

    #[test]
    fn rate_limits_and_failure_pause() {
        let brokers = vec![broker()];
        let mut f = on();
        for i in 0..MAX_PER_DAY {
            f.record(Submission {
                ts: i64::from(i),
                day: DAY.into(),
                request_id: format!("r{i}"),
                broker_id: "x".into(),
                ok: true,
            });
        }
        assert_eq!(
            plan(&f, &request(), &brokers, &profile(), DAY),
            Err(Refusal::DailyLimit)
        );
        assert!(plan(&f, &request(), &brokers, &profile(), "2026-12-21").is_ok());
        let mut f = on();
        for i in 0..MAX_FAILURES_IN_A_ROW {
            assert!(f.paused.is_none());
            f.record(Submission {
                ts: i64::from(i),
                day: DAY.into(),
                request_id: format!("r{i}"),
                broker_id: "x".into(),
                ok: false,
            });
        }
        assert!(f.paused.is_some());
    }

    #[test]
    fn audit_keeps_hashes_not_values() {
        let brokers = vec![broker()];
        let p = plan(&on(), &request(), &brokers, &profile(), DAY).unwrap();
        let res = result(&p, &format!("{ORIGIN}/merci"), true);
        let e = audit_entry(&p, &res, Outcome::Sent, 5);
        let line = serde_json::to_string(&e).unwrap();
        assert!(!line.contains("Camille") && !line.contains("camille@mine.example"));
        assert_eq!(
            e.fields[1].value_sha256,
            hex::encode(sha2::Sha256::digest(b"camille@mine.example"))
        );
        assert_eq!(e.screenshots, vec!["form-1-before.png".to_string()]);
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("form-audit.jsonl");
        append_audit(&path, &e).unwrap();
        append_audit(&path, &e).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn agent_records_where_a_form_link_came_from() {
        use crate::agent::MatchBy;
        assert_eq!(MatchBy::Domain.form_source(), FormSource::MailDomain);
        let mut r = request();
        r.req.status = RemovalStatus::Sent;
        crate::agent::apply(
            &mut r,
            pb_core::model::ReplyKind::FormRequired,
            "form",
            Some((format!("{ORIGIN}/rgpd/42"), MatchBy::Domain.form_source())),
            9,
        );
        assert_eq!(r.form_source, Some(FormSource::MailDomain));
        assert_eq!(
            plan(&on(), &r, &[broker()], &profile(), DAY),
            Err(Refusal::WeakProvenance)
        );
    }
}
