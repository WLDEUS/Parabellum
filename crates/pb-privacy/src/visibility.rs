//! Online visibility report (docs/VISIBILITY.md): what the state already on this Mac says can be found about
//! you, and what to fix first. Pure computation: nothing is looked up, sent or written here.
//!
//! The score is a range: `low` counts what was observed, `high` also assumes the worst of everything unknown.
//! An unknown can therefore widen the range upwards, never improve it.

use crate::requests::{is_overdue, needs_escalation, StoredRequest};
use crate::{breach, BreachesFile, LeakCheck};
use pb_core::config::{is_email, BreachProvider, Config};
use pb_core::model::{
    BreachFinding, BrokerInfo, IdentityProfile, RemovalStatus, Severity, VisibilityAction,
    VisibilityActionKind, VisibilityArea, VisibilityAreaKind, VisibilityReport, VisibilitySource,
    VisibilityState,
};
use std::collections::{BTreeMap, BTreeSet};

const DAY: i64 = 86_400;
/// A lookup proves something for this long, or two check intervals if that is longer.
const CHECK_VALID_DAYS: i64 = 30;
/// An erasure is trusted this long when periodic new requests are off.
const ERASURE_VALID_DAYS: u32 = 180;
const MAX_NAMES: usize = 10;

const LEAKS_MAX: u64 = 50;
const ACCOUNTS_MAX: u64 = 15;
const BROKERS_MAX: u64 = 35;
const PASSWORD_POINTS: u64 = 15;
const LASTING_POINTS: u64 = 10;
const OTHER_POINTS: u64 = 2;
/// A settled leak of lasting data: closing the account does not recall the copy.
const RESIDUAL_POINTS: u64 = 3;
const ACCOUNT_POINTS: u64 = 3;

/// Data that cannot be changed like a password. Names come from Have I Been Pwned and XposedOrNot.
const LASTING: &[&str] = &[
    "phone",
    "physical address",
    "home address",
    "postal",
    "mailing address",
    "birth",
    "government",
    "passport",
    "social security",
    "national id",
    "identity",
    "driver",
    "credit card",
    "bank",
    "financial",
    "health",
    "medical",
    "location",
    "biometric",
    "sexual",
    "security question",
    "hiv",
    "disabilit",
    "taxation",
    "tax record",
    "mobile number",
    "ethnicit",
    "religio",
    "political",
    "signature",
];

/// Classes known to add little. Anything in neither list may be serious: it counts as unknown contents.
const MINOR: &[&str] = &[
    "email addresses",
    "email address",
    "usernames",
    "username",
    "names",
    "name",
    "nicknames",
    "ip addresses",
    "genders",
    "ages",
    "age groups",
    "avatars",
    "profile photos",
    "bios",
    "job titles",
    "employers",
    "salutations",
    "spoken languages",
    "time zones",
    "website activity",
    "website urls",
    "browser user agent details",
    "device information",
    "social media profiles",
    "social connections",
    "account creation dates",
    "last login dates",
    "purchases",
    "reputation scores",
    "forum posts",
    "comments",
    "geographic regions",
];

/// Data classes that stay true after the account is closed (phone, address, birth date, identity papers…).
pub fn exposes_lasting_data(classes: &[String]) -> bool {
    classes.iter().any(|c| {
        let l = c.trim().to_lowercase();
        l == "addresses" || LASTING.iter().any(|w| l.contains(w))
    })
}

/// The provider gave no contents, or a class nobody classified here.
fn contents_unclear(classes: &[String]) -> bool {
    classes.is_empty()
        || classes.iter().any(|c| {
            let one = std::slice::from_ref(c);
            !MINOR.contains(&c.trim().to_lowercase().as_str())
                && !breach::exposes_passwords(one)
                && !exposes_lasting_data(one)
        })
}

/// Same site under two providers' spellings.
fn site_key(name: &str) -> String {
    let k: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    if k.is_empty() {
        name.to_lowercase()
    } else {
        k
    }
}

/// Lower-case, valid address; the key of [`BreachesFile::checked`].
pub(crate) fn address_key(e: &str) -> Option<String> {
    let e = e.trim().to_ascii_lowercase();
    is_email(&e).then_some(e)
}

/// Everything the report is computed from.
pub struct Input<'a> {
    pub config: &'a Config,
    pub profile: &'a IdentityProfile,
    pub breaches: &'a BreachesFile,
    pub requests: &'a [StoredRequest],
    /// Brokers of the configured regions; `None`: the list could not be read, so how many hold your data
    /// is unknown.
    pub brokers: Option<&'a [BrokerInfo]>,
    pub now: i64,
}

/// Points as `whole + num / den`, rounded only once.
#[derive(Clone, Copy)]
struct Points {
    whole: u64,
    num: u64,
    den: u64,
}

impl Points {
    fn new(whole: u64, num: u64, den: u64) -> Self {
        Self {
            whole,
            num,
            den: den.max(1),
        }
    }

    fn plus(self, o: Self) -> Self {
        if self.den == o.den {
            return Self::new(self.whole + o.whole, self.num + o.num, self.den);
        }
        Self::new(
            self.whole + o.whole,
            self.num * o.den + o.num * self.den,
            self.den * o.den,
        )
    }

    fn floor(self) -> u32 {
        (self.whole + self.num / self.den) as u32
    }

    fn ceil(self) -> u32 {
        (self.whole + self.num.div_ceil(self.den)) as u32
    }
}

struct Area {
    low: Points,
    high: Points,
    model: VisibilityArea,
}

fn area(
    kind: VisibilityAreaKind,
    source: VisibilitySource,
    max: u64,
    (low, high): (Points, Points),
    state: VisibilityState,
    (total, checked, found): (usize, usize, usize),
    checked_at: Option<i64>,
) -> Area {
    Area {
        low,
        high,
        model: VisibilityArea {
            kind,
            state,
            max: max as u32,
            low: low.floor(),
            high: high.ceil(),
            total: total as u32,
            checked: checked as u32,
            found: found as u32,
            checked_at,
            source,
        },
    }
}

#[derive(Default)]
struct Actions(BTreeMap<VisibilityActionKind, (u32, Vec<String>)>);

impl Actions {
    fn add(&mut self, kind: VisibilityActionKind, name: Option<&str>) {
        let (count, names) = self.0.entry(kind).or_default();
        *count += 1;
        if let Some(n) = name {
            if names.len() < MAX_NAMES && !names.iter().any(|x| site_key(x) == site_key(n)) {
                names.push(n.to_string());
            }
        }
    }

    /// The enum's order is the order of the list.
    fn into_list(self) -> Vec<VisibilityAction> {
        self.0
            .into_iter()
            .map(|(kind, (count, names))| VisibilityAction {
                kind,
                severity: match kind {
                    VisibilityActionKind::ChangePasswords
                    | VisibilityActionKind::WatchLastingData => Severity::High,
                    VisibilityActionKind::ReviewAccounts => Severity::Low,
                    _ => Severity::Medium,
                },
                count,
                names,
            })
            .collect()
    }
}

/// Compute the report from the stored state.
pub fn report(i: &Input<'_>) -> VisibilityReport {
    let mut actions = Actions::default();
    let [leaks, accounts] = leak_areas(i, &mut actions);
    let brokers = broker_area(i, &mut actions);
    let areas = [leaks, accounts, brokers];
    let measurable = areas
        .iter()
        .any(|a| a.model.state != VisibilityState::Unknown);
    let [a, b, c] = &areas;
    VisibilityReport {
        computed_at: i.now,
        low: measurable.then(|| a.low.plus(b.low).plus(c.low).floor()),
        high: measurable.then(|| a.high.plus(b.high).plus(c.high).ceil().min(100)),
        areas: areas.into_iter().map(|a| a.model).collect(),
        actions: actions.into_list(),
    }
}

fn leak_areas(i: &Input<'_>, actions: &mut Actions) -> [Area; 2] {
    let b = &i.config.breach;
    let addresses: BTreeSet<String> = b
        .emails
        .iter()
        .chain(&i.profile.emails)
        .filter_map(|e| address_key(e))
        .collect();
    let valid_for = (CHECK_VALID_DAYS * DAY).max(i64::from(b.check_interval_hours) * 2 * 3600);
    let mut checked = 0;
    let mut checked_at: Option<i64> = None;
    for a in &addresses {
        match i.breaches.checked.get(a) {
            // A lookup proves nothing about another provider.
            Some(&LeakCheck { at: t, provider })
                if provider == b.provider && t > 0 && t <= i.now && i.now - t <= valid_for =>
            {
                checked += 1;
                checked_at = Some(checked_at.map_or(t, |x| x.min(t)));
            }
            _ => actions.add(VisibilityActionKind::CheckAddresses, None),
        }
    }

    if addresses.is_empty() {
        actions.add(VisibilityActionKind::AddAddress, None);
    }

    let findings: Vec<&BreachFinding> = i
        .breaches
        .findings
        .iter()
        .filter(|f| address_key(&f.email).is_some_and(|e| addresses.contains(&e)))
        .collect();
    let (mut low, mut high, mut open) = (0, 0, 0);
    let mut contents_unknown = false;
    let mut sites = BTreeSet::new();
    for f in &findings {
        let lasting = exposes_lasting_data(&f.data_classes);
        let unclear = contents_unclear(&f.data_classes);
        contents_unknown |= unclear;
        if f.handled_at.is_some() {
            let p = if lasting { RESIDUAL_POINTS } else { 0 };
            low += p;
            high += if unclear { RESIDUAL_POINTS } else { p };
            continue;
        }
        open += 1;
        sites.insert(site_key(&f.breach));
        let (points, kind) = if breach::exposes_passwords(&f.data_classes) {
            (PASSWORD_POINTS, VisibilityActionKind::ChangePasswords)
        } else if lasting {
            (LASTING_POINTS, VisibilityActionKind::WatchLastingData)
        } else {
            (OTHER_POINTS, VisibilityActionKind::ReviewAccounts)
        };
        actions.add(kind, Some(&f.breach));
        low += points;
        high += if unclear { PASSWORD_POINTS } else { points };
    }

    let total = addresses.len();
    let unchecked = total - checked;
    let state = if checked == 0 && findings.is_empty() {
        VisibilityState::Unknown
    } else if unchecked > 0 {
        VisibilityState::Partial
    } else {
        VisibilityState::Known
    };
    // No address at all: everything is unknown.
    let (u, a) = if total == 0 {
        (1, 1)
    } else {
        (unchecked as u64, total as u64)
    };
    let range = |low: u64, high: u64, max: u64| {
        let (low, high) = (low.min(max), high.min(max));
        (
            Points::new(low, 0, a),
            Points::new(high, (max - high) * u, a),
        )
    };
    let source = match b.provider {
        BreachProvider::XposedOrNot => VisibilitySource::XposedOrNot,
        BreachProvider::Hibp => VisibilitySource::Hibp,
    };
    let account_points = sites.len() as u64 * ACCOUNT_POINTS;
    [
        area(
            VisibilityAreaKind::Leaks,
            source,
            LEAKS_MAX,
            range(low, high, LEAKS_MAX),
            if contents_unknown {
                VisibilityState::Partial
            } else {
                state
            },
            (total, checked, open),
            checked_at,
        ),
        area(
            VisibilityAreaKind::Accounts,
            source,
            ACCOUNTS_MAX,
            range(account_points, account_points, ACCOUNTS_MAX),
            state,
            (total, checked, sites.len()),
            checked_at,
        ),
    ]
}

fn broker_area(i: &Input<'_>, actions: &mut Actions) -> Area {
    let d = &i.config.data_removal;
    let mut latest: BTreeMap<&str, &StoredRequest> = BTreeMap::new();
    for r in i.requests {
        latest
            .entry(&r.req.broker_id)
            .and_modify(|x| {
                if r.req.created_at >= x.req.created_at {
                    *x = r;
                }
            })
            .or_insert(r);
    }
    let mut names: BTreeMap<&str, &str> = i
        .brokers
        .unwrap_or_default()
        .iter()
        .map(|b| (b.id.as_str(), b.name.as_str()))
        .collect();
    for r in latest.values() {
        names
            .entry(&r.req.broker_id)
            .or_insert(r.req.broker_name.as_str());
    }
    let valid_days = match d.repeat_every_days {
        0 => ERASURE_VALID_DAYS,
        n => n,
    };
    let (mut erased, mut exposed) = (0usize, 0usize);
    for (id, name) in &names {
        let name = Some(*name);
        let Some(r) = latest.get(id) else {
            actions.add(VisibilityActionKind::ContactBrokers, name);
            continue;
        };
        match r.req.status {
            RemovalStatus::Completed => {
                let fresh = r.req.closed_at.is_some_and(|t| {
                    t > 0 && t <= i.now && i.now - t < i64::from(valid_days) * DAY
                });
                if fresh {
                    erased += 1;
                } else {
                    actions.add(VisibilityActionKind::ContactBrokers, name);
                }
            }
            RemovalStatus::Refused => {
                exposed += 1;
                actions.add(VisibilityActionKind::AnswerBrokers, name);
            }
            RemovalStatus::Escalated => {
                exposed += 1;
                actions.add(VisibilityActionKind::Complain, name);
            }
            RemovalStatus::Sent | RemovalStatus::Reminded => {
                let act = is_overdue(r, i.now) || needs_escalation(r, i.now, d.escalate_after_days);
                if act {
                    actions.add(VisibilityActionKind::Complain, name);
                }
                // A reminder does not undo the missed deadline: only the action waits.
                if act || r.req.due_at.is_some_and(|t| t <= i.now) {
                    exposed += 1;
                }
            }
            RemovalStatus::NeedsForm | RemovalStatus::NeedsYou => {
                actions.add(VisibilityActionKind::AnswerBrokers, name);
            }
            RemovalStatus::DraftReady | RemovalStatus::Failed => {
                actions.add(VisibilityActionKind::SendRequests, name);
            }
            RemovalStatus::Queued => {}
        }
    }
    let total = names.len();
    let checked = erased + exposed;
    let state = if checked == 0 {
        VisibilityState::Unknown
    } else if checked < total || i.brokers.is_none() {
        VisibilityState::Partial
    } else {
        VisibilityState::Known
    };
    let (n, bad, not_good) = if total == 0 {
        (1, 0, 1)
    } else {
        let not_good = match i.brokers {
            Some(_) => total - erased,
            None => total,
        };
        (total as u64, exposed as u64, not_good as u64)
    };
    area(
        VisibilityAreaKind::Brokers,
        VisibilitySource::ErasureRequests,
        BROKERS_MAX,
        (
            Points::new(0, BROKERS_MAX * bad, n),
            Points::new(0, BROKERS_MAX * not_good, n),
        ),
        state,
        (total, checked, exposed),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::plan;

    const NOW: i64 = 1_800_000_000;

    #[derive(Clone, Default)]
    struct World {
        config: Config,
        profile: IdentityProfile,
        breaches: BreachesFile,
        requests: Vec<StoredRequest>,
        brokers: Vec<BrokerInfo>,
        list_unreadable: bool,
    }

    impl World {
        /// `n` addresses checked an hour ago, nothing found, and `k` brokers that confirmed the erasure.
        fn clean(n: usize, k: usize) -> Self {
            let mut w = World::default();
            for x in 0..n {
                let e = format!("a{x}@example.com");
                w.config.breach.emails.push(e.clone());
                w.breaches.checked.insert(e, xon(NOW - 3600));
            }
            w.brokers = (0..k).map(broker).collect();
            w.requests = plan(&[], &w.brokers, None, NOW - 10 * DAY);
            for x in 0..k {
                w.set(x, RemovalStatus::Completed);
                w.requests[x].req.closed_at = Some(NOW - DAY);
            }
            w
        }

        fn set(&mut self, x: usize, s: RemovalStatus) {
            self.requests[x].req.status = s;
        }

        fn leak(&mut self, x: usize, name: &str, classes: &[&str]) -> &mut BreachFinding {
            self.breaches.findings.push(BreachFinding {
                email: format!("a{x}@example.com"),
                breach: name.into(),
                breach_date: None,
                data_classes: classes.iter().map(|c| c.to_string()).collect(),
                first_seen: NOW - DAY,
                new: false,
                handled_at: None,
            });
            self.breaches.findings.last_mut().unwrap()
        }

        fn report(&self) -> VisibilityReport {
            let r = report(&Input {
                config: &self.config,
                profile: &self.profile,
                breaches: &self.breaches,
                requests: &self.requests,
                brokers: (!self.list_unreadable).then_some(&self.brokers[..]),
                now: NOW,
            });
            assert_eq!(r.low.is_some(), r.high.is_some());
            assert!(r.low <= r.high && r.high.unwrap_or(0) <= 100, "{r:?}");
            assert_eq!(r.areas.len(), 3);
            for a in &r.areas {
                assert!(a.low <= a.high && a.high <= a.max && a.checked <= a.total);
            }
            r
        }

        fn range(&self) -> (u32, u32) {
            let r = self.report();
            (r.low.unwrap(), r.high.unwrap())
        }
    }

    fn xon(at: i64) -> LeakCheck {
        LeakCheck {
            at,
            provider: BreachProvider::XposedOrNot,
        }
    }

    fn broker(x: usize) -> BrokerInfo {
        serde_json::from_value(serde_json::json!({
            "id": format!("b{x}"), "name": format!("Courtier {x}"), "email": "dpo@b.example",
            "region": "eu", "category": "ads", "source": "datenanfragen"
        }))
        .unwrap()
    }

    fn kinds(r: &VisibilityReport) -> Vec<VisibilityActionKind> {
        r.actions.iter().map(|a| a.kind).collect()
    }

    /// Replacing any good fact by an unknown never lowers either end of the range.
    #[test]
    fn unknown_never_lowers_the_score() {
        let mut worlds = vec![World::clean(1, 1), World::clean(3, 3), World::clean(4, 7)];
        let mut mixed = World::clean(3, 5);
        mixed.leak(0, "Shop", &["Passwords"]);
        mixed.leak(1, "Forum", &[]);
        mixed.leak(1, "Bank", &["Phone numbers"]).handled_at = Some(NOW);
        mixed.set(0, RemovalStatus::Refused);
        mixed.set(1, RemovalStatus::Sent);
        worlds.push(mixed);
        let mut capped = World::clean(2, 2);
        for x in 0..9 {
            capped.leak(0, &format!("S{x}"), &["Passwords"]);
        }
        worlds.push(capped);
        for w in worlds {
            let (low, high) = w.range();
            let mut unknowns: Vec<(String, World)> = Vec::new();
            for e in w.breaches.checked.keys() {
                let mut v = w.clone();
                v.breaches.checked.remove(e);
                unknowns.push((format!("unchecked {e}"), v));
                let mut v = w.clone();
                v.breaches.checked.insert(e.clone(), xon(NOW - 400 * DAY));
                unknowns.push((format!("stale {e}"), v));
            }
            let mut v = w.clone();
            v.config.breach.provider = BreachProvider::Hibp;
            unknowns.push(("other provider".into(), v));
            let mut v = w.clone();
            v.list_unreadable = true;
            unknowns.push(("no broker list".into(), v));
            for x in 0..w.breaches.findings.len() {
                for classes in [vec![], vec!["Something new".to_string()]] {
                    let mut v = w.clone();
                    let f = &mut v.breaches.findings[x];
                    if breach::exposes_passwords(&f.data_classes)
                        || exposes_lasting_data(&f.data_classes)
                    {
                        f.data_classes.extend(classes);
                    } else {
                        f.data_classes = classes;
                    }
                    unknowns.push((format!("contents of leak {x}"), v));
                }
            }
            for x in 0..w.requests.len() {
                if w.requests[x].req.status != RemovalStatus::Completed {
                    continue;
                }
                for s in [
                    RemovalStatus::Queued,
                    RemovalStatus::DraftReady,
                    RemovalStatus::Sent,
                    RemovalStatus::NeedsForm,
                    RemovalStatus::NeedsYou,
                    RemovalStatus::Failed,
                ] {
                    let mut v = w.clone();
                    v.set(x, s);
                    unknowns.push((format!("request {x} {s:?}"), v));
                }
                let mut v = w.clone();
                v.requests.remove(x);
                unknowns.push((format!("no request {x}"), v));
            }
            assert!(!unknowns.is_empty());
            for (what, v) in unknowns {
                let r = v.report();
                // Nothing verified any more: no score at all, never a good one.
                let (Some(l), Some(h)) = (r.low, r.high) else {
                    continue;
                };
                assert!(l >= low && h >= high, "{what}: {low}-{high} -> {l}-{h}");
            }
        }
        // And it does widen the range.
        let mut w = World::clean(2, 2);
        assert_eq!(w.range(), (0, 0));
        w.breaches.checked.remove("a0@example.com");
        assert_eq!(w.range(), (0, 33)); // (50 + 15) / 2, rounded up
        w.set(0, RemovalStatus::Queued);
        assert_eq!(w.range(), (0, 50)); // 32.5 + 17.5: rounded once
    }

    #[test]
    fn nothing_known_means_no_score() {
        let r = World::default().report();
        assert_eq!((r.low, r.high), (None, None));
        assert!(r.areas.iter().all(|a| a.state == VisibilityState::Unknown));
        assert_eq!(kinds(&r), [VisibilityActionKind::AddAddress]);
        // Addresses and brokers known, nothing verified: still no score, but something to do.
        let mut w = World::clean(2, 2);
        w.breaches.checked.clear();
        w.requests.clear();
        let r = w.report();
        assert_eq!(r.low, None);
        assert_eq!(
            kinds(&r),
            [
                VisibilityActionKind::CheckAddresses,
                VisibilityActionKind::ContactBrokers
            ]
        );
        assert!(r.actions[0].names.is_empty(), "addresses stay out");
        assert_eq!(r.actions[1].names, ["Courtier 0", "Courtier 1"]);
    }

    #[test]
    fn points_and_settled_leaks() {
        let mut w = World::clean(1, 1);
        w.leak(0, "Shop", &["Email addresses", "Passwords"]);
        assert_eq!(w.range(), (18, 18));
        w.leak(0, "Phone Co", &["Phone numbers"]);
        assert_eq!(w.range(), (31, 31));
        w.leak(0, "Forum", &["Usernames", "IP addresses"]);
        assert_eq!(w.range(), (36, 36));
        // Unknown contents: 2 for sure, 15 at worst.
        w.leak(0, "Mystery", &[]);
        assert_eq!(w.range(), (41, 54));
        assert_eq!(w.report().areas[0].state, VisibilityState::Partial);
        assert_eq!(w.report().areas[1].state, VisibilityState::Known);
        for f in &mut w.breaches.findings {
            f.handled_at = Some(NOW);
        }
        // Only the phone number keeps circulating, and maybe what the unknown leak held.
        assert_eq!(w.range(), (3, 6));
        assert!(w.report().actions.is_empty());
    }

    /// One confirmed erasure says nothing about the organisations of a list that cannot be read.
    #[test]
    fn unreadable_broker_list_is_unknown() {
        let mut w = World::clean(1, 9);
        w.requests.truncate(1);
        w.list_unreadable = true;
        let r = w.report();
        assert_eq!((r.low, r.high), (Some(0), Some(35)));
        assert_eq!(r.areas[2].state, VisibilityState::Partial);
    }

    #[test]
    fn unclassified_contents_are_unknown() {
        let mut w = World::clean(1, 1);
        w.leak(0, "Shop", &["Usernames", "Something new"]);
        assert_eq!(w.range(), (5, 18));
        assert_eq!(w.report().areas[0].state, VisibilityState::Partial);
        w.breaches.findings[0].handled_at = Some(NOW);
        assert_eq!(w.range(), (0, 3));
    }

    /// Sending a reminder is not an answer.
    #[test]
    fn a_reminder_does_not_lower_the_score() {
        let mut w = World::clean(1, 1);
        w.set(0, RemovalStatus::Sent);
        w.requests[0].req.due_at = Some(NOW - DAY);
        assert_eq!(w.range(), (35, 35));
        assert_eq!(kinds(&w.report()), [VisibilityActionKind::Complain]);
        w.set(0, RemovalStatus::Reminded);
        w.requests[0].req.reminded_at = Some(NOW);
        assert_eq!(w.range(), (35, 35));
        assert!(w.report().actions.is_empty());
    }

    #[test]
    fn same_site_from_two_providers_is_one_account() {
        let mut w = World::clean(1, 1);
        w.leak(0, "Example Shop", &["Usernames"]);
        w.leak(0, "ExampleShop", &["Usernames"]);
        let r = w.report();
        assert_eq!((r.areas[0].found, r.areas[1].found), (2, 1));
        assert_eq!(r.actions[0].names, ["Example Shop"]);
    }

    #[test]
    fn check_dates_and_addresses() {
        let mut w = World::clean(1, 1);
        let set = |w: &mut World, t| {
            w.breaches.checked.insert("a0@example.com".into(), xon(t));
        };
        for (t, ok) in [
            (NOW + 1, false),
            (0, false),
            (i64::MIN, false),
            (NOW, true),
            (NOW - 30 * DAY, true),
            (NOW - 30 * DAY - 1, false),
        ] {
            set(&mut w, t);
            assert_eq!(w.report().areas[0].checked == 1, ok, "{t}");
        }
        // A monthly check stays valid for two intervals.
        w.config.breach.check_interval_hours = 720;
        set(&mut w, NOW - 59 * DAY);
        assert_eq!(w.report().areas[0].checked, 1);

        // An address of the identity that is not watched is unknown; the same one twice counts once.
        w.profile.emails = vec!["A0@Example.com ".into(), "other@example.com".into()];
        let a = w.report().areas[0].clone();
        assert_eq!(
            (a.total, a.checked, a.state),
            (2, 1, VisibilityState::Partial)
        );

        // A finding whose address left both lists no longer counts.
        let mut w = World::clean(1, 1);
        w.leak(7, "Old", &["Passwords"]);
        assert_eq!(w.range(), (0, 0));
        assert!(w.report().actions.is_empty());
    }

    #[test]
    fn erasures_expire_and_the_latest_request_counts() {
        let mut w = World::clean(1, 1);
        assert_eq!(w.config.data_removal.repeat_every_days, 180);
        w.requests[0].req.closed_at = Some(NOW - 180 * DAY);
        assert_eq!(w.range(), (0, 35));
        assert_eq!(kinds(&w.report()), [VisibilityActionKind::ContactBrokers]);
        w.config.data_removal.repeat_every_days = 0;
        w.requests[0].req.closed_at = Some(NOW - 179 * DAY);
        assert_eq!(w.range(), (0, 0));
        w.requests[0].req.closed_at = Some(NOW + DAY);
        assert_eq!(w.range(), (0, 35));

        // A later refusal replaces the old erasure, whatever the order in the file.
        w.requests[0].req.closed_at = Some(NOW - DAY);
        let mut later = w.requests[0].clone();
        later.req.created_at += DAY;
        later.req.status = RemovalStatus::Refused;
        w.requests.insert(0, later);
        assert_eq!(w.range(), (35, 35));
        // The broker left the list: its request still counts.
        w.brokers.clear();
        assert_eq!(w.range(), (35, 35));
    }

    #[test]
    fn actions_are_ordered_by_kind() {
        let mut w = World::clean(1, 8);
        w.profile.emails = vec!["other@example.com".into()];
        for x in 0..12 {
            w.leak(0, &format!("Forum {x}"), &["Usernames"]);
        }
        w.leak(0, "Phone Co", &["Phone numbers"]);
        w.leak(0, "Shop", &["Passwords", "Phone numbers"]);
        w.set(0, RemovalStatus::Escalated);
        w.set(1, RemovalStatus::Sent);
        w.requests[1].req.due_at = Some(NOW - 1);
        w.set(2, RemovalStatus::NeedsForm);
        w.set(3, RemovalStatus::Refused);
        w.set(4, RemovalStatus::DraftReady);
        w.requests.pop();
        let r = w.report();
        let got: Vec<_> = r
            .actions
            .iter()
            .map(|a| (a.kind, a.severity, a.count))
            .collect();
        use VisibilityActionKind::*;
        assert_eq!(
            got,
            [
                (ChangePasswords, Severity::High, 1),
                (WatchLastingData, Severity::High, 1),
                (Complain, Severity::Medium, 2),
                (AnswerBrokers, Severity::Medium, 2),
                (SendRequests, Severity::Medium, 1),
                (CheckAddresses, Severity::Medium, 1),
                (ContactBrokers, Severity::Medium, 1),
                (ReviewAccounts, Severity::Low, 12),
            ]
        );
        assert_eq!(r.actions[7].names.len(), MAX_NAMES);
    }

    #[test]
    fn lasting_data_classes() {
        let yes = |c: &str| exposes_lasting_data(&[c.to_string()]);
        for c in [
            "Phone numbers",
            "Physical addresses",
            "Dates of birth",
            "Government issued IDs",
            "Partial credit card data",
            "Geographic locations",
            "Addresses",
        ] {
            assert!(yes(c), "{c}");
        }
        for c in [
            "Email addresses",
            "IP addresses",
            "Usernames",
            "Passwords",
            "",
        ] {
            assert!(!yes(c), "{c}");
        }
    }
}
