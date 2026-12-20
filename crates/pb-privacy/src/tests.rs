//! Service-level tests (fake SMTP, temporary state and threat-DB directories).

use super::*;
use pb_core::db::{BrokersFile, PRIVACY_BROKERS};
use std::sync::Mutex;

#[derive(Default)]
struct Hooks(Mutex<Vec<PrivacyAlert>>);

impl PrivacyHooks for Hooks {
    fn alert(&self, alert: PrivacyAlert) {
        self.0.lock().unwrap().push(alert);
    }
}

#[derive(Default)]
struct FakeSmtp {
    sent: Mutex<Vec<OutgoingMail>>,
    fail: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl MailSender for FakeSmtp {
    async fn send(&self, smtp: &SmtpSettings, mail: &OutgoingMail) -> Result<(), String> {
        assert_eq!(smtp.host, "smtp.example.com");
        assert_eq!(smtp.from_name, "Camille Test");
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("535 authentication failed".into());
        }
        self.sent.lock().unwrap().push(mail.clone());
        Ok(())
    }
}

struct Env {
    _dir: tempfile::TempDir,
    paths: Paths,
    hooks: Arc<Hooks>,
    smtp: Arc<FakeSmtp>,
    svc: Arc<PrivacyService>,
}

fn broker(id: &str, email: Option<&str>, website: &str, region: &str) -> BrokerInfo {
    BrokerInfo {
        id: id.into(),
        name: format!("Org {id}"),
        email: email.map(str::to_string),
        website: Some(website.into()),
        opt_out_url: email
            .is_none()
            .then(|| format!("https://{id}.example/optout")),
        region: region.into(),
        category: "ads".into(),
        source: "datenanfragen".into(),
        form_origins: Vec::new(),
        form_recipe: None,
    }
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(dir.path());
    let db = paths.db_current();
    std::fs::create_dir_all(db.join("privacy")).unwrap();
    let file = BrokersFile {
        format: 1,
        sources: BTreeMap::new(),
        brokers: vec![
            broker("sls", Some("dpo@sls-data.fr"), "https://sls-data.fr", "eu"),
            broker(
                "criteo",
                Some("dpo@criteo.com"),
                "https://www.criteo.com",
                "eu",
            ),
            broker("formonly", None, "https://formonly.example", "global"),
            broker(
                "spokeo",
                Some("privacy@spokeo.com"),
                "https://www.spokeo.com",
                "us",
            ),
        ],
    };
    std::fs::write(db.join(PRIVACY_BROKERS), serde_json::to_vec(&file).unwrap()).unwrap();
    let hooks = Arc::new(Hooks::default());
    let smtp = Arc::new(FakeSmtp::default());
    let mut svc = PrivacyService::build(paths.clone(), hooks.clone(), smtp.clone());
    svc.spacing = Duration::from_millis(1);
    Env {
        _dir: dir,
        paths,
        hooks,
        smtp,
        svc: Arc::new(svc),
    }
}

fn me() -> IdentityProfile {
    IdentityProfile {
        full_name: "  Camille   Test ".into(),
        emails: vec!["q@example.fr".into(), "Q@example.fr".into(), "".into()],
        phones: vec!["+33 6 12 34 56 78".into()],
        postal_address: "1 rue de la Paix\n\n75002 Paris".into(),
        previous_addresses: vec![],
        birth_date: String::new(),
        country: String::new(),
    }
}

fn cfg(mode: SendMode) -> Config {
    let mut c = Config::default();
    c.data_removal.enabled = true;
    c.data_removal.send_mode = mode;
    c.data_removal.smtp_host = "smtp.example.com".into();
    c.data_removal.from_address = "q@example.fr".into();
    c.data_removal.smtp_password = Some("pw".into());
    c
}

#[test]
fn masking_and_validation() {
    let p = validate_profile(me()).unwrap();
    assert_eq!(p.full_name, "Camille Test");
    assert_eq!(p.emails, vec!["q@example.fr"]);
    assert_eq!(p.postal_address, "1 rue de la Paix\n75002 Paris");
    assert_eq!(p.country, "FR");
    let m = mask_profile(&p);
    assert_eq!(m.full_name, "C****** T***");
    assert_eq!(m.emails, vec!["q***@example.fr"]);
    assert_eq!(m.phones, vec!["*********78"]);
    assert_eq!(m.postal_address, "***");
    assert!(m.birth_date.is_empty());
    let mut bad = me();
    bad.emails = vec!["nope".into()];
    assert!(validate_profile(bad).is_err());
    let mut bad = me();
    bad.birth_date = "02/01/1999".into();
    assert!(validate_profile(bad).is_err());
    let mut bad = me();
    bad.full_name = " ".into();
    assert!(validate_profile(bad).is_err());
    let mut bad = me();
    bad.phones = vec!["call me; rm -rf".into()];
    assert!(validate_profile(bad).is_err());
}

#[tokio::test]
async fn profile_persistence() {
    let e = env();
    assert_eq!(e.svc.get_profile(true).await, IdentityProfile::default());
    let masked = e.svc.set_profile(me()).await.unwrap();
    assert_eq!(masked.emails, vec!["q***@example.fr"]);
    assert_eq!(e.svc.get_profile(true).await.full_name, "Camille Test");
    // Reload from disk.
    let again = PrivacyService::with_sender(e.paths.clone(), e.hooks.clone(), e.smtp.clone());
    assert_eq!(again.get_profile(true).await.emails, vec!["q@example.fr"]);
    assert_eq!(again.get_profile(false).await.full_name, "C****** T***");
}

#[tokio::test]
async fn smtp_campaign() {
    let e = env();
    let c = cfg(SendMode::Smtp);
    assert!(
        e.svc.start_removal(&c, None).await.is_err(),
        "profile required"
    );
    e.svc.set_profile(me()).await.unwrap();
    let mut off = c.clone();
    off.data_removal.enabled = false;
    assert!(e.svc.start_removal(&off, None).await.is_err());
    assert_eq!(e.svc.brokers(&c).await.len(), 3, "eu + global by default");
    let s = e.svc.start_removal(&c, None).await.unwrap();
    assert_eq!((s.total, s.queued, s.needs_action), (3, 2, 1));
    assert!(s.next_send_at.is_some());
    // Idempotent.
    assert_eq!(e.svc.start_removal(&c, None).await.unwrap().total, 3);
    assert!(
        e.svc
            .start_removal(&c, Some(vec!["spokeo".into()]))
            .await
            .is_err(),
        "us not selected"
    );

    let (_tx, mut rx) = watch::channel(false);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    // Spacing (30 s) stops the loop after one email.
    {
        let sent = e.smtp.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].to == "dpo@sls-data.fr" || sent[0].to == "dpo@criteo.com");
    }
    e.svc.state.lock().await.outbox.last_sent_at -= 60;
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let sent = e.smtp.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    let fr = sent.iter().find(|m| m.to == "dpo@sls-data.fr").unwrap();
    assert!(fr.subject.starts_with("Demande d'effacement"));
    let en = sent.iter().find(|m| m.to == "dpo@criteo.com").unwrap();
    assert!(en.subject.starts_with("Request for erasure"));
    let reqs = e.svc.requests().await;
    assert_eq!(
        reqs.iter()
            .filter(|r| r.status == RemovalStatus::Sent)
            .count(),
        2
    );
    assert!(
        reqs.iter()
            .all(|r| r.status != RemovalStatus::Sent
                || r.due_at == r.sent_at.map(|t| t + 30 * 86_400))
    );
    let st = e.svc.state.lock().await;
    assert_eq!(st.outbox.sent_today(&local_day(pb_core::now_ts())), 2);
    drop(st);
    // Quota: max 2 per day.
    let mut c2 = c.clone();
    c2.data_removal.max_emails_per_day = 2;
    {
        let mut st = e.svc.state.lock().await;
        st.outbox.last_sent_at -= 60;
        let r = st
            .requests
            .requests
            .iter_mut()
            .find(|r| r.req.status == RemovalStatus::Sent)
            .unwrap();
        r.req.due_at = Some(0);
    }
    e.svc.tick(&c2, pb_core::now_ts(), &mut rx).await;
    assert_eq!(e.smtp.sent.lock().unwrap().len(), 2, "quota reached");
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let sent = e.smtp.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 3);
    assert!(sent[2].subject.starts_with("Relance") || sent[2].subject.starts_with("Reminder"));
    assert!(e
        .svc
        .requests()
        .await
        .iter()
        .any(|r| r.status == RemovalStatus::Reminded));
    // Files are private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(e.paths.privacy_dir().join(REQUESTS_FILE)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn smtp_failure_alerts_and_retries() {
    let e = env();
    let c = cfg(SendMode::Smtp);
    e.svc.set_profile(me()).await.unwrap();
    e.svc
        .start_removal(&c, Some(vec!["sls".into()]))
        .await
        .unwrap();
    e.smtp.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let (_tx, mut rx) = watch::channel(false);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let reqs = e.svc.requests().await;
    assert_eq!(reqs[0].status, RemovalStatus::Queued);
    assert!(reqs[0].last_error.as_deref().unwrap().contains("535"));
    let alerts = e.hooks.0.lock().unwrap().clone();
    assert!(alerts.iter().any(|a| a.title.contains("envoi")));
    // Not retried before tomorrow.
    e.svc.state.lock().await.outbox.last_sent_at -= 60;
    e.smtp
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert!(e.smtp.sent.lock().unwrap().is_empty());
    assert_eq!(
        e.svc.state.lock().await.outbox.sent,
        0,
        "failures do not consume the quota"
    );
}

#[tokio::test]
async fn drafts_reminder_escalation_complaint() {
    let e = env();
    let c = cfg(SendMode::Drafts);
    e.svc.set_profile(me()).await.unwrap();
    e.svc.start_removal(&c, None).await.unwrap();
    let reqs = e.svc.requests().await;
    let sls = reqs.iter().find(|r| r.broker_id == "sls").unwrap().clone();
    let form = reqs
        .iter()
        .find(|r| r.broker_id == "formonly")
        .unwrap()
        .clone();
    assert!(e
        .svc
        .draft(&c, &form.id)
        .await
        .unwrap_err()
        .to_string()
        .contains("formulaire"));
    let d = e.svc.draft(&c, &sls.id).await.unwrap();
    assert_eq!(d.to, "dpo@sls-data.fr");
    assert!(d.body.contains("- Nom : Camille Test"));
    assert_eq!(
        e.svc
            .requests()
            .await
            .iter()
            .find(|r| r.id == sls.id)
            .unwrap()
            .status,
        RemovalStatus::DraftReady
    );
    let (_tx, mut rx) = watch::channel(false);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert!(
        e.smtp.sent.lock().unwrap().is_empty(),
        "drafts mode never sends"
    );
    // The user sent it 31 days ago.
    e.svc
        .update_request(
            &sls.id,
            RemovalStatus::Sent,
            Some("envoyé depuis Mail".into()),
        )
        .await
        .unwrap();
    {
        let mut st = e.svc.state.lock().await;
        let r = st
            .requests
            .requests
            .iter_mut()
            .find(|r| r.req.id == sls.id)
            .unwrap();
        r.req.sent_at = Some(pb_core::now_ts() - 31 * 86_400);
        r.req.due_at = Some(pb_core::now_ts() - 86_400);
    }
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert!(e
        .hooks
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.title.contains("relance")));
    let n = e.hooks.0.lock().unwrap().len();
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert_eq!(
        e.hooks.0.lock().unwrap().len(),
        n,
        "one reminder alert per day"
    );
    let rem = e.svc.draft(&c, &sls.id).await.unwrap();
    assert!(rem.subject.starts_with("Relance"));
    e.svc
        .update_request(&sls.id, RemovalStatus::Reminded, None)
        .await
        .unwrap();
    {
        let mut st = e.svc.state.lock().await;
        let r = st
            .requests
            .requests
            .iter_mut()
            .find(|r| r.req.id == sls.id)
            .unwrap();
        r.req.reminded_at = Some(pb_core::now_ts() - 16 * 86_400);
    }
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let r = e
        .svc
        .requests()
        .await
        .into_iter()
        .find(|r| r.id == sls.id)
        .unwrap();
    assert_eq!(r.status, RemovalStatus::Escalated);
    assert!(e
        .hooks
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.title.contains("sans réponse")));
    let comp = e.svc.complaint(&c, &sls.id).await.unwrap();
    assert_eq!(comp.authority, "CNIL");
    assert!(comp
        .text
        .contains("Org sls\ndpo@sls-data.fr\nhttps://sls-data.fr"));
    let s = e.svc.summary(&c).await;
    assert!(s.overdue >= 1 && s.next_send_at.is_none());
    // Completed + repeat.
    e.svc
        .update_request(&sls.id, RemovalStatus::Completed, None)
        .await
        .unwrap();
    {
        let mut st = e.svc.state.lock().await;
        let r = st
            .requests
            .requests
            .iter_mut()
            .find(|r| r.req.id == sls.id)
            .unwrap();
        r.req.closed_at = Some(pb_core::now_ts() - 181 * 86_400);
    }
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let open_sls = e
        .svc
        .requests()
        .await
        .into_iter()
        .filter(|r| r.broker_id == "sls" && r.status == RemovalStatus::Queued)
        .count();
    assert_eq!(open_sls, 1);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert_eq!(
        e.svc
            .requests()
            .await
            .iter()
            .filter(|r| r.broker_id == "sls")
            .count(),
        2,
        "no duplicate repeat"
    );
}

#[test]
fn findings_merge() {
    let mut f = vec![];
    let hit = |n: &str| breach::Hit {
        breach: n.into(),
        date: Some("2015".into()),
        data_classes: vec!["Passwords".into()],
    };
    let new = merge_findings(
        &mut f,
        &[("a@x.fr".into(), vec![hit("A"), hit("B"), hit("a")])],
        10,
    );
    assert_eq!(new.len(), 2);
    let new = merge_findings(&mut f, &[("a@x.fr".into(), vec![hit("A"), hit("C")])], 20);
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].breach, "C");
    assert_eq!(f.iter().filter(|x| x.new).count(), 1);
    assert_eq!(f.len(), 3);
}

#[test]
fn local_days() {
    let now = pb_core::now_ts();
    let next = next_local_midnight(now);
    assert!(next > now && next - now <= 25 * 3600);
    assert_ne!(local_day(now), local_day(next));
}

#[tokio::test]
async fn starting_a_campaign_sends_without_waiting_for_the_next_pass() {
    let e = env();
    let c = cfg(SendMode::Smtp);
    e.svc.set_profile(me()).await.unwrap();
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(c.clone()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(e.svc.clone().run(cfg_rx, stop_rx));
    // Let the loop reach its first wait (60 s), then start: the kick must cut that wait short.
    tokio::time::sleep(Duration::from_millis(50)).await;
    e.svc.start_removal(&c, None).await.unwrap();
    let mut sent = 0;
    for _ in 0..100 {
        sent = e.smtp.sent.lock().unwrap().len();
        if sent > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sent, 1);
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("la boucle ne s'est pas arrêtée")
        .unwrap();
}

#[tokio::test]
async fn shutdown_during_send_spacing_stops_run_promptly() {
    let mut e = env();
    // Espacement très long : `send_due` reste bloqué dans son attente après le premier envoi.
    Arc::get_mut(&mut e.svc).unwrap().spacing = Duration::from_secs(3600);
    let c = cfg(SendMode::Smtp);
    e.svc.set_profile(me()).await.unwrap();
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(c.clone()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(e.svc.clone().run(cfg_rx, stop_rx));
    tokio::time::sleep(Duration::from_millis(50)).await;
    e.svc.start_removal(&c, None).await.unwrap();
    for _ in 0..250 {
        if !e.smtp.sent.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(e.smtp.sent.lock().unwrap().len(), 1);
    // L'arrêt tombe pendant l'attente d'espacement : `run` doit rendre la main aussitôt.
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("la boucle ne s'est pas arrêtée")
        .unwrap();
}

#[tokio::test]
async fn incomplete_smtp_account_is_reported() {
    let e = env();
    let mut c = cfg(SendMode::Smtp);
    e.svc.set_profile(me()).await.unwrap();
    e.svc.start_removal(&c, None).await.unwrap();
    c.data_removal.smtp_host.clear();
    let (_tx, mut rx) = watch::channel(false);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    assert!(e.smtp.sent.lock().unwrap().is_empty());
    assert!(e
        .hooks
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.key.starts_with("privacy:smtp-config:")));
}

// ----- Mail agent -----

struct FakeModel {
    calls: Mutex<Vec<String>>,
    fail: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl agent::classify::Classifier for FakeModel {
    fn name(&self) -> String {
        "fake:1b".into()
    }
    async fn classify(
        &self,
        input: &agent::classify::ClassifyInput<'_>,
    ) -> Result<agent::classify::Classification, String> {
        self.calls
            .lock()
            .unwrap()
            .push(input.broker_name.to_string());
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("model down".into());
        }
        // A real model labels; here the body names the label (the code must not trust it beyond that).
        let kind = if input.body.contains("supprim") {
            ReplyKind::Erased
        } else if input.body.contains("identit") {
            ReplyKind::IdentityRequested
        } else {
            ReplyKind::Acknowledged
        };
        Ok(agent::classify::Classification {
            kind,
            summary: "résumé".into(),
            form_url: None,
        })
    }
}

fn raw(from: &str, subject: &str, extra: &str, body: &str) -> Vec<u8> {
    format!("From: {from}\r\nSubject: {subject}\r\nMessage-ID: <{}@x>\r\n{extra}Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n", uuid::Uuid::new_v4())
        .into_bytes()
}

#[tokio::test]
async fn mail_agent_reads_answers_and_never_acts_for_you() {
    let e = env();
    let c = cfg(SendMode::Smtp);
    e.svc.set_profile(me()).await.unwrap();
    e.svc.start_removal(&c, None).await.unwrap();
    let (_tx, mut rx) = watch::channel(false);
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    e.svc.state.lock().await.outbox.last_sent_at -= 60;
    e.svc.tick(&c, pb_core::now_ts(), &mut rx).await;
    let sent = e.smtp.sent.lock().unwrap().clone();
    let sls = sent.iter().find(|m| m.to == "dpo@sls-data.fr").unwrap();
    assert!(sls.subject.contains("[Réf. PB-"), "{}", sls.subject);
    let msgid = sls.message_id.clone().unwrap();
    assert!(msgid.starts_with("<pb.") && msgid.ends_with("@example.fr>"));

    let model = FakeModel {
        calls: Mutex::new(vec![]),
        fail: Default::default(),
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let items = [
        // Answer to our Message-ID from a ticketing domain: erased.
        (
            10,
            raw(
                "support@tickets.example",
                "Re: votre demande",
                &format!(
                    "In-Reply-To: {msgid}\r\nAuthentication-Results: mx.example.fr; dmarc=pass header.from=tickets.example\r\n"
                ),
                "Vos données ont été supprimées.",
            ),
        ),
        // Matched by domain: asks for an identity document.
        (
            11,
            raw(
                "privacy@criteo.com",
                "Your request",
                "Authentication-Results: mx.example.fr; dkim=pass header.d=criteo.com\r\n",
                "Please send a copy of your identity document.",
            ),
        ),
        // Spoofed (DKIM/DMARC failed): ignored, never shown to the model.
        (
            12,
            raw(
                "dpo@criteo.com",
                "done",
                "Authentication-Results: mx; dkim=fail; dmarc=fail\r\n",
                "supprimées",
            ),
        ),
        // Unrelated newsletter: never shown to the model.
        (13, raw("news@shop.example", "Promo", "", "-50 %")),
        // Bounce: decided by the headers.
        (
            14,
            raw(
                "MAILER-DAEMON@mx.example.fr",
                "Undelivered Mail Returned to Sender",
                "In-Reply-To: <pb.00000000-0000-4000-8000-000000000000.1@x>\r\n",
                "550",
            ),
        ),
    ];
    let parsed = items
        .iter()
        .map(|(u, r)| (*u, agent::parse::parse(*u, r)))
        .collect();
    let rep = e
        .svc
        .agent_process(
            "imap|rgpd|INBOX",
            77,
            parsed,
            &model,
            &cancel,
            1_800_000_000,
        )
        .await;
    assert_eq!(rep.fetched, 5);
    assert_eq!(
        rep.matched, 2,
        "spoofed, newsletter and the unknown bounce are not matched"
    );
    assert_eq!(model.calls.lock().unwrap().len(), 2);
    assert_eq!(rep.completed, vec!["Org sls".to_string()]);
    assert_eq!(rep.needs_you, vec!["Org criteo".to_string()]);
    let reqs = e.svc.requests().await;
    let st = |id: &str| reqs.iter().find(|r| r.broker_id == id).unwrap().clone();
    assert_eq!(st("sls").status, RemovalStatus::Completed);
    assert_eq!(st("criteo").status, RemovalStatus::NeedsYou);
    assert_eq!(
        st("criteo").last_reply_kind,
        Some(ReplyKind::IdentityRequested)
    );
    // Nothing was sent on your behalf.
    assert_eq!(e.smtp.sent.lock().unwrap().len(), 2);
    assert!(e
        .hooks
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.title.contains("attendent ta réponse")));
    let status = e.svc.agent_status(MailAgentStatus::default()).await;
    assert_eq!(status.last_matched, 2);
    assert_eq!(status.needs_you, 2, "criteo + the form-only broker");
    assert_eq!(status.events.len(), 2);
    assert_eq!(e.svc.state.lock().await.agent.last_uid, 14);
    // A NeedsYou request has no letter to hand out.
    let criteo = st("criteo").id;
    assert!(e.svc.draft(&c, &criteo).await.is_err());

    // Re-delivered message: not applied twice. Model down: the cursor stays before the failed message.
    model.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let again = vec![
        (15, agent::parse::parse(15, &items[0].1)),
        (
            16,
            agent::parse::parse(
                16,
                &raw(
                    "privacy@criteo.com",
                    "Re",
                    "Authentication-Results: mx.example.fr; dkim=pass header.d=criteo.com\r\n",
                    "x",
                ),
            ),
        ),
    ];
    let rep = e
        .svc
        .agent_process("imap|rgpd|INBOX", 77, again, &model, &cancel, 1_800_000_100)
        .await;
    assert!(rep.error.is_some());
    assert_eq!(e.svc.state.lock().await.agent.last_uid, 15);
}

#[tokio::test]
async fn web_form_plan_result_and_audit() {
    use pb_core::model::{FieldFill, FormField, FormRecipe, IdentityKey};
    let e = env();
    let mut form = broker("formonly", None, "https://formonly.example", "global");
    form.form_origins = vec!["https://formonly.example".into()];
    form.form_recipe = Some(FormRecipe {
        fields: vec![
            FormField {
                selector: "#name".into(),
                fill: FieldFill::Identity(IdentityKey::FullName),
            },
            FormField {
                selector: "#email".into(),
                fill: FieldFill::Identity(IdentityKey::Email),
            },
        ],
        submit: None,
        success_text: Some("Merci".into()),
        success_path: None,
        captcha: false,
    });
    let file = BrokersFile {
        format: 1,
        sources: BTreeMap::new(),
        brokers: vec![form],
    };
    std::fs::write(
        e.paths.db_current().join(PRIVACY_BROKERS),
        serde_json::to_vec(&file).unwrap(),
    )
    .unwrap();
    let c = cfg(SendMode::Drafts);
    e.svc.set_profile(me()).await.unwrap();
    e.svc.start_removal(&c, None).await.unwrap();
    let id = e.svc.requests().await[0].id.clone();
    // Off by default.
    assert!(e.svc.form_plan(&id).await.is_err());
    e.svc
        .set_forms_settings(true, BTreeMap::new())
        .await
        .unwrap();
    // Checking issues no plan: a result is still refused.
    e.svc.form_check(&id).await.unwrap();
    assert!(e.svc.state.lock().await.form_plans.is_empty());
    let plan = e.svc.form_plan(&id).await.unwrap();
    assert_eq!(plan.mode, forms::FormMode::Review);
    // A result for a plan the daemon did not issue is refused.
    let mut res = forms::FormResult {
        request_id: id.clone(),
        recipe_hash: "forged".into(),
        submitted: true,
        confirmed_by_user: true,
        final_url: "https://formonly.example/merci".into(),
        success_text_seen: true,
        ..Default::default()
    };
    assert!(e.svc.form_result(res.clone()).await.is_err());
    let plan = e.svc.form_plan(&id).await.unwrap();
    res.recipe_hash = plan.recipe_hash.clone();
    let (outcome, req) = e.svc.form_result(res.clone()).await.unwrap();
    assert_eq!(outcome, forms::Outcome::Sent);
    assert_eq!(req.status, RemovalStatus::Sent);
    // Reported once only.
    assert!(e.svc.form_result(res).await.is_err());
    let audit = std::fs::read_to_string(e.paths.privacy_dir().join(FORM_AUDIT_FILE)).unwrap();
    assert_eq!(audit.lines().count(), 1);
    assert!(!audit.contains("q@example.fr"));
    // Persisted: confirmation and counters survive a restart.
    let again = PrivacyService::with_sender(e.paths.clone(), e.hooks.clone(), e.smtp.clone());
    let f = again.forms_settings().await;
    assert!(f.enabled && f.confirmed.contains_key("formonly") && f.submissions.len() == 1);
}

/// A page that leaves its verified origins pauses everything and raises an alert; so does a form sent
/// without a visible confirmation (the request then waits for you).
#[tokio::test]
async fn web_form_problems_raise_alerts() {
    use pb_core::model::{FieldFill, FormField, FormRecipe, IdentityKey};
    let e = env();
    let brokers = ["one", "two"]
        .map(|id| {
            let mut b = broker(id, None, "https://x.example", "global");
            b.form_origins = vec![format!("https://{id}.example")];
            b.form_recipe = Some(FormRecipe {
                fields: vec![FormField {
                    selector: "#email".into(),
                    fill: FieldFill::Identity(IdentityKey::Email),
                }],
                submit: None,
                success_text: Some("Merci".into()),
                success_path: None,
                captcha: false,
            });
            b
        })
        .to_vec();
    let file = BrokersFile {
        format: 1,
        sources: BTreeMap::new(),
        brokers,
    };
    std::fs::write(
        e.paths.db_current().join(PRIVACY_BROKERS),
        serde_json::to_vec(&file).unwrap(),
    )
    .unwrap();
    e.svc.set_profile(me()).await.unwrap();
    e.svc
        .start_removal(&cfg(SendMode::Drafts), None)
        .await
        .unwrap();
    e.svc
        .set_forms_settings(true, BTreeMap::new())
        .await
        .unwrap();
    let reqs = e.svc.requests().await;
    let id = |b: &str| reqs.iter().find(|r| r.broker_id == b).unwrap().id.clone();
    let run = |id: String, submitted: bool, final_url: &'static str| {
        let svc = e.svc.clone();
        async move {
            let plan = svc.form_plan(&id).await.unwrap();
            svc.form_result(forms::FormResult {
                request_id: id,
                recipe_hash: plan.recipe_hash,
                submitted,
                final_url: final_url.into(),
                ..Default::default()
            })
            .await
            .unwrap()
        }
    };

    let (outcome, r) = run(id("one"), true, "https://one.example/rgpd").await;
    assert_eq!(outcome, forms::Outcome::Unconfirmed);
    assert_eq!(r.status, RemovalStatus::NeedsYou);
    // The user closed the review: nothing to alert about.
    let (outcome, _) = run(id("two"), false, "").await;
    assert_eq!(outcome, forms::Outcome::NotSent);
    let (outcome, r) = run(id("two"), false, "https://evil.example/login").await;
    assert_eq!(outcome, forms::Outcome::Offsite);
    assert_eq!(r.status, RemovalStatus::NeedsForm);

    let alerts = e.hooks.0.lock().unwrap().clone();
    let forms_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| a.key.starts_with("privacy:form:"))
        .collect();
    assert_eq!(forms_alerts.len(), 2);
    assert_eq!(forms_alerts[0].severity, Severity::Medium);
    assert_eq!(forms_alerts[1].severity, Severity::High);
    assert!(forms_alerts[1].message.contains("https://evil.example,"));
    assert!(forms_alerts[1].message.contains("Rien n'a été envoyé"));

    // Paused until you resume.
    let refusal = e.svc.form_check(&id("two")).await.unwrap_err();
    assert!(refusal.to_string().contains("pause"), "{refusal}");
    e.svc.resume_forms().await.unwrap();
    e.svc.form_check(&id("two")).await.unwrap();
}
