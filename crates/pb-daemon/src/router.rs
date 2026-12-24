//! IPC request router: one function per command of [`pb_core::ipc::Request`].
//! Authorization (mutating commands) is enforced by the server before calling [`handle`].

use crate::actions;
use crate::backends::ScanOpts;
use crate::ctx::Ctx;
use crate::jobs::{self, CancelOutcome, JobSpec};
use crate::scheduler;
use pb_core::config::Config;
use pb_core::ipc::*;
use pb_core::model::*;
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;

/// Placeholder returned instead of secrets to peers that may not change the configuration.
pub const REDACTED: &str = "********";
/// Max paths in one `scan` request.
pub const MAX_SCAN_PATHS: usize = 1_000;
/// Max pause.
pub const MAX_PAUSE_MINUTES: u32 = 7 * 24 * 60;
/// uBlock Origin Lite store pages.
pub const CHROME_UBOL_URL: &str =
    "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh";
pub const SAFARI_UBOL_URL: &str = "https://apps.apple.com/app/id6745342698";
/// kv key holding the pause deadline.
pub const KV_PAUSED_UNTIL: &str = "paused_until";

/// The connected client, as seen by the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub pid: Option<i32>,
    pub exe: Option<PathBuf>,
    /// Allowed to run mutating commands.
    pub can_mutate: bool,
    /// Root or administrator-approved for this request (secrets may be returned).
    pub admin: bool,
    /// The installed CLI run by a non-root user: anything can start it, so it gets less than the app
    /// (`Request::cli_needs_admin`).
    pub cli: bool,
}

impl Peer {
    /// May receive paths and alert details: the installed app (not the non-root CLI, which anything can
    /// start), root or an administrator-approved request. Same rule for events (IPC-2) and lists (IPC-8).
    pub fn sees_sensitive(&self) -> bool {
        (self.can_mutate && !self.cli) || self.admin
    }
}

fn unfinished(s: &ScanJobSummary) -> bool {
    matches!(s.state, JobState::Queued | JobState::Running)
}

/// Job stored as queued / running that is no longer in memory. A job enters the memory before the
/// database and leaves it once its row is up to date (`JobManager`, `settling`): read again, the row is final, unless the database refused
/// that write (full disk). Then it would say `running` until the next start: report it as failed.
async fn settle_orphan(ctx: &Arc<Ctx>, s: ScanJobSummary) -> Result<ScanJobSummary, IpcError> {
    let id = s.job_id.clone();
    let mut s = ctx
        .store
        .run(move |st| st.get_job_summary(&id))
        .await?
        .unwrap_or(s);
    if unfinished(&s) {
        s.state = JobState::Failed;
        s.current_path = None;
    }
    Ok(s)
}

fn vpn_status_json(peer: &Peer, s: VpnStatus) -> Result<Value, IpcError> {
    if peer.sees_sensitive() {
        json(&s)
    } else {
        json(&hide_vpn_status(s))
    }
}

fn tor_status_json(peer: &Peer, s: TorStatus) -> Result<Value, IpcError> {
    if peer.sees_sensitive() {
        json(&s)
    } else {
        json(&hide_tor_status(s))
    }
}

fn leak_test_json(peer: &Peer, t: LeakTestResult) -> Result<Value, IpcError> {
    if peer.sees_sensitive() {
        json(&t)
    } else {
        json(&hide_leak_test(t))
    }
}

fn json<T: Serialize>(v: &T) -> Result<Value, IpcError> {
    serde_json::to_value(v).map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
}

fn bad(msg: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::BadRequest, msg)
}

async fn blocking<T, F>(f: F) -> Result<T, IpcError>
where
    F: FnOnce() -> Result<T, crate::backends::BackendError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)
}

/// Every secret field of the configuration.
fn secrets_mut(c: &mut Config) -> [&mut Option<String>; 6] {
    [
        &mut c.updates.github_token,
        &mut c.privacy.virustotal_api_key,
        &mut c.data_removal.smtp_password,
        &mut c.breach.hibp_api_key,
        &mut c.aliases.api_key,
        &mut c.mail_agent.imap_password,
    ]
}

/// Where each secret of [`secrets_mut`] is sent (same order): a redacted secret is only kept when this
/// is unchanged, otherwise a client that cannot read it could redirect it to its own server (audit NET-6).
fn secret_destinations(c: &Config) -> [String; 6] {
    [
        String::new(),
        String::new(),
        format!(
            "{}:{}",
            c.data_removal.smtp_host.trim().to_ascii_lowercase(),
            c.data_removal.smtp_port
        ),
        String::new(),
        format!(
            "{:?} {}",
            c.aliases.provider,
            c.aliases.base_url.trim().to_ascii_lowercase()
        ),
        format!(
            "{}:{}",
            c.mail_agent.imap_host.trim().to_ascii_lowercase(),
            c.mail_agent.imap_port
        ),
    ]
}

/// `q.m@example.com` -> `q***1a2b@example.com` (first character, `***`, 4 hex digits of the SHA-256 of the
/// value so two masked values never collide, domain); without `@`: `q***1a2b`. Empty stays empty.
pub fn mask_identifier(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let Some(first) = s.chars().next() else {
        return String::new();
    };
    let tag: String = hex::encode(Sha256::digest(s.as_bytes()))
        .chars()
        .take(4)
        .collect();
    match s.rsplit_once('@') {
        Some((_, domain)) => format!("{first}***{tag}@{domain}"),
        None => format!("{first}***{tag}"),
    }
}

/// Hide secrets and mask personal identifiers (monitored addresses, SMTP sender and login), like the GDPR
/// identity: shown in clear only with administrator approval.
pub fn redact(cfg: &Config) -> Config {
    let mut c = cfg.clone();
    for s in secrets_mut(&mut c) {
        if s.is_some() {
            *s = Some(REDACTED.into());
        }
    }
    for e in &mut c.breach.emails {
        *e = mask_identifier(e);
    }
    c.data_removal.from_address = mask_identifier(&c.data_removal.from_address);
    c.data_removal.smtp_username = mask_identifier(&c.data_removal.smtp_username);
    c.mail_agent.imap_username = mask_identifier(&c.mail_agent.imap_username);
    c.tor.apps = masked_apps(cfg);
    c
}

/// The applications of the Tor mode: distinct paths that pass the checks of the configuration.
fn masked_apps(cfg: &Config) -> Vec<String> {
    (1..=cfg.tor.apps.len())
        .map(|i| format!("/***{i}.app"))
        .collect()
}

/// Original of a masked value sent back (masks are unique per value).
fn unmask(value: &str, originals: &[String]) -> Option<String> {
    if !value.contains("***") {
        return None;
    }
    originals
        .iter()
        .find(|o| mask_identifier(o) == value)
        .cloned()
}

/// A client sending back a redacted config keeps the stored secrets and identifiers.
/// A secret whose destination (server, alias service) changed is dropped instead: re-enter it.
pub fn unredact(new: &mut Config, old: &Config) {
    let mut old_c = old.clone();
    let same = secret_destinations(new)
        .into_iter()
        .zip(secret_destinations(old))
        .map(|(n, o)| n == o)
        .collect::<Vec<_>>();
    for ((n, o), same) in secrets_mut(new)
        .into_iter()
        .zip(secrets_mut(&mut old_c))
        .zip(same)
    {
        if n.as_deref() == Some(REDACTED) {
            *n = if same { o.clone() } else { None };
        }
    }
    for e in &mut new.breach.emails {
        if let Some(o) = unmask(e, &old.breach.emails) {
            *e = o;
        }
    }
    for a in &mut new.tor.apps {
        if let Some(i) = masked_apps(old).iter().position(|m| m == a) {
            *a = old.tor.apps[i].clone();
        }
    }
    let from = std::slice::from_ref(&old.data_removal.from_address);
    if let Some(o) = unmask(&new.data_removal.from_address, from) {
        new.data_removal.from_address = o;
    }
    let user = std::slice::from_ref(&old.data_removal.smtp_username);
    if let Some(o) = unmask(&new.data_removal.smtp_username, user) {
        new.data_removal.smtp_username = o;
    }
    let imap = std::slice::from_ref(&old.mail_agent.imap_username);
    if let Some(o) = unmask(&new.mail_agent.imap_username, imap) {
        new.mail_agent.imap_username = o;
    }
}

/// Dispatch one request. `Subscribe` is handled by the server (this returns `null` for it).
pub async fn handle(ctx: &Arc<Ctx>, peer: &Peer, req: Request) -> Result<Value, IpcError> {
    match req {
        Request::Ping => json(&PingResponse {
            version: pb_core::VERSION.into(),
            protocol: PROTOCOL_VERSION,
        }),
        Request::Status => json(&crate::status::refresh(ctx).await),
        Request::Scan {
            paths,
            recursive,
            use_clamav,
            report_only,
        } => scan(ctx, peer, paths, recursive, use_clamav, report_only).await,
        Request::CancelScan { job_id } => match ctx.jobs.cancel(&job_id) {
            CancelOutcome::Signalled => Ok(Value::Null),
            CancelOutcome::Dequeued(j) => {
                jobs::finalize_dequeued(ctx, j).await;
                Ok(Value::Null)
            }
            CancelOutcome::NotFound => Err(IpcError::new(
                ErrorCode::NotFound,
                "aucune analyse en cours avec cet identifiant",
            )),
        },
        Request::ListJobs { limit } => {
            let limit = limit.clamp(1, 1_000);
            let mut list = ctx.store.run(move |s| s.list_jobs(limit)).await?;
            let visible = ctx.jobs.visible();
            for s in list.iter_mut().filter(|s| unfinished(s)) {
                if !visible.iter().any(|j| j.id == s.job_id) {
                    *s = settle_orphan(ctx, s.clone()).await?;
                }
            }
            for j in visible {
                let live = j.summary();
                match list.iter_mut().find(|s| s.job_id == live.job_id) {
                    Some(s) => *s = live,
                    None => list.insert(0, live),
                }
            }
            list.truncate(limit as usize);
            if !peer.sees_sensitive() {
                list = list.into_iter().map(hide_job).collect();
            }
            json(&list)
        }
        Request::GetJob { job_id } => {
            let id = job_id.clone();
            let mut detail = ctx
                .store
                .run(move |s| s.get_job(&id))
                .await?
                .ok_or_else(|| {
                    IpcError::new(ErrorCode::NotFound, format!("analyse {job_id} introuvable"))
                })?;
            if let Some(live) = ctx.jobs.get(&job_id) {
                detail.summary = live.summary();
            } else if unfinished(&detail.summary) {
                detail.summary = settle_orphan(ctx, detail.summary).await?;
            }
            json(&detail)
        }
        Request::ListAlerts {
            limit,
            include_resolved,
            before_id,
        } => {
            let limit = limit.clamp(1, 10_000);
            let mut list = ctx
                .store
                .run(move |s| s.list_alerts_page(limit, include_resolved, before_id))
                .await?;
            if !peer.sees_sensitive() {
                list = list.into_iter().map(hide_alert).collect();
            }
            json(&list)
        }
        Request::ExportAlerts {
            format,
            from,
            to,
            include_resolved,
            min_severity,
            lang,
        } => json(
            &crate::alert_export::export(
                ctx,
                format,
                from,
                to,
                include_resolved,
                min_severity,
                lang,
            )
            .await?,
        ),
        Request::ResolveAlert { alert_id, action } => {
            json(&actions::resolve_alert(ctx, alert_id, action, peer.admin).await?)
        }
        Request::ListQuarantine => {
            let q = ctx.backends.quarantine.clone();
            let mut list = blocking(move || q.list()).await?;
            list.sort_by_key(|e| std::cmp::Reverse(e.quarantined_at));
            if !peer.sees_sensitive() {
                list = list.into_iter().map(hide_quarantine_entry).collect();
            }
            json(&list)
        }
        Request::QuarantinePath { path } => json(&actions::quarantine_manual(ctx, &path).await?),
        Request::Restore { entry_id, allow } => {
            let restored = actions::restore_entry(ctx, &entry_id, allow).await?;
            Ok(serde_json::json!({ "restored_path": restored }))
        }
        Request::DeleteQuarantined { entry_id } => {
            actions::delete_entry(ctx, &entry_id).await?;
            Ok(Value::Null)
        }
        Request::ReportFalsePositive { sha256, path, note } => {
            actions::report_false_positive(ctx, &sha256, path, note).await?;
            Ok(Value::Null)
        }
        Request::ListPersistence { only_new } => {
            json(&ctx.store.run(move |s| s.list_persistence(only_new)).await?)
        }
        Request::SetPersistenceStatus { item_id, status } => {
            json(&crate::persistence::set_status(ctx, &item_id, status).await?)
        }
        Request::ListDevices { kind } => json(&ctx.store.run(move |s| s.list_devices(kind)).await?),
        Request::SetDeviceTrust { device_id, trust } => {
            json(&crate::devices::set_device_trust(ctx, &device_id, trust).await?)
        }
        Request::UpdateNow { target } => {
            // Claimed before answering: a scheduled run racing this request yields `Busy` here
            // instead of a started job that never reports.
            scheduler::claim_update(ctx)?;
            let ctx2 = ctx.clone();
            tokio::spawn(async move {
                scheduler::run_claimed_updates(&ctx2, target).await;
            });
            json(&JobStarted {
                job_id: uuid::Uuid::new_v4().to_string(),
            })
        }
        Request::ListComponents => {
            let mut list = ctx.backends.updater.list_components(&ctx.config()).await;
            let db = ctx.paths.db_current();
            if let Ok(zbt) =
                tokio::task::spawn_blocking(move || crate::spyware::component_status(&db)).await
            {
                list.push(zbt);
            }
            json(&list)
        }
        Request::InstallComponent { name } => {
            validate_component_name(&name)?;
            let ctx2 = ctx.clone();
            tokio::spawn(async move {
                // Zero Breach Toolkit ships inside the signed threat-DB bundle: "installing" it means
                // fetching the latest bundle, then reporting its status (the app waits for this event).
                if name == crate::spyware::COMPONENT_NAME {
                    if let Err(e) =
                        crate::scheduler::run_updates(&ctx2, pb_core::model::UpdateTarget::Db).await
                    {
                        tracing::info!(error = %e.message, "zero-breach-toolkit: DB update skipped");
                    }
                    let db = ctx2.paths.db_current();
                    if let Ok(mut st) =
                        tokio::task::spawn_blocking(move || crate::spyware::component_status(&db))
                            .await
                    {
                        if st.state == ComponentState::NotInstalled {
                            st.message = Some(
                                "absent de la base actuelle : il arrive avec la prochaine base de menaces"
                                    .into(),
                            );
                        }
                        ctx2.bus.publish(DaemonEvent::Component(st));
                    }
                    ctx2.status_dirty.notify_one();
                    return;
                }
                let cfg = ctx2.config();
                match ctx2.backends.updater.install_component(&name, &cfg).await {
                    Ok(st) => ctx2.bus.publish(DaemonEvent::Component(st)),
                    Err(e) => {
                        tracing::warn!(component = %name, error = %e, "install failed");
                        if let Some(mut st) = ctx2
                            .backends
                            .updater
                            .list_components(&ctx2.config())
                            .await
                            .into_iter()
                            .find(|c| c.name == name)
                        {
                            st.state = ComponentState::Error;
                            st.message = Some(e.to_string());
                            ctx2.bus.publish(DaemonEvent::Component(st));
                        }
                    }
                }
                ctx2.status_dirty.notify_one();
            });
            json(&JobStarted {
                job_id: uuid::Uuid::new_v4().to_string(),
            })
        }
        Request::SetComponentAutoUpdate { name, auto_update } => {
            validate_component_name(&name)?;
            json(
                &ctx.backends
                    .updater
                    .set_component_auto_update(&name, auto_update, &ctx.config())
                    .await?,
            )
        }
        Request::GetDns => {
            let mut d = ctx.backends.dns.status(&ctx.config()).await;
            d.paused_until = ctx.dns_paused();
            json(&d)
        }
        Request::SetDns { enabled } => json(&set_dns(ctx, enabled).await?),
        Request::DnsPause { minutes } => json(&dns_pause(ctx, minutes).await?),
        Request::AdblockStatus => {
            let cfg = ctx.config();
            let (chrome, safari) = ctx
                .backends
                .updater
                .extension_states(ctx.console_home())
                .await;
            json(&AdblockStatus {
                chrome_ublock: chrome,
                safari_ublock: safari,
                dns: DnsStatus {
                    paused_until: ctx.dns_paused(),
                    ..ctx.backends.dns.status(&cfg).await
                },
                chrome_store_url: CHROME_UBOL_URL.into(),
                safari_store_url: SAFARI_UBOL_URL.into(),
            })
        }
        Request::GetConfig => {
            let cfg = ctx.config();
            json(&if peer.admin {
                (*cfg).clone()
            } else {
                redact(&cfg)
            })
        }
        // Answered redacted like GetConfig for non-admins: the client keeps it, and sends it back as is.
        Request::SetConfig { config, base } => json(&redact(&set_config(ctx, config, base).await?)),
        Request::SetProtection { paused_minutes } => {
            json(&set_protection(ctx, paused_minutes).await?)
        }
        Request::DailyReport { date } => json(&crate::daily::get(ctx, date).await?),
        Request::ListDailyReports { limit } => {
            json(&ctx.store.run(move |s| s.list_daily_reports(limit)).await?)
        }
        Request::GenerateDailyReport => json(&crate::daily::generate(ctx).await?),
        Request::WeeklyReport { week_offset } => {
            json(&crate::report::weekly(ctx, week_offset).await?)
        }
        Request::RetroHunt { days } => json(&JobStarted {
            job_id: scheduler::start_retro_hunt(ctx, days).await?,
        }),
        Request::FullScan {
            use_clamav,
            external_volumes,
        } => json(&JobStarted {
            job_id: crate::fullscan::start(ctx, ScanOrigin::FullScan, use_clamav, external_volumes)
                .await?,
        }),
        Request::SpywareScan => json(&JobStarted {
            job_id: crate::spyware::start(ctx).await?,
        }),
        Request::IphoneBackups => json(&crate::iphone::backups(ctx).await?),
        Request::IphoneCheck {
            backup_id,
            password,
        } => json(&JobStarted {
            job_id: crate::iphone::start(ctx, backup_id, password).await?,
        }),
        Request::Posture { refresh } => json(&crate::posture::get(ctx, refresh).await?),

        // ----- VPN & networks -----
        Request::VpnStatus => vpn_status_json(peer, crate::vpn::service(ctx)?.status().await),
        Request::VpnConnect => vpn_status_json(peer, crate::vpn::connect(ctx).await?),
        Request::VpnDisconnect => vpn_status_json(
            peer,
            crate::vpn::service(ctx)?
                .disconnect()
                .await
                .map_err(crate::vpn::err)?,
        ),
        Request::VpnImportProfile { profile } => {
            if profile.len() > 64 * 1024 {
                return Err(bad("profil trop long"));
            }
            json(
                &crate::vpn::service(ctx)?
                    .import_profile(&profile)
                    .await
                    .map_err(crate::vpn::err)?,
            )
        }
        Request::VpnRemoveProfile => {
            crate::vpn::service(ctx)?
                .remove_profile()
                .await
                .map_err(crate::vpn::err)?;
            Ok(Value::Null)
        }
        Request::VpnLeakTest => leak_test_json(
            peer,
            crate::vpn::service(ctx)?
                .leak_test()
                .await
                .map_err(crate::vpn::err)?,
        ),
        Request::VpnListServices => json(&crate::vpn::service(ctx)?.list_services().await),
        Request::VpnKeyStatus => json(&crate::vpn::service(ctx)?.key_status().await),
        // The answer holds the passphrase and the private key: serialised for the peer, never logged.
        Request::VpnKeyCreate {
            label,
            addresses,
            expires_days,
            kind,
            once,
        } => {
            let options = pb_vpn::vpnkey::KeyOptions {
                days: expires_days,
                kind,
                once,
            };
            json(&crate::vpn::key_create(ctx, &label, &addresses, options).await?)
        }
        Request::VpnKeyRevoke { key_id } => {
            crate::vpn::service(ctx)?
                .key_revoke(&key_id)
                .await
                .map_err(crate::vpn::err)?;
            Ok(Value::Null)
        }
        Request::VpnKeyUse { key_id } => {
            vpn_status_json(peer, crate::vpn::key_use(ctx, key_id.as_deref()).await?)
        }
        Request::ListNetworks => json(&crate::vpn::service(ctx)?.networks().await),
        Request::SetNetworkTrust {
            network_id,
            trusted,
        } => json(&crate::vpn::set_network_trust(ctx, &network_id, trusted).await?),

        // ----- Behaviour guard & snapshots -----
        Request::GuardStatus => json(&crate::guard::status(ctx).await),
        Request::ListSnapshots => json(&crate::guard::snapshots::list(ctx).await?),
        Request::CreateSnapshot => {
            if !peer.admin && !manual_snapshot_allowed(std::time::Instant::now()) {
                return Err(IpcError::new(
                    ErrorCode::Busy,
                    "un instantané vient d'être créé : réessayez dans une minute",
                ));
            }
            json(&crate::guard::snapshots::create(ctx).await?)
        }
        Request::PurgeSnapshots { since } => {
            json(&crate::guard::snapshots::purge_since(ctx, since).await?)
        }
        Request::RestoreFromSnapshot { snapshot, path } => {
            let dest = crate::guard::snapshots::restore(ctx, &snapshot, &path).await?;
            Ok(serde_json::json!({ "restored_to": dest }))
        }

        // ----- Privacy -----
        Request::PrivacyGetProfile { reveal } => json(
            &crate::privacy::service(ctx)?
                .get_profile(reveal && peer.admin)
                .await,
        ),
        Request::PrivacySetProfile { profile } => json(
            &crate::privacy::service(ctx)?
                .set_profile(profile)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::PrivacyListBrokers => {
            json(&crate::privacy::service(ctx)?.brokers(&ctx.config()).await)
        }
        Request::PrivacyListRequests => json(&crate::privacy::service(ctx)?.requests().await),
        Request::PrivacySummary => {
            json(&crate::privacy::service(ctx)?.summary(&ctx.config()).await)
        }
        Request::PrivacyStartRemoval { broker_ids } => json(
            &crate::privacy::service(ctx)?
                .start_removal(&ctx.config(), broker_ids)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::PrivacyUpdateRequest {
            request_id,
            status,
            note,
        } => {
            if note.as_ref().is_some_and(|n| n.len() > 4096) {
                return Err(bad("note trop longue"));
            }
            json(
                &crate::privacy::service(ctx)?
                    .update_request(&request_id, status, note)
                    .await
                    .map_err(crate::privacy::err)?,
            )
        }
        Request::PrivacyDraft { request_id } => json(
            &crate::privacy::service(ctx)?
                .draft(&ctx.config(), &request_id)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::MailAgentStatus => json(&crate::mailagent::status(ctx).await?),
        Request::MailAgentRun => json(&crate::mailagent::request_run(ctx).await?),
        Request::MailAgentRunNow => json(&crate::mailagent::request_run_now(ctx).await?),
        Request::PrivacyComplaint { request_id } => json(
            &crate::privacy::service(ctx)?
                .complaint(&ctx.config(), &request_id)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::PrivacyFormPlan { request_id } => {
            let svc = crate::privacy::service(ctx)?;
            // The refusal first: no password prompt for a form that would be left to the user anyway.
            svc.form_check(&request_id)
                .await
                .map_err(crate::privacy::err)?;
            if !peer.admin {
                return Err(IpcError::new(
                    ErrorCode::AuthRequired,
                    "ce formulaire sera rempli avec ton identité : autorisation administrateur requise",
                ));
            }
            json(
                &svc.form_plan(&request_id)
                    .await
                    .map_err(crate::privacy::err)?,
            )
        }
        Request::PrivacyFormResult { result } => {
            let (outcome, request) = crate::privacy::service(ctx)?
                .form_result(result)
                .await
                .map_err(crate::privacy::err)?;
            json(&FormReport { outcome, request })
        }
        Request::PrivacyFormsSettings => {
            json(&crate::privacy::service(ctx)?.forms_settings().await)
        }
        Request::PrivacySetFormsSettings { enabled, allowed } => json(
            &crate::privacy::service(ctx)?
                .set_forms_settings(enabled, allowed)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::PrivacyFormsResume => {
            let svc = crate::privacy::service(ctx)?;
            svc.resume_forms().await.map_err(crate::privacy::err)?;
            json(&svc.forms_settings().await)
        }
        Request::BreachList => json(&crate::privacy::service(ctx)?.breaches().await),
        Request::BreachCheckNow => json(
            &crate::privacy::service(ctx)?
                .check_breaches(&ctx.config())
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::BreachSetHandled {
            email,
            breach,
            handled,
        } => json(
            &crate::privacy::service(ctx)?
                .set_breach_handled(&email, &breach, handled)
                .await
                .map_err(crate::privacy::err)?,
        ),
        Request::VisibilityReport => json(
            &crate::privacy::service(ctx)?
                .visibility(&ctx.config())
                .await,
        ),
        Request::AliasList => json(&crate::privacy::service(ctx)?.aliases().await),
        Request::AliasCreate { label } => {
            let label = label.trim().to_string();
            if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
                return Err(bad("libellé invalide (1 à 200 caractères)"));
            }
            json(
                &crate::privacy::service(ctx)?
                    .create_alias(&ctx.config(), &label)
                    .await
                    .map_err(crate::privacy::err)?,
            )
        }
        Request::Subscribe => Ok(Value::Null),
        // ----- Intelligence -----
        Request::IntelStatus => json(&crate::intel::status(ctx)),
        Request::IntelScoreDomain { domain } => json(&crate::intel::score_domain(ctx, &domain)?),
        Request::IntelAllowDomain { domain } => {
            crate::intel::allow_domain(ctx, &domain).await?;
            json(&crate::intel::status(ctx))
        }
        Request::IntelMarkNormal { anomaly_id } => {
            let id = anomaly_id.trim();
            if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad("identifiant d'anomalie invalide"));
            }
            let alert = crate::intel::mark_normal(ctx, id).await?;
            crate::intel::resolve_linked_alert(ctx, alert).await;
            json(&crate::intel::status(ctx))
        }
        Request::IntelResetBaseline => {
            crate::intel::reset_baseline(ctx).await;
            json(&crate::intel::status(ctx))
        }

        // ----- Local network (LAN inventory) -----
        Request::LanStatus { network_id } => {
            json(&crate::lan::status(ctx, network_id.as_deref()).await?)
        }
        Request::LanScan { active } => json(&crate::lan::scan_now(ctx, active).await?),
        Request::LanSetDevice {
            network_id,
            mac,
            name,
            trusted,
        } => json(&crate::lan::set_device(ctx, &network_id, &mac, name, trusted).await?),
        Request::LanForgetDevice { network_id, mac } => {
            crate::lan::forget_device(ctx, &network_id, &mac).await?;
            Ok(Value::Null)
        }
        Request::LanPorts { mac } => json(&crate::lan::check_ports(ctx, &mac).await?),

        // ----- Permissions audit -----
        Request::PermissionsAudit { refresh } => {
            json(&crate::permissions::get(ctx, refresh).await?)
        }

        // ----- Travel mode -----
        Request::TravelStatus => json(&crate::travel::status(ctx)),
        Request::TravelEnable => json(&crate::travel::enable(ctx, false).await?),
        Request::HighRiskEnable => json(&crate::travel::enable_high_risk(ctx).await?),
        Request::TravelDisable => json(&crate::travel::disable(ctx).await?),
        // ----- Panic button -----
        Request::PanicStatus => json(&crate::panic::status(ctx)),
        Request::PanicCutNetwork => json(&crate::panic::cut_network(ctx).await?),
        Request::PanicRestoreNetwork => json(&crate::panic::restore_network(ctx).await?),
        // ----- Tor mode -----
        Request::TorStatus => tor_status_json(peer, crate::tor::status(ctx)),
        Request::TorEnable => tor_status_json(peer, crate::tor::enable(ctx).await?),
        Request::TorDisable => tor_status_json(peer, crate::tor::disable(ctx).await?),
        Request::TorAddApp { path } => {
            tor_status_json(peer, crate::tor::add_app(ctx, &path).await?)
        }
        Request::TorRemoveApp { path } => {
            tor_status_json(peer, crate::tor::remove_app(ctx, &path).await?)
        }
        // ----- Mac identity traces -----
        Request::IdentityStatus => json(&crate::identity::status(ctx).await),
        Request::IdentityMask { quiet_bonjour } => {
            json(&crate::identity::mask(ctx, quiet_bonjour).await?)
        }
        Request::IdentityRestore => json(&crate::identity::restore(ctx).await),
        // ----- Activity report -----
        Request::Report {
            period,
            offset,
            from,
            to,
        } => json(&crate::report::build(ctx, period, offset, from, to).await?),
    }
}

/// Minimum delay between two snapshots requested over IPC by a non-administrator peer. Any process of the
/// console user can send `CreateSnapshot`: a flood (ransomware covering its tracks) would push the
/// snapshots taken before the attack out of Parabellum's "ours" list (last 200) and let APFS thin them.
const MANUAL_SNAPSHOT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

fn manual_snapshot_allowed(now: std::time::Instant) -> bool {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| now.saturating_duration_since(t) < MANUAL_SNAPSHOT_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

fn validate_component_name(name: &str) -> Result<(), IpcError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(bad("nom de composant invalide"));
    }
    Ok(())
}

/// Under a user's home, stores macOS protects even from that user's own processes (TCC) or that hold
/// other apps' data: a non-administrator peer may not have the root daemon enumerate them.
pub const PROTECTED_HOME_DIRS: &[&str] = &[
    "Library/Messages",
    "Library/Mail",
    "Library/Safari",
    "Library/Cookies",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Daemon Containers",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/AddressBook",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/CallHistoryTransactions",
    "Library/Application Support/Knowledge",
    "Library/Application Support/com.apple.sharedfilelist",
    "Library/Calendars",
    "Library/Reminders",
    "Library/HomeKit",
    "Library/IdentityServices",
    "Library/Accounts",
    "Library/Biome",
    "Library/Suggestions",
    "Library/PersonalizationPortrait",
    "Library/Metadata/CoreSpotlight",
    "Library/Mobile Documents",
    "Library/Sharing",
    "Library/Trial",
    "Pictures/Photos Library.photoslibrary",
    // Scan policy fixes (v2-new review #6): iPhone / iPad backups.
    "Library/Application Support/MobileSync",
];

/// Shared or removable locations any local user can already list.
pub const SHARED_SCAN_ROOTS: &[&str] =
    &["/Applications", "/Volumes", "/Users/Shared", "/private/tmp"];

/// May a non-administrator peer whose home is `home` start a manual scan of `path`? Both canonical
/// (no symlink, no `..`). Allowed: the home (without [`PROTECTED_HOME_DIRS`], nor any folder holding
/// one, like the home itself or `~/Library`) and [`SHARED_SCAN_ROOTS`]. The rest (system folders,
/// other users) needs administrator approval: job progress shows every file path.
pub fn scan_root_allowed(path: &std::path::Path, home: Option<&std::path::Path>) -> bool {
    scan_root_allowed_with(path, home, &|p| std::fs::symlink_metadata(p).is_ok())
}

/// [`scan_root_allowed`] with the file-existence probe used for volumes injected (tests).
pub fn scan_root_allowed_with(
    path: &std::path::Path,
    home: Option<&std::path::Path>,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> bool {
    if SHARED_SCAN_ROOTS.iter().any(|r| path.starts_with(r)) {
        return volume_scan_allowed(path, exists);
    }
    let Some(home) = home.filter(|h| h.is_absolute() && h.components().count() > 2) else {
        return false;
    };
    path.starts_with(home)
        && !PROTECTED_HOME_DIRS.iter().any(|d| {
            let d = home.join(d);
            path.starts_with(&d) || d.starts_with(path)
        })
}

// Scan policy fixes (v2-new review #6)

/// Path components naming Time Machine stores (local snapshots, backup bundles, mobile backups).
const BACKUP_COMPONENTS: &[&str] = &[
    "Backups.backupdb",
    ".timemachine",
    "com.apple.TimeMachine.localsnapshots",
    ".MobileBackups",
    ".MobileBackups.trash",
];
/// Present at the root of a Time Machine destination volume (HFS+ or APFS).
const BACKUP_VOLUME_MARKERS: &[&str] = &[
    "Backups.backupdb",
    ".timemachine",
    "backup_manifest.plist",
    ".com.apple.TimeMachine.SnapshotHistory.plist",
];

/// `path` starts with `prefix`, components compared ASCII-case-insensitively (APFS default).
fn ci_starts_with(path: &std::path::Path, prefix: &std::path::Path) -> bool {
    let mut p = path.components();
    prefix.components().all(|c| {
        p.next().is_some_and(|x| {
            x.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&c.as_os_str().to_string_lossy())
        })
    })
}

/// Under `/Volumes`: no Time Machine backup (snapshots of every user's files), and on a volume holding
/// macOS homes (`<volume>/Users/<x>`), the same protected stores as in the peer's own home. Other
/// paths: allowed.
/// Time Machine destination (by name or by its markers at the volume root).
pub fn is_backup_volume(
    vol_root: &std::path::Path,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> bool {
    vol_root
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with("Backups of "))
        || BACKUP_VOLUME_MARKERS
            .iter()
            .any(|m| exists(&vol_root.join(m)))
}

fn volume_scan_allowed(path: &std::path::Path, exists: &dyn Fn(&std::path::Path) -> bool) -> bool {
    let Ok(rel) = path.strip_prefix("/Volumes") else {
        return true;
    };
    if rel.iter().any(|c| {
        let c = c.to_string_lossy();
        BACKUP_COMPONENTS.iter().any(|m| c.eq_ignore_ascii_case(m))
    }) {
        return false;
    }
    // `/Volumes` itself would walk every volume, backups included.
    let Some(vol) = rel.iter().next() else {
        return false;
    };
    let vol_root = std::path::Path::new("/Volumes").join(vol);
    if is_backup_volume(&vol_root, exists) {
        return false;
    }
    let users = vol_root.join("Users");
    if ci_starts_with(&users, path) {
        // The volume root (or its Users folder) holds the homes, hence their protected stores.
        return !exists(&users);
    }
    if !ci_starts_with(path, &users) {
        return true;
    }
    let Some(user) = path.iter().nth(users.iter().count()) else {
        return false;
    };
    let home = users.join(user);
    !PROTECTED_HOME_DIRS.iter().any(|d| {
        let d = home.join(d);
        ci_starts_with(path, &d) || ci_starts_with(&d, path)
    })
}

async fn scan(
    ctx: &Arc<Ctx>,
    peer: &Peer,
    paths: Vec<String>,
    recursive: bool,
    use_clamav: Option<bool>,
    report_only: bool,
) -> Result<Value, IpcError> {
    if paths.is_empty() {
        return Err(bad("aucun chemin à analyser"));
    }
    if paths.len() > MAX_SCAN_PATHS {
        return Err(bad(format!("au plus {MAX_SCAN_PATHS} chemins par analyse")));
    }
    let mut roots = Vec::with_capacity(paths.len());
    // Non-administrator peers: canonical roots inside the allowed locations (see scan_root_allowed).
    let home = (!peer.admin)
        .then(|| crate::system::user_by_uid(peer.uid))
        .flatten()
        .and_then(|(_, h)| std::fs::canonicalize(h).ok());
    for p in &paths {
        if p.contains('\0') || !p.starts_with('/') {
            return Err(bad(format!("chemin absolu requis : {p}")));
        }
        let mut pb = PathBuf::from(p);
        if std::fs::symlink_metadata(&pb).is_err() {
            return Err(IpcError::new(
                ErrorCode::NotFound,
                format!("introuvable : {p}"),
            ));
        }
        if !peer.admin {
            let canon = std::fs::canonicalize(&pb)
                .map_err(|_| IpcError::new(ErrorCode::NotFound, format!("introuvable : {p}")))?;
            if !scan_root_allowed(&canon, home.as_deref()) {
                tracing::warn!(uid = peer.uid, path = %canon.display(), "manual scan outside the user's locations: approval required");
                return Err(IpcError::new(
                    ErrorCode::AuthRequired,
                    format!(
                        "analyse de {p} : dossier système, protégé ou d'un autre utilisateur, autorisation administrateur requise"
                    ),
                ));
            }
            // Scan what was checked, not a symlink that could be swapped afterwards.
            pb = canon;
        }
        roots.push(pb);
    }
    let cfg = ctx.config();
    let spec = JobSpec {
        report_only,
        paths,
        roots,
        opts: ScanOpts {
            origin: ScanOrigin::Manual,
            use_clamav: use_clamav.unwrap_or(cfg.scan.clamav_on_demand),
            recursive,
            only_risky_types: false,
            inert_text: false,
            allowed_devices: Vec::new(),
            skip_dataless: false,
        },
    };
    json(&JobStarted {
        job_id: jobs::submit(ctx, spec).await?,
    })
}

/// Toggle DNS blocking: apply first, then persist the choice.
pub async fn set_dns(ctx: &Arc<Ctx>, enabled: bool) -> Result<DnsStatus, IpcError> {
    let write = ctx.config_write.lock().await;
    let mut cfg = (*ctx.config()).clone();
    cfg.dns.enabled = enabled;
    crate::tor::check_config(&cfg)?;
    let mut status = if enabled {
        ctx.backends.dns.enable(&cfg).await?
    } else {
        DnsStatus {
            // `disable` does not see the configuration: the choice is kept while DNS blocking is off.
            private_relay: cfg.dns.private_relay,
            ..ctx.backends.dns.disable().await?
        }
    };
    crate::setup::save_config(&ctx.paths, &cfg)
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
    ctx.publish_config(cfg.clone());
    drop(write);
    if enabled {
        // The supervisor starts its proxy and switches the system DNS: report what it achieved.
        for _ in 0..16 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            status = ctx.backends.dns.status(&cfg).await;
            if status.running {
                break;
            }
        }
    }
    tracing::info!(enabled, "DNS blocking toggled");
    Ok(status)
}

/// Longest DNS pause (a day).
pub const DNS_PAUSE_MAX_MINUTES: u32 = 1440;

/// macguard's `dns pause 10m`: the supervisor restores the original DNS servers for `minutes`, then
/// filters again. The saved configuration is not touched.
pub async fn dns_pause(ctx: &Arc<Ctx>, minutes: u32) -> Result<DnsStatus, IpcError> {
    let write = ctx.config_write.lock().await;
    let cfg = ctx.config();
    if minutes > 0 && cfg.tor.enabled {
        return Err(bad(crate::tor::MSG_NEEDS_DNS));
    }
    if minutes > 0 && !cfg.dns.enabled {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "le blocage DNS est désactivé : rien à mettre en pause",
        ));
    }
    if minutes > DNS_PAUSE_MAX_MINUTES {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            format!("pause DNS de {DNS_PAUSE_MAX_MINUTES} minutes au plus"),
        ));
    }
    let until = (minutes > 0).then(|| pb_core::now_ts() + i64::from(minutes) * 60);
    ctx.dns_paused_until.send_replace(until);
    drop(write);
    tracing::info!(minutes, "DNS blocking pause");
    ctx.status_dirty.notify_one();
    // Let the supervisor apply it.
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let mut st = ctx.backends.dns.status(&cfg).await;
    st.paused_until = ctx.dns_paused();
    Ok(st)
}

/// Validate, save and apply a new configuration. With `base` (the configuration the client edited),
/// only the fields `new` changed relative to `base` are applied onto the current configuration. `[tor]` is
/// left alone: it goes with rules and processes that only the `tor_*` commands handle.
pub async fn set_config(
    ctx: &Arc<Ctx>,
    mut new: Config,
    base: Option<Config>,
) -> Result<Config, IpcError> {
    let _write = ctx.config_write.lock().await;
    let old = ctx.config();
    unredact(&mut new, &old);
    if let Some(mut base) = base {
        unredact(&mut base, &old);
        new = merge_config_changes(&old, &base, &new)?;
    }
    new.tor = old.tor.clone();
    commit_config(ctx, &old, new).await
}

// Config concurrency (v2-new review #4)

/// Read-modify-write of the configuration under `ctx.config_write`: `f` edits the CURRENT configuration
/// (never a snapshot taken before the lock), then validate, save, publish and apply what changed.
pub async fn update_config(
    ctx: &Arc<Ctx>,
    f: impl FnOnce(&mut Config),
) -> Result<Config, IpcError> {
    let _write = ctx.config_write.lock().await;
    let old = ctx.config();
    let mut new = (*old).clone();
    f(&mut new);
    if new == *old {
        return Ok(new);
    }
    commit_config(ctx, &old, new).await
}

/// Like [`update_config`] without applying side effects (the caller already switched DNS itself).
pub async fn update_config_saved_only(
    ctx: &Arc<Ctx>,
    f: impl FnOnce(&mut Config),
) -> Result<Config, IpcError> {
    let _write = ctx.config_write.lock().await;
    let mut new = (*ctx.config()).clone();
    f(&mut new);
    crate::tor::check_config(&new)?;
    new.validate().map_err(|e| bad(e.to_string()))?;
    crate::setup::save_config(&ctx.paths, &new)
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
    ctx.publish_config(new.clone());
    Ok(new)
}

/// `current` with the changes from `base` to `new` applied (three-way merge on the JSON tree: objects
/// field by field, anything else — arrays included — as a whole). A field changed both by the client
/// and meanwhile by the daemon takes the client's value (the user's latest explicit choice).
pub fn merge_config_changes(
    current: &Config,
    base: &Config,
    new: &Config,
) -> Result<Config, IpcError> {
    let to = |c: &Config| {
        serde_json::to_value(c).map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
    };
    let mut merged = to(current)?;
    merge_json_changes(&mut merged, &to(base)?, &to(new)?);
    serde_json::from_value(merged).map_err(|e| bad(e.to_string()))
}

fn merge_json_changes(current: &mut Value, base: &Value, new: &Value) {
    if base == new {
        return;
    }
    match (current, base, new) {
        (Value::Object(cur), Value::Object(b), Value::Object(n)) => {
            for (k, nv) in n {
                match (b.get(k), cur.get_mut(k)) {
                    (Some(bv), Some(cv)) => merge_json_changes(cv, bv, nv),
                    (Some(bv), None) if bv == nv => {}
                    _ => {
                        cur.insert(k.clone(), nv.clone());
                    }
                }
            }
            for k in b.keys() {
                if !n.contains_key(k) {
                    cur.remove(k);
                }
            }
        }
        (cur, _, n) => *cur = n.clone(),
    }
}

/// Validate, save, publish and apply `new` (caller holds `ctx.config_write`).
async fn commit_config(ctx: &Arc<Ctx>, old: &Config, new: Config) -> Result<Config, IpcError> {
    crate::tor::check_config(&new)?;
    new.validate().map_err(|e| bad(e.to_string()))?;
    crate::setup::save_config(&ctx.paths, &new)
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
    ctx.state().config_error = None;
    ctx.publish_config(new.clone());
    tracing::info!("configuration updated");
    if old.dns != new.dns {
        let res = if new.dns.enabled {
            ctx.backends.dns.enable(&new).await.map(|_| ())
        } else if old.dns.enabled {
            ctx.backends.dns.disable().await.map(|_| ())
        } else {
            Ok(())
        };
        if let Err(e) = res {
            tracing::warn!(error = %e, "DNS settings not applied");
        }
    }
    if old.ml != new.ml || old.scan != new.scan {
        let ctx2 = ctx.clone();
        tokio::spawn(async move {
            scheduler::reload_engine(&ctx2).await;
        });
    }
    Ok(new)
}

/// Pause (minutes > 0) or resume (0) real-time protection.
pub async fn set_protection(ctx: &Arc<Ctx>, minutes: u32) -> Result<StatusInfo, IpcError> {
    if minutes > MAX_PAUSE_MINUTES {
        return Err(bad(format!("pause limitée à {MAX_PAUSE_MINUTES} minutes")));
    }
    if minutes == 0 {
        ctx.state().paused_until = None;
        ctx.store.run(|s| s.kv_delete(KV_PAUSED_UNTIL)).await?;
        tracing::info!("protection resumed");
    } else {
        let until = pb_core::now_ts() + i64::from(minutes) * 60;
        ctx.state().paused_until = Some(until);
        ctx.store
            .run(move |s| s.kv_set(KV_PAUSED_UNTIL, &until.to_string()))
            .await?;
        tracing::warn!(minutes, "protection paused");
        schedule_resume_notice(ctx.clone(), until);
    }
    Ok(crate::status::refresh(ctx).await)
}

/// Wake the status task when a pause expires (so `status_changed` is pushed on time).
pub fn schedule_resume_notice(ctx: Arc<Ctx>, until: i64) {
    tokio::spawn(async move {
        let secs = (until - pb_core::now_ts()).max(0) as u64 + 1;
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        ctx.status_dirty.notify_one();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_snapshots_are_rate_limited() {
        let t0 = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        assert!(manual_snapshot_allowed(t0));
        assert!(!manual_snapshot_allowed(
            t0 + std::time::Duration::from_secs(5)
        ));
        assert!(manual_snapshot_allowed(
            t0 + MANUAL_SNAPSHOT_INTERVAL + std::time::Duration::from_secs(1)
        ));
    }

    /// The refusal is pb-vpn's: it reaches the client as a bad request and nothing is chosen.
    #[tokio::test]
    async fn guest_key_is_not_an_exit() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        std::fs::create_dir_all(paths.vpn_dir()).unwrap();
        let keys = serde_json::json!({ "listen_port": 8822, "keys": [{
            "id": "0123abcd",
            "label": "Invite",
            "public_key":
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "fingerprint": format!("SHA256:{}", "a".repeat(43)),
            "socks_port": 0,
            "created_at": 0,
            "expires_at": 4_000_000_000_i64,
            "kind": "guest",
            "once": true,
        }]});
        std::fs::write(paths.vpn_dir().join("keys.json"), keys.to_string()).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths.clone(),
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        let hooks = crate::vpn::DaemonVpnHooks::new(&ctx);
        let _ = ctx.vpn.set(pb_vpn::VpnService::new(paths, hooks));
        let admin = Peer {
            uid: 0,
            pid: None,
            exe: None,
            can_mutate: true,
            admin: true,
            cli: false,
        };
        let use_key = Request::VpnKeyUse {
            key_id: Some("0123abcd".into()),
        };
        let e = handle(&ctx, &admin, use_key).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest, "{}", e.message);
        assert!(e.message.contains("invité"), "{}", e.message);
    }

    #[test]
    fn secrets_roundtrip() {
        let mut cfg = Config::default();
        cfg.privacy.virustotal_api_key = Some("secret".into());
        let r = redact(&cfg);
        assert_eq!(r.privacy.virustotal_api_key.as_deref(), Some(REDACTED));
        assert_eq!(r.updates.github_token, None);
        let mut back = r.clone();
        unredact(&mut back, &cfg);
        assert_eq!(back, cfg);
        let mut changed = r;
        changed.privacy.virustotal_api_key = Some("new".into());
        unredact(&mut changed, &cfg);
        assert_eq!(changed.privacy.virustotal_api_key.as_deref(), Some("new"));
    }

    #[test]
    fn a_redacted_secret_does_not_follow_a_new_server() {
        let mut cfg = Config::default();
        cfg.mail_agent.imap_host = "imap.free.fr".into();
        cfg.mail_agent.imap_password = Some("imap-pw".into());
        cfg.data_removal.smtp_host = "smtp.free.fr".into();
        cfg.data_removal.smtp_password = Some("smtp-pw".into());
        cfg.aliases.api_key = Some("addy".into());
        let r = redact(&cfg);
        let mut moved = r.clone();
        moved.mail_agent.imap_host = "imap.attacker.example".into();
        moved.data_removal.smtp_port = 2525;
        moved.aliases.base_url = "https://attacker.example".into();
        unredact(&mut moved, &cfg);
        assert_eq!(moved.mail_agent.imap_password, None);
        assert_eq!(moved.data_removal.smtp_password, None);
        assert_eq!(moved.aliases.api_key, None);
        // Same servers (case and spaces aside): kept.
        let mut same = r;
        same.mail_agent.imap_host = " IMAP.free.fr ".into();
        unredact(&mut same, &cfg);
        assert_eq!(same.mail_agent.imap_password.as_deref(), Some("imap-pw"));
    }

    #[test]
    fn new_secrets_are_redacted() {
        let mut cfg = Config::default();
        cfg.data_removal.smtp_password = Some("app-password".into());
        cfg.breach.hibp_api_key = Some("hibp".into());
        cfg.aliases.api_key = Some("addy".into());
        let r = redact(&cfg);
        assert_eq!(r.data_removal.smtp_password.as_deref(), Some(REDACTED));
        assert_eq!(r.breach.hibp_api_key.as_deref(), Some(REDACTED));
        assert_eq!(r.aliases.api_key.as_deref(), Some(REDACTED));
        let mut back = r;
        unredact(&mut back, &cfg);
        assert_eq!(back, cfg);
    }

    #[test]
    fn identifiers_are_masked_and_restored() {
        let mut cfg = Config::default();
        cfg.breach.emails = vec!["c.m@example.com".into(), "c.n@example.com".into()];
        cfg.data_removal.from_address = "c.m@example.com".into();
        cfg.data_removal.smtp_username = "cm".into();
        let r = redact(&cfg);
        assert!(
            r.breach.emails[0].starts_with("c***") && r.breach.emails[0].ends_with("@example.com")
        );
        assert_ne!(r.breach.emails[0], r.breach.emails[1]);
        assert!(!r.breach.emails[0].contains("c.m"));
        assert_eq!(r.data_removal.from_address, r.breach.emails[0]);
        assert!(r.data_removal.smtp_username.starts_with("c***"));
        assert_eq!(mask_identifier(""), "");
        let mut back = r.clone();
        unredact(&mut back, &cfg);
        assert_eq!(back, cfg);
        // Removing one masked address and adding a new one keeps the right originals.
        let mut edited = r.clone();
        edited.breach.emails.remove(0);
        edited.breach.emails.push("new@example.org".into());
        unredact(&mut edited, &cfg);
        assert_eq!(
            edited.breach.emails,
            vec!["c.n@example.com", "new@example.org"]
        );
    }

    /// Quarantine stub: a detected file and a removed persistence item, under a user's home.
    struct TwoEntries;

    impl crate::backends::QuarantineStore for TwoEntries {
        fn quarantine(
            &self,
            _p: &std::path::Path,
            _s: Option<&str>,
            _d: &[Detection],
            _r: &str,
        ) -> Result<QuarantineEntry, crate::backends::BackendError> {
            unimplemented!()
        }
        fn list(&self) -> Result<Vec<QuarantineEntry>, crate::backends::BackendError> {
            let file = QuarantineEntry {
                id: "q1".into(),
                original_path: "/Users/secret/q.bin".into(),
                sha256: "secrethash".into(),
                size: 1,
                detections: vec![Detection {
                    engine: DetectionEngine::Yara,
                    name: "MacOS.Test".into(),
                    severity: Severity::High,
                    confidence: 1.0,
                    details: Some("/Users/secret/q.bin".into()),
                }],
                quarantined_at: 1,
                owner_uid: 501,
                owner_gid: 20,
                mode: 0o600,
                reason: "auto".into(),
            };
            // As stored by earlier versions: the detection name quotes the item's label.
            let mut persistence = file.clone();
            persistence.id = "q2".into();
            persistence.reason = "persistence".into();
            persistence.detections[0].name = "Persistance retirée : com.secret.agent".into();
            Ok(vec![file, persistence])
        }
        fn get(&self, _id: &str) -> Result<QuarantineEntry, crate::backends::BackendError> {
            unimplemented!()
        }
        fn restore(&self, _id: &str) -> Result<PathBuf, crate::backends::BackendError> {
            unimplemented!()
        }
        fn delete(&self, _id: &str) -> Result<(), crate::backends::BackendError> {
            unimplemented!()
        }
    }

    /// Audit IPC-8: the read-only lists give an untrusted peer no path or alert detail.
    #[tokio::test]
    async fn untrusted_peer_lists_without_sensitive_paths() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let mut backends = crate::backends::Backends::unavailable();
        backends.quarantine = Arc::new(TwoEntries);
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            backends,
            Config::default(),
        ));
        let secret = "/Users/secret/q.bin".to_string();
        ctx.store
            .insert_alert(
                &Alert {
                    id: 0,
                    ts: 1,
                    kind: AlertKind::Malware,
                    severity: Severity::High,
                    title: format!("secret {secret}"),
                    message: format!("secret {secret}"),
                    path: Some(secret.clone()),
                    sha256: Some("secrethash".into()),
                    device_id: Some("secret-device".into()),
                    persistence_id: Some(secret.clone()),
                    quarantine_id: Some("q1".into()),
                    status: AlertStatus::Open,
                    actions: vec![AlertAction::Acknowledge],
                    process_pid: Some(1),
                    process_path: Some(secret.clone()),
                    process_started_at: Some(1),
                    network_id: Some("gw:secret".into()),
                    open_section: Some("report?secret".into()),
                },
                None,
            )
            .unwrap();
        ctx.store
            .upsert_job(&ScanJobSummary {
                job_id: "j1".into(),
                origin: ScanOrigin::Manual,
                paths: vec![secret.clone()],
                state: JobState::Finished,
                started_at: 1,
                finished_at: Some(2),
                files_scanned: 1,
                bytes_scanned: 1,
                threats: 1,
                errors: 0,
                current_path: Some(secret.clone()),
            })
            .unwrap();

        let peer = |can_mutate, cli, admin| Peer {
            uid: 501,
            pid: None,
            exe: None,
            can_mutate,
            admin,
            cli,
        };
        // Each request with the number of items it lists.
        let requests = [
            (Request::ListJobs { limit: 10 }, 1),
            (
                Request::ListAlerts {
                    limit: 10,
                    include_resolved: true,
                    before_id: None,
                },
                1,
            ),
            (Request::ListQuarantine, 2),
        ];
        for (req, count) in requests {
            // Another local process, and the CLI without sudo.
            for p in [peer(false, false, false), peer(true, true, false)] {
                let out = handle(&ctx, &p, req.clone()).await.unwrap();
                assert_eq!(out.as_array().unwrap().len(), count, "{out}");
                assert!(!out.to_string().contains("secret"), "{out}");
            }
            // The app, and root / an approved request.
            for p in [peer(true, false, false), peer(true, true, true)] {
                let out = handle(&ctx, &p, req.clone()).await.unwrap();
                assert!(out.to_string().contains("/Users/secret/q.bin"), "{out}");
            }
        }
    }

    #[test]
    fn leak_test_hides_addresses_from_untrusted_peers() {
        let result = LeakTestResult {
            ts: 1,
            ok: true,
            vpn_connected: true,
            public_ipv4: Some("198.51.100.4".into()),
            public_ipv6: None,
            home_ipv4: Some("198.51.100.5".into()),
            dns_servers: vec![],
            checks: vec![LeakCheck {
                id: "ipv4".into(),
                ok: true,
                detail: "Adresse publique 198.51.100.4".into(),
            }],
        };
        let shown = |can_mutate, cli, admin| {
            let peer = Peer {
                uid: 501,
                pid: None,
                exe: None,
                can_mutate,
                admin,
                cli,
            };
            leak_test_json(&peer, result.clone()).unwrap().to_string()
        };
        // Another local process, and the CLI without sudo.
        assert!(!shown(false, false, false).contains("198.51.100"));
        assert!(!shown(true, true, false).contains("198.51.100"));
        // The app, and root / an approved request.
        assert!(shown(true, false, false).contains("198.51.100.5"));
        assert!(shown(true, true, true).contains("198.51.100.5"));
    }

    /// The database refused the final write of a job: its row says `running`, nothing runs any more.
    #[tokio::test]
    async fn job_left_running_in_the_database_is_reported_failed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(dir.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        for (id, state) in [
            ("queued", JobState::Queued),
            ("running", JobState::Running),
            ("done", JobState::Finished),
        ] {
            ctx.store
                .upsert_job(&ScanJobSummary {
                    job_id: id.into(),
                    origin: ScanOrigin::Manual,
                    paths: vec!["/x".into()],
                    state,
                    started_at: 1,
                    finished_at: None,
                    files_scanned: 1,
                    bytes_scanned: 1,
                    threats: 0,
                    errors: 0,
                    current_path: Some("/x/y".into()),
                })
                .unwrap();
        }
        // Still in memory: reported as it is.
        let live = jobs::submit(
            &ctx,
            JobSpec {
                report_only: false,
                paths: vec!["/x".into()],
                roots: vec![PathBuf::from("/x")],
                opts: ScanOpts {
                    origin: ScanOrigin::Manual,
                    use_clamav: false,
                    recursive: true,
                    only_risky_types: false,
                    allowed_devices: vec![],
                    inert_text: false,
                    skip_dataless: false,
                },
            },
        )
        .await
        .unwrap();
        let root = Peer {
            uid: 0,
            pid: None,
            exe: None,
            can_mutate: true,
            admin: true,
            cli: true,
        };
        let expected = [
            ("queued", JobState::Failed),
            ("running", JobState::Failed),
            ("done", JobState::Finished),
            (live.as_str(), JobState::Queued),
        ];
        let out = handle(&ctx, &root, Request::ListJobs { limit: 10 })
            .await
            .unwrap();
        let list: Vec<ScanJobSummary> = serde_json::from_value(out).unwrap();
        assert_eq!(list.len(), expected.len());
        for (id, state) in expected {
            let s = list.iter().find(|s| s.job_id == id).unwrap();
            assert_eq!(s.state, state, "list {id}");
            let req = Request::GetJob { job_id: id.into() };
            let out = handle(&ctx, &root, req).await.unwrap();
            let d: ScanJobDetail = serde_json::from_value(out).unwrap();
            assert_eq!(d.summary.state, state, "detail {id}");
        }
    }

    /// DNS stub whose `disable` takes a while (window for a concurrent config write).
    struct SlowDns;

    #[async_trait::async_trait]
    impl crate::backends::Dns for SlowDns {
        async fn recover_on_startup(&self) {}
        async fn enable(&self, cfg: &Config) -> Result<DnsStatus, crate::backends::BackendError> {
            crate::backends::NullDns.enable(cfg).await
        }
        async fn disable(&self) -> Result<DnsStatus, crate::backends::BackendError> {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            Ok(DnsStatus::default())
        }
        async fn restore_system_dns(&self) -> Result<(), crate::backends::BackendError> {
            Ok(())
        }
        async fn status(&self, cfg: &Config) -> DnsStatus {
            crate::backends::NullDns.status(cfg).await
        }
        async fn rebuild_lists(&self, cfg: &Config) -> Result<u64, crate::backends::BackendError> {
            crate::backends::NullDns.rebuild_lists(cfg).await
        }
        fn start_supervisor(
            &self,
            _c: tokio::sync::watch::Receiver<Arc<Config>>,
            _s: tokio::sync::watch::Receiver<bool>,
        ) -> Option<tokio::task::JoinHandle<()>> {
            None
        }
    }

    /// A config write that started while another one was waiting on the DNS backend is not lost.
    #[tokio::test]
    async fn concurrent_config_writes_are_not_lost() {
        use pb_vpn::VpnHooks;
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let mut backends = crate::backends::Backends::unavailable();
        backends.dns = Arc::new(SlowDns);
        let mut initial = Config::default();
        initial.dns.enabled = true;
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            backends,
            initial,
        ));
        let a = tokio::spawn({
            let ctx = ctx.clone();
            async move { set_dns(&ctx, false).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let net = "gw:aa:bb:cc:dd:ee:ff".to_string();
        crate::vpn::DaemonVpnHooks::new(&ctx)
            .save_trusted_networks(vec![net.clone()])
            .await
            .unwrap();
        a.await.unwrap().unwrap();
        for cfg in [
            (*ctx.config()).clone(),
            Config::load(&ctx.paths.config_file()).unwrap(),
        ] {
            assert!(!cfg.dns.enabled);
            assert_eq!(cfg.vpn.trusted_networks, vec![net.clone()]);
        }
        // No temporary file left behind.
        let dir = ctx.paths.config_file().parent().unwrap().to_path_buf();
        assert!(!std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".tmp")));
    }

    /// v2-new review #4: a settings save edited from an older snapshot only applies its own changes.
    #[test]
    fn set_config_with_base_merges_only_changed_fields() {
        let base = Config::default();
        // Meanwhile the daemon (travel mode, trusted network) changed other fields.
        let mut current = base.clone();
        current.vpn.kill_switch = !base.vpn.kill_switch;
        current.vpn.trusted_networks = vec!["gw:aa:bb:cc:dd:ee:ff".into()];
        current.intelligence.domain_allowlist = vec!["boulangerie-martin.fr".into()];
        // The app edited the scan section and one VPN field from its stale snapshot.
        let mut new = base.clone();
        new.scan.max_file_size_mb = base.scan.max_file_size_mb + 7;
        new.dns.enabled = !base.dns.enabled;
        let merged = merge_config_changes(&current, &base, &new).unwrap();
        assert_eq!(merged.scan.max_file_size_mb, new.scan.max_file_size_mb);
        assert_eq!(merged.dns.enabled, new.dns.enabled);
        assert_eq!(merged.vpn.kill_switch, current.vpn.kill_switch);
        assert_eq!(merged.vpn.trusted_networks, current.vpn.trusted_networks);
        assert_eq!(
            merged.intelligence.domain_allowlist,
            current.intelligence.domain_allowlist
        );
        // Same field changed on both sides: the client's explicit choice wins.
        let mut new2 = base.clone();
        new2.vpn.trusted_networks = vec![];
        new2.vpn.kill_switch = base.vpn.kill_switch;
        let mut cur2 = current.clone();
        cur2.vpn.trusted_networks = vec!["a".into()];
        let mut base2 = base.clone();
        base2.vpn.trusted_networks = vec!["b".into()];
        let merged = merge_config_changes(&cur2, &base2, &new2).unwrap();
        assert!(merged.vpn.trusted_networks.is_empty());
        assert_eq!(
            merged.vpn.kill_switch, cur2.vpn.kill_switch,
            "unchanged by the client"
        );
        // Optional fields removed by the client are removed.
        let mut b3 = base.clone();
        b3.privacy.virustotal_api_key = Some("k".into());
        let mut c3 = b3.clone();
        c3.updates.daily_hour = 3;
        let n3 = base.clone();
        let merged = merge_config_changes(&c3, &b3, &n3).unwrap();
        assert_eq!(merged.privacy.virustotal_api_key, None);
        assert_eq!(merged.updates.daily_hour, 3);
    }

    #[tokio::test]
    async fn update_config_edits_the_current_config_and_set_config_base_keeps_it() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        let snapshot = (*ctx.config()).clone();
        update_config(&ctx, |c| {
            c.vpn.trusted_networks = vec!["gw:aa:bb:cc:dd:ee:01".into()]
        })
        .await
        .unwrap();
        update_config(&ctx, |c| {
            c.intelligence.domain_allowlist = vec!["example.org".into()]
        })
        .await
        .unwrap();
        assert_eq!(
            ctx.config().vpn.trusted_networks,
            vec!["gw:aa:bb:cc:dd:ee:01".to_string()]
        );
        // The app saves a change made on its stale snapshot, sending that snapshot as `base`.
        let mut draft = redact(&snapshot);
        draft.updates.daily_hour = (snapshot.updates.daily_hour + 1) % 24;
        let saved = set_config(&ctx, draft.clone(), Some(redact(&snapshot)))
            .await
            .unwrap();
        assert_eq!(saved.updates.daily_hour, draft.updates.daily_hour);
        for cfg in [
            (*ctx.config()).clone(),
            Config::load(&ctx.paths.config_file()).unwrap(),
        ] {
            assert_eq!(
                cfg.vpn.trusted_networks,
                vec!["gw:aa:bb:cc:dd:ee:01".to_string()]
            );
            assert_eq!(
                cfg.intelligence.domain_allowlist,
                vec!["example.org".to_string()]
            );
            assert_eq!(cfg.updates.daily_hour, draft.updates.daily_hour);
        }
        // Without base: whole replacement (CLI `config set`).
        set_config(&ctx, snapshot.clone(), None).await.unwrap();
        assert!(ctx.config().vpn.trusted_networks.is_empty());
    }

    #[test]
    fn scan_root_policy() {
        use std::path::Path;
        let home = Path::new("/Users/camille");
        let cases: &[(&str, bool)] = &[
            ("/Users/camille/Downloads", true),
            ("/Users/camille/Desktop/a.dmg", true),
            ("/Users/camille/Documents/projet", true),
            ("/Users/camille/Library/LaunchAgents", true),
            ("/Users/camille/Library/Application Support/Zoom", true),
            ("/Applications", true),
            ("/Applications/Foo.app", true),
            ("/Volumes/CLE USB", true),
            ("/Users/Shared/x", true),
            ("/private/tmp/x.pkg", true),
            // Holding protected stores, or inside one.
            ("/Users/camille", false),
            ("/Users/camille/Library", false),
            ("/Users/camille/Library/Application Support", false),
            ("/Users/camille/Library/Messages/chat.db", false),
            ("/Users/camille/Library/Mail/V10", false),
            ("/Users/camille/Library/Containers/com.apple.mail", false),
            (
                "/Users/camille/Library/Application Support/com.apple.TCC",
                false,
            ),
            (
                "/Users/camille/Pictures/Photos Library.photoslibrary",
                false,
            ),
            // Other users, system, prefix tricks.
            ("/Users/dominique/Documents", false),
            ("/Users/camille2/Documents", false),
            ("/Users", false),
            ("/", false),
            ("/private/var/root", false),
            ("/Library/Application Support/com.apple.TCC", false),
            ("/System/Volumes/Data/Users/camille/Documents", false),
            ("/ApplicationsX", false),
        ];
        for (p, want) in cases {
            assert_eq!(scan_root_allowed(Path::new(p), Some(home)), *want, "{p}");
        }
        assert!(!scan_root_allowed(
            Path::new("/Users/camille/Library/Application Support/MobileSync/Backup"),
            Some(home)
        ));
    }

    /// v2-new review #6: Time Machine volumes and other macOS homes on external volumes.
    #[test]
    fn scan_root_policy_volumes() {
        use std::path::Path;
        let home = Some(Path::new("/Users/camille"));
        let present = [
            "/Volumes/Sauvegarde/Backups.backupdb",
            "/Volumes/Ancien Mac/Users",
        ];
        let exists = |p: &Path| present.iter().any(|x| Path::new(x) == p);
        let ok = |p: &str| scan_root_allowed_with(Path::new(p), home, &exists);
        assert!(ok("/Volumes/CLE USB"));
        assert!(!ok("/Volumes/CLE USB/Users/x/Library/Messages"));
        assert!(ok("/Volumes/CLE USB/Users/x/Documents"));
        assert!(!ok("/Volumes"));
        assert!(!ok("/Volumes/Sauvegarde"));
        assert!(!ok("/Volumes/Sauvegarde/Backups.backupdb/Mac/Latest"));
        assert!(!ok("/Volumes/Backups of MacBook Pro"));
        assert!(!ok(
            "/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/x"
        ));
        assert!(!ok(
            "/Volumes/.timemachine/ABCD/2026-11-18-101010.backup/Data"
        ));
        assert!(!ok("/Volumes/CLE USB/.MobileBackups"));
        // macOS homes on a volume: protected stores stay protected, the rest is scannable.
        assert!(!ok("/Volumes/Ancien Mac"));
        assert!(!ok("/Volumes/Ancien Mac/Users"));
        assert!(!ok("/Volumes/Ancien Mac/Users/dominique"));
        assert!(!ok("/Volumes/Ancien Mac/Users/dominique/Library"));
        assert!(!ok(
            "/Volumes/Ancien Mac/Users/dominique/Library/Messages/chat.db"
        ));
        assert!(
            !ok("/Volumes/Ancien Mac/users/Dominique/library/mail"),
            "case-insensitive"
        );
        assert!(!ok(
            "/Volumes/Ancien Mac/Users/dominique/Library/Application Support/MobileSync"
        ));
        assert!(ok("/Volumes/Ancien Mac/Users/dominique/Downloads"));
        assert!(ok("/Volumes/Ancien Mac/Applications"));
        // Unknown home: shared locations only; a bogus home grants nothing.
        assert!(scan_root_allowed(Path::new("/Applications"), None));
        assert!(!scan_root_allowed(
            Path::new("/Users/camille/Downloads"),
            None
        ));
        assert!(!scan_root_allowed(
            Path::new("/etc/x"),
            Some(Path::new("/"))
        ));
    }

    #[test]
    fn component_names() {
        assert!(validate_component_name("dnscrypt-proxy").is_ok());
        assert!(validate_component_name("../x").is_err());
        assert!(validate_component_name("").is_err());
        assert!(validate_component_name("ClamAV").is_err());
    }
}
