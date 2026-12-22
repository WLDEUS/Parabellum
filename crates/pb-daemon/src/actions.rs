//! What happens after a verdict: local allow/block lists, auto-quarantine, alerts (deduplicated),
//! optional VirusTotal follow-up, and the user's answers to alerts (quarantine / restore / allow / FP).
//! Files are never deleted here.

use crate::backends::ScanEngine;
use crate::ctx::Ctx;
use crate::store::{StatField, StoreError};
use pb_core::ipc::{DaemonEvent, ErrorCode, IpcError};
use pb_core::model::*;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

/// Alerts with the same sha256 + path + kind within this window are merged.
pub const DEDUPE_WINDOW: i64 = 86_400;
/// VirusTotal engines needed to upgrade a file to `malicious`.
pub const VT_MALICIOUS_THRESHOLD: u32 = 5;

impl From<StoreError> for IpcError {
    fn from(e: StoreError) -> Self {
        IpcError::new(ErrorCode::Internal, format!("base locale : {e}"))
    }
}

/// Process information when the report comes from an `exec` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecInfo {
    pub pid: i32,
    pub killed: bool,
}

/// Where a report comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportContext {
    pub origin: ScanOrigin,
    pub job_id: Option<String>,
    pub exec: Option<ExecInfo>,
}

impl ReportContext {
    pub fn realtime() -> Self {
        Self {
            origin: ScanOrigin::Realtime,
            job_id: None,
            exec: None,
        }
    }
}

/// The report holds a detection strong enough to act on automatically: the engine's signature-grade rule
/// (hash DB, ClamAV non-PUA, YARA/heuristic high+ from an untrusted signer — never ML), or a hash the daemon
/// put in its local blocklist after VirusTotal confirmation.
pub fn signature_grade(engine: &dyn ScanEngine, r: &ScanReport) -> bool {
    r.detections.iter().any(|d| {
        d.engine == DetectionEngine::VirusTotal || engine.is_signature_grade(d, r.signing.as_ref())
    })
}

/// Push the local allowlist (store) into the engine, with the hashes of our own installed files (exact
/// content: a modified copy is not covered).
pub async fn sync_allowlist(ctx: &Arc<Ctx>) {
    match ctx.store.run(|s| s.allowlist_all()).await {
        Ok(mut list) => {
            list.extend(ctx.own.hashes());
            let engine = ctx.engine();
            let _ = tokio::task::spawn_blocking(move || engine.set_local_allowlist(&list)).await;
        }
        Err(e) => tracing::warn!(error = %e, "cannot read local allowlist"),
    }
}

/// Highest-severity (then most confident) detection.
pub fn primary_detection(r: &ScanReport) -> Option<&Detection> {
    r.detections.iter().max_by(|a, b| {
        a.severity.cmp(&b.severity).then(
            a.confidence
                .partial_cmp(&b.confidence)
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    })
}

/// French label of an engine.
pub fn engine_label(e: DetectionEngine) -> &'static str {
    match e {
        DetectionEngine::HashDb => "base de hachages",
        DetectionEngine::ClamAv => "ClamAV",
        DetectionEngine::Yara => "YARA",
        DetectionEngine::Ml => "modèle ML",
        DetectionEngine::Heuristic => "heuristique",
        DetectionEngine::VirusTotal => "VirusTotal",
    }
}

fn new_alert(
    kind: AlertKind,
    severity: Severity,
    title: String,
    message: String,
    actions: Vec<AlertAction>,
) -> Alert {
    Alert {
        id: 0,
        ts: pb_core::now_ts(),
        kind,
        severity,
        title,
        message,
        path: None,
        sha256: None,
        device_id: None,
        persistence_id: None,
        quarantine_id: None,
        process_pid: None,
        process_path: None,
        process_started_at: None,
        network_id: None,
        open_section: None,
        status: AlertStatus::Open,
        actions,
    }
}

/// Build an alert skeleton (id 0, now, open).
pub fn alert(
    kind: AlertKind,
    severity: Severity,
    title: impl Into<String>,
    message: impl Into<String>,
) -> Alert {
    new_alert(
        kind,
        severity,
        title.into(),
        message.into(),
        vec![AlertAction::Acknowledge],
    )
}

/// Insert + publish an alert. `key` is stored in the `detection` column (weekly top list / dedupe key).
/// Always published, even when the database refuses it (disk full): the store then keeps it in memory.
pub async fn raise_alert(ctx: &Arc<Ctx>, alert: Alert, key: Option<String>) -> Option<Alert> {
    let (alert2, key2) = (alert.clone(), key.clone());
    let a = match ctx
        .store
        .run(move |s| Ok(s.insert_or_keep_alert(alert2, key2)))
        .await
    {
        Ok(a) => a,
        Err(e) => ctx.store.keep_alert(alert, key, &e),
    };
    tracing::info!(id = a.id, kind = ?a.kind, severity = ?a.severity, title = %a.title, "alert");
    ctx.bus.publish(DaemonEvent::Alert(a.clone()));
    ctx.status_dirty.notify_one();
    Some(a)
}

/// Update + publish an existing alert.
pub async fn save_alert(ctx: &Arc<Ctx>, alert: &Alert) -> Result<(), IpcError> {
    let a = alert.clone();
    ctx.store.run(move |s| s.update_alert(&a)).await?;
    ctx.bus.publish(DaemonEvent::Alert(alert.clone()));
    ctx.status_dirty.notify_one();
    Ok(())
}

/// File alert with dedupe on (sha256, path, kind) within 24 h. A duplicate is only refreshed (and re-published)
/// when something new happened (a quarantine).
async fn raise_file_alert(ctx: &Arc<Ctx>, alert: Alert, key: Option<String>) -> Option<Alert> {
    if let (Some(sha), Some(path)) = (alert.sha256.clone(), alert.path.clone()) {
        let since = pb_core::now_ts() - DEDUPE_WINDOW;
        let existing = ctx
            .store
            .run(move |s| s.find_recent_alert(&sha, &path, since))
            .await
            .ok()
            .flatten();
        if let Some(mut ex) = existing.filter(|e| e.kind == alert.kind) {
            if alert.quarantine_id.is_some() && ex.quarantine_id != alert.quarantine_id {
                ex.quarantine_id = alert.quarantine_id.clone();
                ex.actions = alert.actions.clone();
                ex.severity = ex.severity.max(alert.severity);
                ex.title = alert.title.clone();
                ex.message = alert.message.clone();
                ex.status = AlertStatus::Open;
                ex.ts = alert.ts;
                if let Err(e) = save_alert(ctx, &ex).await {
                    // The stored alert does not mention the quarantine: raise a new one that does.
                    tracing::warn!(error = %e.message, "cannot refresh alert");
                    return raise_alert(ctx, alert, key).await;
                }
            } else {
                tracing::debug!(id = ex.id, "duplicate alert suppressed");
            }
            return Some(ex);
        }
    }
    raise_alert(ctx, alert, key).await
}

/// Apply the daemon's policy to a scan report. Returns the effective verdict (after local lists).
///
/// `target` is the on-disk item handed to the engine (or the container whose report this is): the only
/// path ever quarantined — report paths are never parsed.
///
/// Boxed (not `async fn`) because the VirusTotal follow-up re-enters it from a spawned task.
pub fn process_report<'a>(
    ctx: &'a Arc<Ctx>,
    report: ScanReport,
    rc: &'a ReportContext,
    target: &'a Path,
) -> Pin<Box<dyn Future<Output = Verdict> + Send + 'a>> {
    Box::pin(process_report_inner(ctx, report, rc, target))
}

async fn process_report_inner(
    ctx: &Arc<Ctx>,
    mut report: ScanReport,
    rc: &ReportContext,
    target: &Path,
) -> Verdict {
    let sha = report.sha256.as_deref().map(str::to_ascii_lowercase);
    if let Some(sha) = sha.clone() {
        let s2 = sha.clone();
        if ctx
            .store
            .run(move |s| s.allowlist_contains(&s2))
            .await
            .unwrap_or(false)
        {
            return Verdict::Clean;
        }
        if let Ok(Some(entry)) = ctx.store.run(move |s| s.blocklist_get(&sha)).await {
            report.detections.push(Detection {
                engine: DetectionEngine::VirusTotal,
                name: entry.name.clone(),
                severity: Severity::High,
                confidence: 0.9,
                details: Some(format!("liste de blocage locale ({})", entry.source)),
            });
            report.verdict = Verdict::Malicious;
        }
    }
    if report.verdict == Verdict::Clean {
        return Verdict::Clean;
    }
    let target_str = target.to_string_lossy().into_owned();
    let live = matches!(rc.origin, ScanOrigin::Realtime | ScanOrigin::Downloads);
    if live {
        if let Some(sha) = report.sha256.as_deref() {
            if ctx.was_restored(&target_str, sha) {
                tracing::info!(path = %report.path, "restored by the user, no action");
                return report.verdict;
            }
        }
    }
    ctx.bump_stat(StatField::Threats, 1).await;

    let cfg = ctx.config();
    let paused = live && ctx.is_paused(pb_core::now_ts());
    let signature = signature_grade(ctx.engine().as_ref(), &report);
    let (name, engine) = primary_detection(&report)
        .map(|d| (d.name.clone(), engine_label(d.engine)))
        .unwrap_or_else(|| ("menace inconnue".into(), "moteur"));
    let process_note = match &rc.exec {
        Some(ExecInfo { pid, killed: true }) => format!(" Le processus {pid} a été arrêté."),
        Some(ExecInfo { pid, killed: false }) => format!(" Lancé par le processus {pid}."),
        None => String::new(),
    };
    let paused_note = if paused {
        " Protection en pause : aucune action automatique."
    } else {
        ""
    };

    let mut alert = match report.verdict {
        Verdict::Malicious => {
            let mut quarantined = None;
            let mut failure = None;
            if cfg.realtime.auto_quarantine && signature && !paused {
                match quarantine_path(
                    ctx,
                    target,
                    report.sha256.as_deref(),
                    &report.detections,
                    "auto",
                )
                .await
                {
                    Ok(entry) => quarantined = Some(entry),
                    Err(e) => failure = Some(e.message),
                }
            }
            match quarantined {
                Some(entry) => {
                    let critical = report
                        .detections
                        .iter()
                        .any(|d| d.severity == Severity::Critical);
                    let mut a = new_alert(
                        AlertKind::Malware,
                        if critical { Severity::Critical } else { Severity::High },
                        "Menace mise en quarantaine".into(),
                        format!(
                            "{name} détecté par {engine} dans {}. Le fichier a été isolé et peut être restauré.{process_note}",
                            report.path
                        ),
                        vec![AlertAction::Restore, AlertAction::ReportFalsePositive, AlertAction::Acknowledge],
                    );
                    a.quarantine_id = Some(entry.id.clone());
                    a
                }
                None => {
                    let why = match failure {
                        Some(f) => format!(" Mise en quarantaine automatique impossible : {f}."),
                        None => " Mettez le fichier en quarantaine ou autorisez-le.".into(),
                    };
                    new_alert(
                        AlertKind::Malware,
                        Severity::High,
                        "Menace détectée".into(),
                        format!(
                            "{name} détecté par {engine} dans {}.{why}{process_note}{paused_note}",
                            report.path
                        ),
                        vec![
                            AlertAction::Quarantine,
                            AlertAction::Allow,
                            AlertAction::Acknowledge,
                        ],
                    )
                }
            }
        }
        _ => new_alert(
            AlertKind::Suspicious,
            Severity::Medium,
            "Fichier suspect".into(),
            format!(
                "{name} ({engine}, score {:.2}) : {}.{process_note}{paused_note}",
                report.score, report.path
            ),
            vec![
                AlertAction::Quarantine,
                AlertAction::Allow,
                AlertAction::ReportFalsePositive,
            ],
        ),
    };
    alert.path = Some(target_str);
    alert.sha256 = report.sha256.as_deref().map(str::to_ascii_lowercase);
    let raised = raise_file_alert(ctx, alert, Some(name)).await;

    let verdict = report.verdict;
    if verdict == Verdict::Suspicious && cfg.privacy.virustotal_lookup {
        let key = cfg.privacy.virustotal_api_key.clone().unwrap_or_default();
        if !key.trim().is_empty() && report.sha256.is_some() {
            let ctx2 = ctx.clone();
            let rc2 = rc.clone();
            let alert_id = raised.map(|a| a.id);
            let target = target.to_path_buf();
            tokio::spawn(
                async move { vt_followup(ctx2, report, rc2, key, alert_id, target).await },
            );
        }
    }
    verdict
}

/// Ask VirusTotal about a suspicious file; ≥ 5 engines ⇒ local blocklist + act as malicious.
async fn vt_followup(
    ctx: Arc<Ctx>,
    report: ScanReport,
    rc: ReportContext,
    key: String,
    alert_id: Option<i64>,
    target: PathBuf,
) {
    let Some(sha) = report.sha256.clone() else {
        return;
    };
    match ctx.backends.reputation.malicious_engines(&sha, &key).await {
        Ok(Some(n)) if n >= VT_MALICIOUS_THRESHOLD => {
            tracing::warn!(%sha, engines = n, "VirusTotal confirms malicious file");
            let name = format!("VirusTotal ({n} moteurs)");
            let s2 = sha.clone();
            if let Err(e) = ctx
                .store
                .run(move |s| s.blocklist_add(&s2, &name, "virustotal", pb_core::now_ts()))
                .await
            {
                tracing::warn!(error = %e, "cannot update local blocklist");
            }
            if let Some(id) = alert_id {
                if let Ok(Some(mut a)) = ctx.store.run(move |s| s.get_alert(id)).await {
                    a.status = AlertStatus::Resolved;
                    a.actions.clear();
                    let _ = save_alert(&ctx, &a).await;
                }
            }
            // Re-process: the blocklist hit upgrades the verdict to malicious.
            process_report(&ctx, report, &rc, &target).await;
        }
        Ok(n) => tracing::debug!(%sha, engines = ?n, "VirusTotal: below threshold"),
        Err(e) => tracing::warn!(%sha, error = %e, "VirusTotal lookup failed"),
    }
}

/// Quarantine a file through the engine's quarantine, after safety checks. Publishes `quarantined`.
pub async fn quarantine_path(
    ctx: &Arc<Ctx>,
    path: &Path,
    sha256: Option<&str>,
    detections: &[Detection],
    reason: &str,
) -> Result<QuarantineEntry, IpcError> {
    check_quarantinable(ctx, path)?;
    let q = ctx.backends.quarantine.clone();
    let (p, s, d, r) = (
        path.to_path_buf(),
        sha256.map(str::to_string),
        detections.to_vec(),
        reason.to_string(),
    );
    let entry = tokio::task::spawn_blocking(move || q.quarantine(&p, s.as_deref(), &d, &r))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)?;
    tracing::warn!(path = %path.display(), id = %entry.id, reason, "file quarantined");
    ctx.bump_stat(StatField::Quarantined, 1).await;
    ctx.bus.publish(DaemonEvent::Quarantined(entry.clone()));
    ctx.status_dirty.notify_one();
    Ok(entry)
}

/// Cheap pre-checks (the engine's `QuarantinePolicy` is the real gate: allowed roots, denied prefixes,
/// no symlink in the path, content hash).
pub fn check_quarantinable(ctx: &Ctx, path: &Path) -> Result<(), IpcError> {
    if !path.is_absolute() {
        return Err(IpcError::new(ErrorCode::BadRequest, "chemin absolu requis"));
    }
    if path.starts_with(&ctx.paths.root) {
        return Err(IpcError::new(
            ErrorCode::PermissionDenied,
            "fichier de Parabellum : refusé",
        ));
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(IpcError::new(
            ErrorCode::NotFound,
            format!("fichier introuvable : {}", path.display()),
        )),
        Err(e) => Err(IpcError::new(
            ErrorCode::Internal,
            format!("{}: {e}", path.display()),
        )),
        Ok(md) if md.file_type().is_symlink() => Err(IpcError::new(
            ErrorCode::BadRequest,
            "lien symbolique : mettez en quarantaine sa cible",
        )),
        Ok(_) => Ok(()),
    }
}

/// Manual quarantine (`QuarantinePath`): also refuses Apple-signed files.
pub async fn quarantine_manual(ctx: &Arc<Ctx>, path: &str) -> Result<QuarantineEntry, IpcError> {
    let p = PathBuf::from(path);
    check_quarantinable(ctx, &p)?;
    let engine = ctx.engine();
    let p2 = p.clone();
    let signing = tokio::task::spawn_blocking(move || engine.signing_info(&p2))
        .await
        .ok()
        .flatten();
    if signing.map(|s| s.apple && s.valid).unwrap_or(false) {
        return Err(IpcError::new(
            ErrorCode::PermissionDenied,
            "binaire signé par Apple : refusé",
        ));
    }
    quarantine_path(ctx, &p, None, &[], "user").await
}

async fn quarantine_get(ctx: &Arc<Ctx>, id: &str) -> Result<QuarantineEntry, IpcError> {
    let q = ctx.backends.quarantine.clone();
    let id = id.to_string();
    tokio::task::spawn_blocking(move || q.get(&id))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)
}

/// Resolve every alert pointing at a quarantine entry.
async fn resolve_alerts_for_entry(ctx: &Arc<Ctx>, entry_id: &str) {
    let id = entry_id.to_string();
    let alerts = ctx
        .store
        .run(move |s| s.alerts_by_quarantine(&id))
        .await
        .unwrap_or_default();
    for mut a in alerts {
        if a.status != AlertStatus::Resolved || !a.actions.is_empty() {
            a.status = AlertStatus::Resolved;
            a.actions.clear();
            let _ = save_alert(ctx, &a).await;
        }
    }
}

/// Restore a quarantined file. `allow` also adds its hash to the local allowlist.
pub async fn restore_entry(
    ctx: &Arc<Ctx>,
    entry_id: &str,
    allow: bool,
) -> Result<String, IpcError> {
    let entry = quarantine_get(ctx, entry_id).await?;
    let sha = entry.sha256.to_ascii_lowercase();
    if allow {
        let s2 = sha.clone();
        ctx.store
            .run(move |s| s.allowlist_add(&s2, "restauré et autorisé", pb_core::now_ts()))
            .await?;
        sync_allowlist(ctx).await;
    } else {
        // Before the file reappears (possibly as `name.restored-N`), so real-time does not grab it again.
        ctx.remember_restored_hash(&sha);
    }
    let q = ctx.backends.quarantine.clone();
    let id = entry_id.to_string();
    let restored = tokio::task::spawn_blocking(move || q.restore(&id))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)?;
    if !allow {
        ctx.remember_restored(&restored.to_string_lossy(), &sha);
    }
    tracing::info!(id = entry_id, path = %restored.display(), allow, "file restored");
    resolve_alerts_for_entry(ctx, entry_id).await;
    ctx.status_dirty.notify_one();
    Ok(restored.to_string_lossy().into_owned())
}

/// Permanently delete a quarantined file (explicit user action only).
pub async fn delete_entry(ctx: &Arc<Ctx>, entry_id: &str) -> Result<(), IpcError> {
    let q = ctx.backends.quarantine.clone();
    let id = entry_id.to_string();
    tokio::task::spawn_blocking(move || q.delete(&id))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)?;
    tracing::warn!(id = entry_id, "quarantined file deleted by the user");
    resolve_alerts_for_entry(ctx, entry_id).await;
    ctx.status_dirty.notify_one();
    Ok(())
}

/// Record a false positive: allowlist + FP log + weekly counter.
pub async fn report_false_positive(
    ctx: &Arc<Ctx>,
    sha256: &str,
    path: Option<String>,
    note: Option<String>,
) -> Result<(), IpcError> {
    if !crate::virustotal::is_sha256_hex(sha256) {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "SHA-256 invalide (64 caractères hexadécimaux)",
        ));
    }
    let note = note.map(|n| n.chars().take(2000).collect::<String>());
    let path = path.map(|p| p.chars().take(4096).collect::<String>());
    let sha = sha256.to_ascii_lowercase();
    ctx.store
        .run(move |s| {
            let now = pb_core::now_ts();
            s.allowlist_add(&sha, "faux positif signalé", now)?;
            s.add_false_positive(&sha, path.as_deref(), note.as_deref(), now)
        })
        .await?;
    sync_allowlist(ctx).await;
    ctx.bump_stat(StatField::FalsePositives, 1).await;
    Ok(())
}

/// Actions that still protect the user: while an alert offers one of them, it is a pending decision.
const PROTECTIVE_ACTIONS: &[AlertAction] = &[
    AlertAction::Quarantine,
    AlertAction::KillProcess,
    AlertAction::ResumeProcess,
    AlertAction::RemovePersistence,
    AlertAction::BlockDevice,
    AlertAction::EnableTravelMode,
];

/// May a non-administrator peer `Dismiss` this alert? Any process of the console user can run the
/// installed CLI: silently closing a high / critical alert that still waits for a protective decision
/// (malware not quarantined, suspended ransomware, new persistence…) would hide the attack from the
/// user, so that needs administrator approval. `Acknowledge` keeps the alert and its actions.
pub fn dismiss_needs_admin(alert: &Alert) -> bool {
    alert.status != AlertStatus::Resolved
        && alert.severity >= Severity::High
        && alert.actions.iter().any(|a| PROTECTIVE_ACTIONS.contains(a))
}

/// Apply one of an alert's actions. `admin`: the peer is root or administrator-approved.
pub async fn resolve_alert(
    ctx: &Arc<Ctx>,
    alert_id: i64,
    action: AlertAction,
    admin: bool,
) -> Result<Alert, IpcError> {
    let mut alert = ctx
        .store
        .run(move |s| s.get_alert(alert_id))
        .await?
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::NotFound,
                format!("alerte {alert_id} introuvable"),
            )
        })?;
    if action == AlertAction::Dismiss && !admin && dismiss_needs_admin(&alert) {
        tracing::warn!(
            alert_id,
            "dismiss of a pending high-severity alert refused without approval"
        );
        return Err(IpcError::new(
            ErrorCode::AuthRequired,
            crate::auth::AUTH_REQUIRED_MESSAGE,
        ));
    }
    if !matches!(action, AlertAction::Acknowledge | AlertAction::Dismiss)
        && !alert.actions.contains(&action)
    {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "action non proposée pour cette alerte",
        ));
    }
    let missing = |what: &str| IpcError::new(ErrorCode::BadRequest, format!("alerte sans {what}"));
    match action {
        AlertAction::Acknowledge => {
            alert.status = AlertStatus::Acknowledged;
        }
        AlertAction::Dismiss => {
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::Quarantine => {
            let path = alert.path.clone().ok_or_else(|| missing("chemin"))?;
            let entry =
                quarantine_path(ctx, Path::new(&path), alert.sha256.as_deref(), &[], "user")
                    .await?;
            alert.quarantine_id = Some(entry.id);
            alert.status = AlertStatus::Resolved;
            alert.actions = vec![AlertAction::Restore];
        }
        AlertAction::Allow => {
            let sha = alert.sha256.clone().ok_or_else(|| missing("empreinte"))?;
            ctx.store
                .run(move |s| {
                    s.allowlist_add(&sha, "autorisé depuis une alerte", pb_core::now_ts())
                })
                .await?;
            sync_allowlist(ctx).await;
            if let Some(q) = alert.quarantine_id.clone() {
                match restore_entry(ctx, &q, true).await {
                    Ok(_) => {}
                    Err(e) if e.code == ErrorCode::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::Restore => {
            let q = alert
                .quarantine_id
                .clone()
                .ok_or_else(|| missing("entrée de quarantaine"))?;
            restore_entry(ctx, &q, false).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::ReportFalsePositive => {
            let sha = alert.sha256.clone().ok_or_else(|| missing("empreinte"))?;
            report_false_positive(
                ctx,
                &sha,
                alert.path.clone(),
                Some(format!("alerte {}", alert.id)),
            )
            .await?;
            if let Some(q) = alert.quarantine_id.clone() {
                match restore_entry(ctx, &q, true).await {
                    Ok(_) => {}
                    Err(e) if e.code == ErrorCode::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::TrustDevice | AlertAction::BlockDevice => {
            let id = alert
                .device_id
                .clone()
                .ok_or_else(|| missing("périphérique"))?;
            let trust = if action == AlertAction::TrustDevice {
                DeviceTrust::Trusted
            } else {
                DeviceTrust::Blocked
            };
            crate::devices::set_device_trust(ctx, &id, trust).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::ApprovePersistence | AlertAction::RemovePersistence => {
            let id = alert
                .persistence_id
                .clone()
                .ok_or_else(|| missing("élément de persistance"))?;
            let status = if action == AlertAction::ApprovePersistence {
                PersistenceStatus::Approved
            } else {
                PersistenceStatus::Quarantined
            };
            crate::persistence::set_status(ctx, &id, status).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        AlertAction::KillProcess | AlertAction::ResumeProcess => {
            let pid = alert.process_pid.ok_or_else(|| missing("processus"))?;
            let path = alert
                .process_path
                .clone()
                .ok_or_else(|| missing("processus"))?;
            let started_at = alert.process_started_at.ok_or_else(|| {
                IpcError::new(
                    ErrorCode::BadRequest,
                    "processus non identifiable avec certitude : action refusée",
                )
            })?;
            let resume = action == AlertAction::ResumeProcess;
            let done = crate::guard::act_on_process(ctx, pid, &path, started_at, resume)
                .map_err(|e| IpcError::new(ErrorCode::Internal, e))?;
            let what = match (resume, done) {
                (false, true) => format!("{path} (pid {pid}) a été arrêté."),
                (true, true) => format!("{path} (pid {pid}) a repris son exécution."),
                (_, false) => format!("{path} (pid {pid}) ne tourne plus."),
            };
            tracing::warn!(pid, path = %path, resume, done, "process action from alert");
            alert.message.push_str(&format!("\n{what}"));
            alert
                .actions
                .retain(|a| !matches!(a, AlertAction::KillProcess | AlertAction::ResumeProcess));
            if resume || !alert.actions.contains(&AlertAction::Quarantine) {
                alert.status = AlertStatus::Resolved;
            }
            if alert.actions.is_empty() {
                alert.actions.push(AlertAction::Acknowledge);
            }
        }
        AlertAction::TrustNetwork => {
            let id = alert.network_id.clone().ok_or_else(|| missing("réseau"))?;
            crate::vpn::set_network_trust(ctx, &id, true).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        // Intelligence
        AlertAction::AllowDomain | AlertAction::MarkNormal => {
            crate::intel::resolve_alert_action(ctx, &mut alert, action).await?;
        }
        // ----- Local network -----
        AlertAction::TrustLanDevice => {
            let net = alert.network_id.clone().ok_or_else(|| missing("réseau"))?;
            let mac = alert
                .device_id
                .as_deref()
                .and_then(|d| d.strip_prefix(crate::lan::ALERT_DEVICE_PREFIX))
                .map(str::to_string)
                .ok_or_else(|| missing("appareil"))?;
            crate::lan::set_device(ctx, &net, &mac, None, Some(true)).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
        // ----- Travel mode -----
        AlertAction::EnableTravelMode => {
            crate::travel::enable(ctx, false).await?;
            alert.status = AlertStatus::Resolved;
            alert.actions.clear();
        }
    }
    // Re-read: the sub-actions may have updated this alert (e.g. restore resolves linked alerts).
    let fresh_id = alert.id;
    if let Ok(Some(fresh)) = ctx.store.run(move |s| s.get_alert(fresh_id)).await {
        if fresh.quarantine_id.is_some() && alert.quarantine_id.is_none() {
            alert.quarantine_id = fresh.quarantine_id;
        }
    }
    save_alert(ctx, &alert).await?;
    Ok(alert)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dismissing_a_pending_serious_alert_needs_admin() {
        let mut a = new_alert(
            AlertKind::Malware,
            Severity::High,
            "t".into(),
            "m".into(),
            vec![
                AlertAction::Quarantine,
                AlertAction::Allow,
                AlertAction::Acknowledge,
            ],
        );
        assert!(dismiss_needs_admin(&a));
        a.status = AlertStatus::Acknowledged;
        assert!(dismiss_needs_admin(&a), "acknowledged but still pending");
        a.status = AlertStatus::Resolved;
        assert!(!dismiss_needs_admin(&a));
        a.status = AlertStatus::Open;
        a.severity = Severity::Medium;
        assert!(!dismiss_needs_admin(&a), "medium alerts stay one click");
        a.severity = Severity::Critical;
        a.actions = vec![AlertAction::Restore, AlertAction::Acknowledge];
        assert!(
            !dismiss_needs_admin(&a),
            "already quarantined: nothing pending"
        );
    }

    /// Database refusing every write to `alerts`: the same file seen again adds nothing, and a quarantine
    /// that cannot be noted on the stored alert is announced by a new one.
    #[tokio::test]
    async fn refused_file_alerts_are_published_once() {
        let d = tempfile::tempdir().unwrap();
        let ctx = Arc::new(Ctx::new(
            pb_core::paths::Paths::with_root(d.path()),
            true,
            crate::store::Store::open(&d.path().join("s.db")).unwrap(),
            crate::backends::Backends::unavailable(),
            Default::default(),
        ));
        let file = |quarantine: Option<&str>| {
            let mut a = alert(AlertKind::Malware, Severity::High, "t", "m");
            a.path = Some("/x".into());
            a.sha256 = Some("aa".into());
            a.quarantine_id = quarantine.map(Into::into);
            a
        };
        let stored = raise_file_alert(&ctx, file(None), None).await.unwrap();
        rusqlite::Connection::open(d.path().join("s.db"))
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER i BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'full'); END;
                 CREATE TRIGGER u BEFORE UPDATE ON alerts BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        let mut rx = ctx.bus.subscribe();
        let first = raise_file_alert(&ctx, file(Some("q1")), None)
            .await
            .unwrap();
        assert!(first.id < 0 && first.id != stored.id);
        assert_eq!(first.quarantine_id.as_deref(), Some("q1"));
        assert!(matches!(rx.try_recv(), Ok(DaemonEvent::Alert(a)) if a == first));
        let again = raise_file_alert(&ctx, file(Some("q1")), None)
            .await
            .unwrap();
        assert_eq!(again.id, first.id);
        assert!(rx.try_recv().is_err(), "duplicate not published");
        assert_eq!(ctx.store.list_alerts(10, false).unwrap().len(), 2);
    }

    fn det(engine: DetectionEngine, sev: Severity, conf: f32, name: &str) -> Detection {
        Detection {
            engine,
            name: name.into(),
            severity: sev,
            confidence: conf,
            details: None,
        }
    }

    #[test]
    fn signature_classification() {
        let e = crate::backends::NullEngine;
        let r = |d: Detection| ScanReport {
            detections: vec![d],
            ..Default::default()
        };
        assert!(signature_grade(
            &e,
            &r(det(DetectionEngine::HashDb, Severity::Low, 1.0, "a"))
        ));
        assert!(signature_grade(
            &e,
            &r(det(DetectionEngine::ClamAv, Severity::Medium, 1.0, "a"))
        ));
        assert!(signature_grade(
            &e,
            &r(det(DetectionEngine::Yara, Severity::High, 1.0, "a"))
        ));
        assert!(signature_grade(
            &e,
            &r(det(DetectionEngine::VirusTotal, Severity::High, 1.0, "a"))
        ));
        assert!(!signature_grade(
            &e,
            &r(det(DetectionEngine::Yara, Severity::Medium, 1.0, "a"))
        ));
        assert!(!signature_grade(
            &e,
            &r(det(DetectionEngine::Ml, Severity::Critical, 1.0, "a"))
        ));
        assert!(!signature_grade(&e, &ScanReport::default()));
    }

    #[test]
    fn primary_and_container() {
        let r = ScanReport {
            detections: vec![
                det(DetectionEngine::Ml, Severity::Medium, 0.9, "ml"),
                det(DetectionEngine::Yara, Severity::High, 0.5, "y1"),
                det(DetectionEngine::ClamAv, Severity::High, 0.9, "c1"),
            ],
            ..Default::default()
        };
        assert_eq!(primary_detection(&r).unwrap().name, "c1");
    }
}
