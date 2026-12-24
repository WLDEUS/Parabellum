//! `StatusInfo` computation and the task pushing `status_changed` when something significant changes.

use crate::ctx::Ctx;
use pb_core::config::Config;
use pb_core::ipc::DaemonEvent;
use pb_core::model::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Status issues (French, shown as-is by the app).
/// Ad-hoc signing changes the code identity at every update, so TCC forgets the grant.
pub const ISSUE_NO_FDA: &str =
    "Accès complet au disque non accordé à parabellumd (à ré-accorder après chaque mise à jour)";
pub const ISSUE_DB_STALE: &str = "Base de menaces absente ou âgée de plus de 3 jours";
pub const ISSUE_NO_CLAMAV: &str = "ClamAV non installé";
pub const ISSUE_ESLOGGER: &str = "eslogger inactif";
pub const ISSUE_FSEVENTS: &str = "Surveillance des fichiers (FSEvents) inactive";
pub const ISSUE_PERSISTENCE: &str = "Surveillance de la persistance inactive";
pub const ISSUE_REALTIME_OFF: &str = "Protection temps réel désactivée dans la configuration";
pub const ISSUE_ENGINE: &str = "Moteur d'analyse indisponible";
pub const ISSUE_CONFIG: &str = "Configuration invalide : configuration de secours utilisée";
pub const ISSUE_DNS: &str = "Blocage DNS activé mais dnscrypt-proxy ne répond pas";

pub const ISSUE_STORE: &str =
    "Base locale en échec (disque plein ou fichier illisible) : les dernières alertes peuvent n'être gardées qu'en mémoire";
pub const ISSUE_DB_INCOMPLETE: &str =
    "Base de menaces incomplète : des signatures annoncées n'ont pas pu être chargées";
pub const ISSUE_DISK: &str =
    "Disque presque plein (moins de 1 Go libre) : alertes, quarantaine et mises à jour peuvent échouer";

/// Free space under which the status is degraded.
pub const DISK_MIN_FREE: u64 = 1024 * 1024 * 1024;

/// How long a Full Disk Access check is cached.
pub const FDA_CACHE: Duration = Duration::from_secs(300);
/// Periodic recomputation.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(60);
/// Max DB age before the status is degraded.
pub const DB_MAX_AGE: i64 = 3 * 86_400;

async fn full_disk_access(ctx: &Arc<Ctx>) -> bool {
    if let Some((v, at)) = ctx.state().fda {
        if at.elapsed() < FDA_CACHE {
            return v;
        }
    }
    let m = ctx.backends.monitors.clone();
    let v = tokio::task::spawn_blocking(move || m.has_full_disk_access())
        .await
        .unwrap_or(false);
    ctx.state().fda = Some((v, Instant::now()));
    v
}

/// Inputs of [`issues`] (kept separate so the rules are unit-testable).
#[derive(Debug, Clone, Default)]
pub struct IssueInputs {
    pub fda: bool,
    pub health: RealtimeStatus,
    pub db_built_at: Option<i64>,
    pub db_version: Option<String>,
    pub clamav: bool,
    pub engine_error: bool,
    pub config_error: bool,
    pub dns_running: bool,
    /// Alerts could not be written or read back.
    pub store_error: bool,
    /// See [`db_incomplete`].
    pub db_incomplete: bool,
    /// Bytes available on the state directory's volume (`None` = unknown).
    pub disk_free: Option<u64>,
}

/// The engine loaded less than the manifest of the same DB version announces (truncated or unreadable
/// file). Rules get a margin: the engine also counts its built-in ones, and may reject a few.
pub fn db_incomplete(loaded: &DbStatus, announced: &DbStatus) -> bool {
    if loaded.version.is_none() || loaded.version != announced.version {
        return false; // no bundle, or an update is being loaded
    }
    loaded.malware_hashes < announced.malware_hashes
        || loaded.yara_rules.saturating_mul(10) < announced.yara_rules.saturating_mul(9)
}

/// Bytes available to unprivileged users on the volume holding `path`.
fn free_space(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs is a plain C struct, all-zero is valid.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and both pointers are valid for the duration of the call.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        tracing::debug!(path = %path.display(), error = %std::io::Error::last_os_error(), "statvfs failed");
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// French list of problems degrading protection.
pub fn issues(cfg: &Config, i: &IssueInputs, now: i64) -> Vec<String> {
    let mut v = Vec::new();
    if i.config_error {
        v.push(ISSUE_CONFIG);
    }
    if i.engine_error {
        v.push(ISSUE_ENGINE);
    }
    if !i.fda {
        v.push(ISSUE_NO_FDA);
    }
    let fresh = i.db_version.is_some()
        && i.db_built_at
            .map(|t| now - t <= DB_MAX_AGE)
            .unwrap_or(false);
    if !fresh {
        v.push(ISSUE_DB_STALE);
    }
    if i.db_incomplete {
        v.push(ISSUE_DB_INCOMPLETE);
    }
    if i.store_error {
        v.push(ISSUE_STORE);
    }
    if i.disk_free.is_some_and(|b| b < DISK_MIN_FREE) {
        v.push(ISSUE_DISK);
    }
    if !i.clamav {
        v.push(ISSUE_NO_CLAMAV);
    }
    if !cfg.realtime.enabled {
        v.push(ISSUE_REALTIME_OFF);
    } else {
        if cfg.realtime.eslogger && !i.health.eslogger {
            v.push(ISSUE_ESLOGGER);
        }
        if cfg.realtime.fsevents && !i.health.fsevents {
            v.push(ISSUE_FSEVENTS);
        }
    }
    if cfg.persistence.enabled && !i.health.persistence_monitor {
        v.push(ISSUE_PERSISTENCE);
    }
    if cfg.dns.enabled && !i.dns_running {
        v.push(ISSUE_DNS);
    }
    v.into_iter().map(String::from).collect()
}

/// Inputs of [`update_sources`]: last success / error per source, first run time.
#[derive(Debug, Clone, Default)]
pub struct SourceInputs {
    pub db_success: Option<i64>,
    pub db_error: Option<String>,
    pub clamav: (Option<i64>, Option<String>),
    pub dns_lists: (Option<i64>, Option<String>),
    pub components: (Option<i64>, Option<String>),
    pub first_run: Option<i64>,
}

/// Freshness of each update source (macguard: "reports last success per source; warns after 3 days").
/// A source that never succeeded counts from the first run, so a fresh install is not "late".
pub fn update_sources(cfg: &Config, i: &SourceInputs, now: i64) -> Vec<UpdateSourceStatus> {
    let make =
        |source: &str, label: &str, enabled: bool, (ok, err): (Option<i64>, Option<String>)| {
            let reference = ok.or(i.first_run).unwrap_or(now);
            UpdateSourceStatus {
                source: source.into(),
                label: label.into(),
                enabled,
                last_success: ok,
                last_error: err,
                stale: enabled && now - reference > UPDATE_STALE_SECS,
            }
        };
    vec![
        make(
            "db",
            "Base de menaces",
            true,
            (i.db_success, i.db_error.clone()),
        ),
        make(
            crate::scheduler::SRC_CLAMAV,
            "Signatures ClamAV",
            cfg.updates.freshclam,
            i.clamav.clone(),
        ),
        make(
            crate::scheduler::SRC_DNS_LISTS,
            "Listes DNS (pubs, traqueurs, malwares)",
            cfg.dns.enabled,
            i.dns_lists.clone(),
        ),
        make(
            crate::scheduler::SRC_COMPONENTS,
            "Composants open source",
            cfg.updates.auto_update_components,
            i.components.clone(),
        ),
    ]
}

/// Non-degrading warnings (orange icon): late sources other than the DB (the DB is an issue), scans
/// running inside the daemon, clamd failing.
pub fn warnings(
    sources: &[UpdateSourceStatus],
    isolation: &str,
    isolation_requested: &str,
    clamd: &str,
) -> Vec<String> {
    let mut v: Vec<String> = sources
        .iter()
        .filter(|s| s.stale && s.source != "db")
        .map(|s| {
            format!(
                "{} : pas de mise à jour réussie depuis plus de 3 jours",
                s.label
            )
        })
        .collect();
    if isolation == pb_core::config::ISOLATION_OFF
        && isolation_requested != pb_core::config::ISOLATION_OFF
    {
        v.push(
            "Analyse isolée indisponible : les fichiers sont analysés par le daemon root".into(),
        );
    } else if isolation == pb_core::config::ISOLATION_USER
        && isolation_requested == pb_core::config::ISOLATION_SANDBOX
    {
        v.push(
            "Bac à sable de l'analyse refusé par macOS : analyse non privilégiée seulement".into(),
        );
    }
    if clamd == "failed" {
        v.push("clamd ne démarre pas : ClamAV passe par clamscan (plus lent)".into());
    }
    v
}

/// DB status: engine counters + updater bookkeeping.
pub fn merged_db_status(ctx: &Ctx) -> DbStatus {
    merge_db_status(
        ctx.engine().db_status(),
        ctx.backends.updater.db_update_status(&ctx.config()),
    )
}

fn merge_db_status(mut db: DbStatus, upd: DbStatus) -> DbStatus {
    db.last_check = upd.last_check.or(db.last_check);
    db.last_success = upd.last_success.or(db.last_success);
    db.last_error = upd.last_error.or(db.last_error);
    db.previous_version = db.previous_version.or(upd.previous_version);
    if db.version.is_none() {
        db.version = upd.version.clone();
    }
    if db.version == upd.version {
        db.built_at = db.built_at.or(upd.built_at);
    }
    if db.blocked_domains == 0 {
        db.blocked_domains = upd.blocked_domains;
    }
    db.clamav_version = db.clamav_version.or(upd.clamav_version);
    db.ml_model_version = db.ml_model_version.or(upd.ml_model_version);
    db
}

/// The database works again but some alerts were given up meanwhile: say how many.
async fn report_dropped_alerts(ctx: &Arc<Ctx>) {
    let n = ctx.store.take_dropped_alerts();
    if n == 0 {
        return;
    }
    let a = crate::actions::alert(
        AlertKind::System,
        Severity::High,
        "Alertes perdues",
        format!(
            "{n} alerte(s) n'ont pas pu être enregistrées pendant que la base locale refusait les écritures. \
             Libérez de l'espace disque puis relancez une analyse complète."
        ),
    );
    crate::actions::raise_alert(ctx, a, Some("store:alerts-dropped".into())).await;
}

/// Compute the full status now.
pub async fn compute(ctx: &Arc<Ctx>) -> StatusInfo {
    let cfg = ctx.config();
    let now = pb_core::now_ts();
    let fda = full_disk_access(ctx).await;
    let engine = ctx.engine();
    let loaded = engine.db_status();
    let announced = ctx.backends.updater.db_update_status(&cfg);
    let db_incomplete = db_incomplete(&loaded, &announced);
    let db = merge_db_status(loaded, announced);
    // Alerts the database refused earlier: try again, and say so while some are left.
    let state_dir = ctx.paths.state_dir();
    let store_state = ctx
        .store
        .run(move |s| {
            let unsaved = s.flush_pending_alerts();
            Ok((
                unsaved,
                s.count_open_alerts(),
                s.count_open_threats(),
                free_space(&state_dir),
            ))
        })
        .await;
    let (store_error, open_alerts, open_threats, disk_free) = match store_state {
        Ok((unsaved, alerts, threats, free)) => (
            unsaved > 0 || alerts.is_err() || threats.is_err(),
            alerts.unwrap_or(0),
            threats.unwrap_or(0),
            free,
        ),
        Err(_) => (true, 0, 0, None),
    };
    if !store_error {
        report_dropped_alerts(ctx).await;
    }
    let src_inputs = {
        let db_error = ctx.state().last_update_error.clone();
        ctx.store
            .run(move |s| {
                use crate::scheduler::*;
                let src = |name: &str| -> crate::store::Result<(Option<i64>, Option<String>)> {
                    Ok((
                        s.kv_get_i64(&format!("{KV_SRC_SUCCESS_PREFIX}{name}"))?,
                        s.kv_get(&format!("{KV_SRC_ERROR_PREFIX}{name}"))?,
                    ))
                };
                Ok(SourceInputs {
                    db_success: s.kv_get_i64(KV_LAST_DB_SUCCESS)?,
                    db_error,
                    clamav: src(SRC_CLAMAV)?,
                    dns_lists: src(SRC_DNS_LISTS)?,
                    components: src(SRC_COMPONENTS)?,
                    first_run: s.kv_get_i64(KV_FIRST_RUN)?,
                })
            })
            .await
            .unwrap_or_default()
    };
    let update_sources = update_sources(&cfg, &src_inputs, now);
    let iso = crate::scanworker::client::isolation_status();
    let scan_isolation = if cfg.scan.isolation == pb_core::config::ISOLATION_OFF {
        pb_core::config::ISOLATION_OFF.to_string()
    } else {
        iso.mode.clone()
    };
    let clamd_state = crate::clamd::status(&cfg).state;
    let warnings = warnings(
        &update_sources,
        &scan_isolation,
        &cfg.scan.isolation,
        &clamd_state,
    );
    let last_scan = ctx
        .store
        .run(|s| s.last_scan_finished())
        .await
        .ok()
        .flatten();
    let last_full_scan = ctx
        .store
        .run(|s| s.kv_get_i64(crate::fullscan::KV_LAST_DONE))
        .await
        .ok()
        .flatten();
    let q = ctx.backends.quarantine.clone();
    let quarantined = tokio::task::spawn_blocking(move || q.list().map(|l| l.len()).unwrap_or(0))
        .await
        .unwrap_or(0);
    let components = ctx.backends.updater.list_components(&ctx.config()).await;
    let attention = components
        .iter()
        .filter(|c| {
            matches!(
                c.state,
                ComponentState::Error | ComponentState::NeedsUserAction
            ) || (c.required && c.state == ComponentState::NotInstalled)
        })
        .count();
    let dns_running = if ctx.dns_paused().is_some() {
        // Paused on purpose: not a failure.
        true
    } else if cfg.dns.enabled {
        ctx.backends.dns.status(&cfg).await.running
    } else {
        false
    };
    let (paused_until, health, battery, config_error, engine_error) = {
        let st = ctx.state();
        (
            st.paused_until,
            st.health.clone(),
            st.battery,
            st.config_error.is_some(),
            st.engine_error.is_some(),
        )
    };
    let inputs = IssueInputs {
        fda,
        health: health.clone(),
        db_built_at: db.built_at,
        db_version: db.version.clone(),
        clamav: engine.clamav_available(),
        engine_error,
        config_error,
        dns_running,
        store_error,
        db_incomplete,
        disk_free,
    };
    crate::travel::observe(ctx, dns_running).await;
    let issues = issues(&cfg, &inputs, now);
    let paused_until = paused_until.filter(|t| *t > now);
    let protection = if paused_until.is_some() {
        ProtectionState::Paused
    } else if !issues.is_empty() {
        ProtectionState::Degraded
    } else {
        ProtectionState::Active
    };
    StatusInfo {
        version: pb_core::VERSION.to_string(),
        protection,
        paused_until,
        issues,
        realtime: RealtimeStatus {
            full_disk_access: fda,
            ..health
        },
        db,
        open_alerts,
        quarantined: quarantined.min(u32::MAX as usize) as u32,
        last_scan,
        last_full_scan,
        dns_enabled: cfg.dns.enabled,
        on_battery: battery.on_battery,
        components_needing_attention: attention.min(u32::MAX as usize) as u32,
        ml_enabled: cfg.ml.enabled && engine.ml_loaded(),
        uptime_secs: ctx.started.elapsed().as_secs(),
        rss_bytes: crate::system::rss_bytes(),
        // ----- Travel mode -----
        travel_active: ctx.travel.is_active(),
        high_risk: ctx.travel.is_high_risk(),
        warnings,
        open_threats,
        update_sources,
        scan_isolation,
        isolation_message: iso.message,
        clamd_state,
    }
}

fn significant(s: &StatusInfo) -> StatusInfo {
    StatusInfo {
        uptime_secs: 0,
        rss_bytes: 0,
        ..s.clone()
    }
}

/// Recompute and push `status_changed` if it differs from the last push. Returns the status.
pub async fn refresh(ctx: &Arc<Ctx>) -> StatusInfo {
    let s = compute(ctx).await;
    let travel_news = crate::travel::has_news(ctx);
    let changed = {
        let mut st = ctx.state();
        let differs = st
            .last_status
            .as_ref()
            .map(|l| significant(l) != significant(&s))
            .unwrap_or(true)
            || travel_news;
        if differs {
            st.last_status = Some(s.clone());
        }
        differs
    };
    if changed {
        ctx.bus.publish(DaemonEvent::StatusChanged(s.clone()));
    }
    s
}

/// Status task: every minute, or soon after something relevant happened.
pub async fn run(ctx: Arc<Ctx>) {
    let mut shutdown = ctx.shutdown_rx();
    loop {
        refresh(&ctx).await;
        tokio::select! {
            _ = tokio::time::sleep(STATUS_INTERVAL) => {}
            _ = ctx.status_dirty.notified() => {
                // Coalesce bursts (a scan finding many threats).
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ = shutdown.changed() => break,
        }
        if *shutdown.borrow() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn update_sources_go_late_after_three_days() {
        let cfg = Config::default();
        let now = 10 * 86_400;
        let i = SourceInputs {
            db_success: Some(now - 3600),
            clamav: (Some(now - 4 * 86_400), Some("refused".into())),
            dns_lists: (None, None),
            components: (None, None),
            first_run: Some(now - 86_400),
            ..Default::default()
        };
        let v = update_sources(&cfg, &i, now);
        let get = |n: &str| v.iter().find(|s| s.source == n).unwrap().clone();
        assert!(!get("db").stale);
        assert!(get("clamav").stale);
        assert_eq!(get("clamav").last_error.as_deref(), Some("refused"));
        // Never succeeded but installed yesterday: not late yet.
        assert!(!get("dns_lists").stale);
        let w = warnings(&v, "sandbox", "sandbox", "stopped");
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].starts_with("Signatures ClamAV"));
        // Old install, never succeeded: late. Disabled sources never are.
        let mut cfg2 = cfg.clone();
        cfg2.updates.auto_update_components = false;
        let old = SourceInputs {
            first_run: Some(0),
            ..i
        };
        let v = update_sources(&cfg2, &old, now);
        assert!(v.iter().find(|s| s.source == "dns_lists").unwrap().stale == cfg2.dns.enabled);
        assert!(!v.iter().find(|s| s.source == "components").unwrap().stale);
        assert!(warnings(&[], "off", "sandbox", "failed").len() == 2);
        assert!(warnings(&[], "off", "off", "off").is_empty());
    }

    use super::*;

    fn healthy() -> IssueInputs {
        IssueInputs {
            fda: true,
            health: RealtimeStatus {
                fsevents: true,
                eslogger: true,
                full_disk_access: true,
                persistence_monitor: true,
                device_monitor: true,
            },
            db_built_at: Some(1_000_000),
            db_version: Some("2026.10.25.1".into()),
            clamav: true,
            engine_error: false,
            config_error: false,
            dns_running: false,
            store_error: false,
            db_incomplete: false,
            disk_free: Some(DISK_MIN_FREE),
        }
    }

    #[test]
    fn healthy_has_no_issue() {
        assert!(issues(&Config::default(), &healthy(), 1_000_000 + 3600).is_empty());
    }

    #[test]
    fn storage_issues() {
        let cfg = Config::default();
        let now = 1_000_000 + 3600;
        let mut i = healthy();
        i.disk_free = None;
        assert!(issues(&cfg, &i, now).is_empty(), "unknown is not full");
        i.disk_free = Some(DISK_MIN_FREE - 1);
        i.store_error = true;
        i.db_incomplete = true;
        assert_eq!(
            issues(&cfg, &i, now),
            vec![ISSUE_DB_INCOMPLETE, ISSUE_STORE, ISSUE_DISK]
        );
        let d = tempfile::tempdir().unwrap();
        assert!(free_space(d.path()).is_some_and(|b| b > 0));
        assert_eq!(free_space(&d.path().join("absent")), None);
    }

    #[test]
    fn loaded_db_is_compared_with_its_manifest() {
        let db = |v: &str, hashes, rules| DbStatus {
            version: Some(v.into()),
            malware_hashes: hashes,
            yara_rules: rules,
            ..Default::default()
        };
        let announced = db("1", 1000, 100);
        assert!(!db_incomplete(&db("1", 1000, 130), &announced));
        assert!(!db_incomplete(&db("1", 1000, 90), &announced));
        assert!(db_incomplete(&db("1", 1000, 89), &announced));
        assert!(db_incomplete(&db("1", 999, 130), &announced));
        assert!(db_incomplete(&db("1", 0, 130), &announced));
        // An update is being loaded, or there is no bundle at all.
        assert!(!db_incomplete(&db("0", 0, 0), &announced));
        assert!(!db_incomplete(&DbStatus::default(), &DbStatus::default()));
    }

    #[test]
    fn each_issue() {
        let cfg = Config::default();
        let now = 1_000_000 + 3600;
        let mut i = healthy();
        i.fda = false;
        assert_eq!(issues(&cfg, &i, now), vec![ISSUE_NO_FDA]);
        let i = healthy();
        assert_eq!(
            issues(&cfg, &i, 1_000_000 + 4 * 86_400),
            vec![ISSUE_DB_STALE]
        );
        let mut i = healthy();
        i.db_version = None;
        assert_eq!(issues(&cfg, &i, now), vec![ISSUE_DB_STALE]);
        let mut i = healthy();
        i.clamav = false;
        i.health.eslogger = false;
        assert_eq!(issues(&cfg, &i, now), vec![ISSUE_NO_CLAMAV, ISSUE_ESLOGGER]);
        let mut c2 = cfg.clone();
        c2.realtime.enabled = false;
        let mut i = healthy();
        i.health.eslogger = false;
        assert_eq!(issues(&c2, &i, now), vec![ISSUE_REALTIME_OFF]);
        let mut c3 = cfg.clone();
        c3.dns.enabled = true;
        assert_eq!(issues(&c3, &healthy(), now), vec![ISSUE_DNS]);
    }
}
