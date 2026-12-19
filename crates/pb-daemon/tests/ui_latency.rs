//! UI latency bench (audit 2026-12, PERF report): every read-only request the app sends, against an
//! in-process daemon holding a realistic history (5 000 alerts, scan jobs), timed over the real Unix
//! socket the way `DaemonClient` uses it (one connection, JSON lines). Ignored by default:
//!
//! ```text
//! cargo test -p pb-daemon --release --test ui_latency -- --ignored --nocapture
//! ```
//!
//! Prints `UI {"cmd":…,"p50_us":…,"p95_us":…,"bytes":…,"ok":…}` per command.

use pb_core::paths::Paths;
use pb_daemon::backends::{NullDns, NullMonitors};
use pb_daemon::daemon::{start, DaemonOptions};
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;
use std::time::Instant;

/// Read-only commands the app sends (as `app/Tests/.../requests.jsonl` spells them).
const UI_COMMANDS: &[&str] = &[
    r#"{"cmd":"ping"}"#,
    r#"{"cmd":"status"}"#,
    r#"{"cmd":"list_jobs","limit":100}"#,
    r#"{"cmd":"list_alerts","limit":100,"include_resolved":false}"#,
    r#"{"cmd":"list_alerts","limit":100,"include_resolved":true}"#,
    r#"{"cmd":"list_quarantine"}"#,
    r#"{"cmd":"list_persistence","only_new":false}"#,
    r#"{"cmd":"list_devices"}"#,
    r#"{"cmd":"list_components"}"#,
    r#"{"cmd":"get_dns"}"#,
    r#"{"cmd":"adblock_status"}"#,
    r#"{"cmd":"get_config"}"#,
    r#"{"cmd":"vpn_status"}"#,
    r#"{"cmd":"list_networks"}"#,
    r#"{"cmd":"guard_status"}"#,
    r#"{"cmd":"privacy_summary"}"#,
    r#"{"cmd":"privacy_list_requests"}"#,
    r#"{"cmd":"privacy_list_brokers"}"#,
    r#"{"cmd":"mail_agent_status"}"#,
    r#"{"cmd":"breach_list"}"#,
    r#"{"cmd":"alias_list"}"#,
    r#"{"cmd":"intel_status"}"#,
    r#"{"cmd":"lan_status"}"#,
    r#"{"cmd":"travel_status"}"#,
    r#"{"cmd":"daily_report"}"#,
    r#"{"cmd":"list_daily_reports","limit":30}"#,
    r#"{"cmd":"report","period":"week","offset":0}"#,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ui_latency() {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    pb_daemon::setup::prepare_dirs(&paths, false).unwrap();
    pb_daemon::scanworker::client::set_worker_exe(env!("CARGO_BIN_EXE_parabellumd"));
    {
        // History the app lists: 5 000 alerts over 60 days, a third resolved.
        let s = pb_daemon::store::Store::open(&paths.state_db()).unwrap();
        let now = pb_core::now_ts();
        let sev = ["low", "medium", "high", "critical"];
        for i in 0..5000i64 {
            let a: pb_core::model::Alert = serde_json::from_value(serde_json::json!({
                "id": 0, "ts": now - i * 1037, "kind": if i % 3 == 0 { "malware" } else { "persistence" },
                "severity": sev[(i % 4) as usize],
                "title": format!("Alerte {i}"), "message": "Fichier suspect détecté dans Téléchargements",
                "path": format!("/Users/q/Downloads/file-{i}.dmg"),
                "status": if i % 3 == 0 { "resolved" } else { "open" }, "actions": ["acknowledge", "dismiss"]
            }))
            .unwrap();
            s.insert_alert(&a, None).unwrap();
        }
    }
    let mut backends = pb_daemon::adapters::production(&paths);
    backends.dns = Arc::new(NullDns);
    backends.monitors = Arc::new(NullMonitors);
    let d = start(DaemonOptions {
        paths: paths.clone(),
        dev_mode: true,
        backends,
        start_monitors: false,
        start_scheduler: false,
        access: None,
    })
    .await
    .expect("daemon starts");
    let sock = d.ctx().paths.socket.clone();

    let results = tokio::task::spawn_blocking(move || {
        let raw = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        raw.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut w = raw.try_clone().unwrap();
        let mut r = BufReader::with_capacity(1 << 20, raw);
        let mut id = 1u64;
        let mut out = Vec::new();
        for cmd in UI_COMMANDS {
            let body = &cmd[1..];
            let mut lat = Vec::new();
            let mut bytes = 0usize;
            let mut ok = false;
            for rep in 0..40 {
                let line = format!("{{\"id\":{id},{body}\n");
                id += 1;
                let t = Instant::now();
                w.write_all(line.as_bytes()).unwrap();
                let mut resp = String::new();
                r.read_line(&mut resp).unwrap();
                let us = t.elapsed().as_secs_f64() * 1e6;
                if rep >= 5 {
                    lat.push(us);
                }
                bytes = resp.len();
                ok = resp.contains("\"ok\":true");
            }
            lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p = |q: f64| lat[((lat.len() as f64 - 1.0) * q) as usize];
            let name: serde_json::Value = serde_json::from_str(cmd).unwrap();
            out.push(format!(
                "UI {{\"cmd\":{},\"p50_us\":{:.0},\"p95_us\":{:.0},\"bytes\":{bytes},\"ok\":{ok}}}",
                name["cmd"],
                p(0.5),
                p(0.95)
            ));
        }
        out
    })
    .await
    .unwrap();
    for l in results {
        println!("{l}");
    }
    d.shutdown().await;
}
