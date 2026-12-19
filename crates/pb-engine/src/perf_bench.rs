//! Performance bench (audit 2026-12, PERF report). Ignored by default; run in release:
//!
//! ```text
//! PB_BENCH_DB=<unpacked threat-DB bundle> PB_BENCH_CORPUS=/usr/lib \
//!   cargo test -p pb-engine --release perf_bench -- --ignored --nocapture
//! ```
//!
//! Prints one JSON line per measure (`PERF {...}`): engine load, physical floors (stat only, read +
//! SHA-256), full scan 1 and N workers, re-scan with the same engine (in-memory cache), re-scan after
//! a new threat DB (persistent caches only), single-file latency.

use super::*;
use std::collections::HashMap;
use std::sync::Mutex as StdMutex;

#[derive(Default)]
struct MemStore {
    verdicts: StdMutex<HashMap<String, ScanReport>>,
    stats: StdMutex<HashMap<String, StatEntry>>,
}

impl VerdictStore for MemStore {
    fn get(&self, key: &str) -> Option<ScanReport> {
        self.verdicts.lock().unwrap().get(key).cloned()
    }
    fn put(&self, key: &str, report: &ScanReport) {
        self.verdicts
            .lock()
            .unwrap()
            .insert(key.to_string(), report.clone());
    }
    fn get_stat(&self, key: &str) -> Option<StatEntry> {
        self.stats.lock().unwrap().get(key).cloned()
    }
    fn put_stat(&self, key: &str, entry: &StatEntry) {
        self.stats
            .lock()
            .unwrap()
            .insert(key.to_string(), entry.clone());
    }
}

fn corpus(root: &Path, limit: usize) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    v.sort();
    v.truncate(limit);
    v
}

fn emit(name: &str, files: usize, bytes: u64, secs: f64, extra: &str) {
    println!(
        "PERF {{\"measure\":\"{name}\",\"files\":{files},\"bytes\":{bytes},\"seconds\":{secs:.4},\
         \"files_per_s\":{:.0},\"mb_per_s\":{:.1}{extra}}}",
        files as f64 / secs.max(1e-9),
        bytes as f64 / 1e6 / secs.max(1e-9)
    );
}

/// Installs `db` as the current bundle under a fresh Paths root (signatures from the repo).
fn setup(db: &Path, version: &str) -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(dir.path().join("root"));
    for d in paths.all_dirs() {
        std::fs::create_dir_all(d).unwrap();
    }
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures");
    for f in [
        "builtin.yar",
        "macho_patterns.json",
        "script_patterns.json",
        "heuristics.json",
    ] {
        let _ = std::fs::copy(repo.join(f), paths.signatures_dir().join(f));
    }
    install(&paths, db, version);
    (dir, paths)
}

/// A new night: same content, another version (what changes every night for most files).
fn install(paths: &Paths, db: &Path, version: &str) {
    let b = paths.db_versions_dir().join(version);
    let _ = std::fs::remove_dir_all(&b);
    std::fs::create_dir_all(&b).unwrap();
    for e in walkdir::WalkDir::new(db).into_iter().filter_map(|e| e.ok()) {
        let rel = e.path().strip_prefix(db).unwrap();
        let to = b.join(rel);
        if e.file_type().is_dir() {
            std::fs::create_dir_all(&to).unwrap();
        } else if rel == Path::new(pb_core::db::MANIFEST_FILE) {
            let mut m: serde_json::Value =
                serde_json::from_slice(&std::fs::read(e.path()).unwrap()).unwrap();
            m["version"] = serde_json::Value::String(version.into());
            std::fs::write(&to, serde_json::to_vec(&m).unwrap()).unwrap();
        } else {
            std::fs::hard_link(e.path(), &to)
                .or_else(|_| std::fs::copy(e.path(), &to).map(|_| ()))
                .unwrap();
        }
    }
    let current = paths.db_current();
    let _ = std::fs::remove_file(&current);
    std::os::unix::fs::symlink(&b, &current).unwrap();
}

fn full_scan(engine: &Engine, files: &[PathBuf], workers: usize) -> (ScanTotals, f64, usize) {
    let mut o = ScanOptions {
        workers,
        ..ScanOptions::default()
    };
    o.use_clamav = false;
    let t = Instant::now();
    let mut cached = 0usize;
    let totals = engine.scan_paths(files, &o, &AtomicBool::new(false), &mut |r| {
        if r.cached {
            cached += 1;
        }
    });
    (totals, t.elapsed().as_secs_f64(), cached)
}

#[test]
#[ignore]
fn perf_bench() {
    let Some(db) = std::env::var_os("PB_BENCH_DB").map(PathBuf::from) else {
        eprintln!("PB_BENCH_DB not set: skipped");
        return;
    };
    let root = std::env::var_os("PB_BENCH_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib"));
    let limit: usize = std::env::var("PB_BENCH_LIMIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let workers: usize = std::env::var("PB_BENCH_WORKERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let files = corpus(&root, limit);
    let bytes: u64 = files
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .sum();

    // Warm the page cache once, so every measure below compares CPU work, not the first disk read.
    for p in &files {
        let _ = std::fs::read(p);
    }

    // Physical floors.
    let t = Instant::now();
    for p in &files {
        let _ = std::fs::symlink_metadata(p);
    }
    emit(
        "floor_stat_only",
        files.len(),
        bytes,
        t.elapsed().as_secs_f64(),
        "",
    );
    let t = Instant::now();
    for p in &files {
        let _ = sha256_file(p);
    }
    emit(
        "floor_read_sha256",
        files.len(),
        bytes,
        t.elapsed().as_secs_f64(),
        "",
    );

    // Engine load (cold: no compiled-rules cache yet), then warm (same DB, cache present).
    let (_d, paths) = setup(&db, "2026.12.18.1");
    let cfg = Config::default();
    let t = Instant::now();
    let engine = Engine::load(&paths, &cfg).unwrap();
    let s = engine.stats();
    emit(
        "engine_load_cold",
        0,
        0,
        t.elapsed().as_secs_f64(),
        &format!(
            ",\"yara_rules\":{},\"malware_hashes\":{}",
            s.yara_rules, s.malware_hashes
        ),
    );
    drop(engine);
    let t = Instant::now();
    let engine = Engine::load(&paths, &cfg).unwrap();
    emit("engine_load_warm", 0, 0, t.elapsed().as_secs_f64(), "");

    let store = Arc::new(MemStore::default());
    engine.set_verdict_store(store.clone());

    let (tot, secs, _) = full_scan(&engine, &files, 1);
    emit(
        "full_scan_1_worker",
        tot.files as usize,
        tot.bytes,
        secs,
        &format!(",\"threats\":{}", tot.threats),
    );
    // Same engine again: in-memory (dev, ino, mtime) cache.
    let (tot, secs, cached) = full_scan(&engine, &files, 1);
    emit(
        "rescan_same_engine",
        tot.files as usize,
        tot.bytes,
        secs,
        &format!(",\"cached\":{cached}"),
    );

    // Cold engine on the same DB (daemon restart): persistent caches only.
    let engine2 = Engine::load(&paths, &cfg).unwrap();
    engine2.set_verdict_store(store.clone());
    let (tot, secs, cached) = full_scan(&engine2, &files, workers);
    emit(
        &format!("rescan_after_restart_{workers}_workers"),
        tot.files as usize,
        tot.bytes,
        secs,
        &format!(",\"cached\":{cached}"),
    );

    // Next night: new DB version, same rules and models (the weekly full-scan case).
    install(&paths, &db, "2026.12.19.1");
    let engine3 = Engine::load(&paths, &cfg).unwrap();
    engine3.set_verdict_store(store.clone());
    let (tot, secs, cached) = full_scan(&engine3, &files, workers);
    emit(
        &format!("rescan_after_new_db_{workers}_workers"),
        tot.files as usize,
        tot.bytes,
        secs,
        &format!(",\"cached\":{cached}"),
    );

    // Why the rest is not served from the stat cache.
    let mut why: std::collections::BTreeMap<String, (usize, u64)> = Default::default();
    let o = ScanOptions {
        workers: 1,
        ..ScanOptions::default()
    };
    engine3.scan_paths(&files, &o, &AtomicBool::new(false), &mut |r| {
        if !r.cached && !r.path.contains("!/") {
            let k = format!(
                "{:?}{}{}",
                r.kind,
                if r.size > o.max_file_size {
                    "/oversized"
                } else {
                    ""
                },
                if r.error.is_some() { "/error" } else { "" }
            );
            let e = why.entry(k).or_default();
            e.0 += 1;
            e.1 += r.size;
        }
    });
    println!(
        "PERF {{\"measure\":\"not_stat_cached\",\"by_kind\":{}}}",
        serde_json::to_string(&why).unwrap()
    );

    // A fresh full scan with N workers (no caches at all) for the parallel speed-up.
    let engine4 = Engine::load(&paths, &cfg).unwrap();
    let (tot, secs, _) = full_scan(&engine4, &files, workers);
    emit(
        &format!("full_scan_{workers}_workers"),
        tot.files as usize,
        tot.bytes,
        secs,
        "",
    );

    // Single-file latency (real-time path): files < 10 MB, fresh engine each sample set.
    let engine5 = Engine::load(&paths, &cfg).unwrap();
    let mut lat: Vec<f64> = files
        .iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() < 10 * 1024 * 1024))
        .take(2000)
        .map(|p| {
            let t = Instant::now();
            let _ = engine5.scan_file(p, &ScanOptions::default());
            t.elapsed().as_secs_f64() * 1000.0
        })
        .collect();
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    // Floor for the same files: open + read + SHA-256 only (no rules, no typing).
    let mut floor: Vec<f64> = files
        .iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() < 10 * 1024 * 1024))
        .take(2000)
        .map(|p| {
            let t = Instant::now();
            let _ = sha256_file(p);
            t.elapsed().as_secs_f64() * 1000.0
        })
        .collect();
    floor.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let fp = |q: f64| floor[((floor.len() as f64 - 1.0) * q) as usize];
    // A single syscall (stat of a cached inode): the smallest unit of work on a file.
    let t = Instant::now();
    for _ in 0..100_000 {
        let _ = std::fs::symlink_metadata(&files[0]);
    }
    let stat_us = t.elapsed().as_secs_f64() * 1e6 / 100_000.0;
    println!(
        "PERF {{\"measure\":\"single_file_floor_ms\",\"p50\":{:.4},\"p95\":{:.4},\"one_stat_us\":{stat_us:.3}}}",
        fp(0.5),
        fp(0.95)
    );
    let pct = |q: f64| lat[((lat.len() as f64 - 1.0) * q) as usize];
    println!(
        "PERF {{\"measure\":\"single_file_latency_ms\",\"n\":{},\"p50\":{:.3},\"p95\":{:.3},\"p99\":{:.3},\"max\":{:.3}}}",
        lat.len(),
        pct(0.5),
        pct(0.95),
        pct(0.99),
        lat[lat.len() - 1]
    );
}
