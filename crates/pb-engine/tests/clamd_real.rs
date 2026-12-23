//! Un vrai `clamd` (base réduite à une signature) : détection par descripteur et par flux, et coût des
//! deux. Sans `clamd` installé, les tests ne vérifient rien et le disent.
//!
//! Mesure sur un dossier réel (Linux, `/proc/<pid>`) :
//! `PB_CLAMD_BENCH=/usr/lib cargo test --release -p pb-engine --test clamd_real -- --ignored --nocapture`

use pb_engine::clamd::{self, ClamdVerdict};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const MAX: u64 = 200 * 1024 * 1024;

struct Clamd {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Clamd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Clamd {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("clamd.sock")
    }

    fn start() -> Option<Self> {
        let bin = [
            "/opt/homebrew/sbin/clamd",
            "/usr/local/sbin/clamd",
            "/usr/sbin/clamd",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file());
        let Some(bin) = bin else {
            eprintln!("clamd n'est pas installé : rien n'est vérifié");
            return None;
        };
        // Court : un chemin de socket est limité à 104 octets sur macOS.
        let dir = tempfile::Builder::new()
            .prefix("pbc")
            .tempdir_in("/tmp")
            .unwrap();
        let d = dir.path();
        std::fs::create_dir(d.join("db")).unwrap();
        std::fs::create_dir(d.join("tmp")).unwrap();
        let hex: String = EICAR.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(d.join("db/t.ndb"), format!("Test.Eicar:0:*:{hex}\n")).unwrap();
        let conf = d.join("clamd.conf");
        std::fs::write(
            &conf,
            format!(
                "Foreground yes\nLocalSocket {d}/clamd.sock\nDatabaseDirectory {d}/db\n\
                 TemporaryDirectory {d}/tmp\nStreamMaxLength 200M\nMaxFileSize 200M\n\
                 MaxScanSize 400M\n",
                d = d.display()
            ),
        )
        .unwrap();
        let child = Command::new(bin)
            .arg(format!("--config-file={}", conf.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let c = Self { child, dir };
        let t = Instant::now();
        while !clamd::ping(&c.socket()) {
            assert!(t.elapsed() < Duration::from_secs(60), "clamd ne répond pas");
            std::thread::sleep(Duration::from_millis(100));
        }
        Some(c)
    }
}

#[test]
fn eicar_through_a_real_clamd() {
    let Some(c) = Clamd::start() else { return };
    let no = AtomicBool::new(false);
    let found = (ClamdVerdict::Found("Test.Eicar.UNOFFICIAL".into()), false);
    let f = c.dir.path().join("e.com");
    std::fs::write(&f, EICAR).unwrap();
    assert_eq!(clamd::scan_file(&c.socket(), &f, MAX, &no).unwrap(), found);
    let mut r: &[u8] = EICAR;
    assert_eq!(
        clamd::scan_reader(&c.socket(), &mut r, MAX, &no).unwrap(),
        found
    );
    // Au-delà de la limite : le début est analysé, pas ignoré.
    let mut long = EICAR.to_vec();
    long.resize(64 * 1024, b' ');
    std::fs::write(&f, &long).unwrap();
    let (v, cut) = clamd::scan_file(&c.socket(), &f, 4096, &no).unwrap();
    assert_eq!((v, cut), (found.0, true));
    std::fs::write(&f, b"rien").unwrap();
    assert_eq!(
        clamd::scan_file(&c.socket(), &f, MAX, &no).unwrap(),
        (ClamdVerdict::Clean, false)
    );
}

/// (octets passés à `write`, appels `write`, secondes CPU) de clamd depuis son démarrage.
#[cfg(target_os = "linux")]
fn usage(pid: u32) -> (u64, u64, f64) {
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
    let get = |k: &str| -> u64 {
        io.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let f: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
    let ticks: f64 = f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap();
    (get("wchar:"), get("syscw:"), ticks / 100.0)
}

#[cfg(target_os = "linux")]
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => files(&e.path(), out),
            Ok(t) if t.is_file() => out.push(e.path()),
            _ => {}
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "mesure, à lancer à la main avec PB_CLAMD_BENCH"]
fn cost_stream_vs_descriptor() {
    let Some(dir) = std::env::var_os("PB_CLAMD_BENCH") else {
        return;
    };
    let mut all = Vec::new();
    files(Path::new(&dir), &mut all);
    let size: u64 = all
        .iter()
        .filter_map(|p| p.metadata().ok())
        .map(|m| m.len())
        .sum();
    println!("{} fichiers, {} Mo", all.len(), size >> 20);
    let no = AtomicBool::new(false);
    // Un clamd neuf par mode : son cache de fichiers propres fausserait le second passage.
    for descriptor in [false, true] {
        let Some(c) = Clamd::start() else { return };
        let before = usage(c.child.id());
        let t = Instant::now();
        let mut errors = 0;
        for p in &all {
            let r = if descriptor {
                clamd::scan_file(&c.socket(), p, MAX, &no)
            } else {
                let mut f = std::fs::File::open(p).unwrap();
                clamd::scan_reader(&c.socket(), &mut f, MAX, &no)
            };
            errors += u32::from(r.is_err());
        }
        let after = usage(c.child.id());
        println!(
            "{:11} : {:6} Mo écrits, {:8} écritures, {:5.1} s CPU, {:5.1} s, {errors} erreurs",
            if descriptor { "descripteur" } else { "flux" },
            (after.0 - before.0) >> 20,
            after.1 - before.1,
            after.2 - before.2,
            t.elapsed().as_secs_f64(),
        );
    }
}
