//! The package's `preinstall` / `postinstall` scripts, run for real in a temporary directory.
//!
//! The scripts have no test hook (they run as root). A copy is rewritten here: installed paths move under
//! the temporary directory, and the few commands that act on the system (`launchctl`, `pgrep`…) are
//! replaced by small stand-ins. Everything else is the machine's own: on the macOS CI, `/bin/bash` 3.2 and
//! the real `ditto`. What launchd and Installer.app themselves do is not covered.

use sha2::Digest;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const PREINSTALL: &str = include_str!("../../../installer/scripts/preinstall");
const POSTINSTALL: &str = include_str!("../../../installer/scripts/postinstall");
const ROOT: &str = "Library/Application Support/Parabellum";
const DAEMON_PLIST: &str = "Library/LaunchDaemons/com.wldeus.parabellum.daemon.plist";
const AGENT_PLIST: &str = "Library/LaunchAgents/com.wldeus.parabellum.ui.plist";

/// launchd stand-in: one service, whose behaviour is the content of the installed `parabellumd`.
/// `@S@/run/loaded` = loaded plist, `@S@/run/pid` = current pid, `@S@/run/kind` = what is running.
const LAUNCHCTL: &str = r#"#!/bin/bash
run="@S@/run"; root="@S@/Library/Application Support/Parabellum"
start() {
    pid=$(($(cat "$run/pid" 2>/dev/null || echo 90000) + 1)); echo "$pid" >"$run/pid"
    kind="$(sed -n 's/^# kind: //p' "$root/bin/parabellumd" 2>/dev/null)"
    echo "$kind" >"$run/kind"; echo "$kind" >>"$run/starts"
    ls "$root/state" >"$run/state-at-start"
    if [ "$kind" = safemode ]; then : >"$root/state/safe-mode"; fi
}
case "$1 $2" in
    "print system/"*)
        [ -e "$run/loaded" ] || exit 113
        case "$(cat "$run/kind")" in
            dead) ;;
            crashloop) start; printf '\tpid = %s\n' "$(cat "$run/pid")" ;;
            *) printf '\tpid = %s\n' "$(cat "$run/pid")" ;;
        esac ;;
    "bootstrap system")
        [ ! -e "$run/loaded" ] && [ -f "$3" ] || exit 5
        cp "$3" "$run/loaded"; start ;;
    "bootout system/"*) [ -e "$run/loaded" ] || exit 3; rm -f "$run/loaded" "$run/kind" ;;
    "kickstart -k") [ -e "$run/loaded" ] || exit 3; start ;;
    "kickstart system/"*) [ -e "$run/loaded" ] || exit 3 ;;
    enable*) ;;
    *) exit 64 ;;
esac
"#;

/// The machine's `ditto` (`cp -a` on Linux), except that it fails on the item named in `@S@/run/unreadable`.
const DITTO: &str = r#"#!/bin/bash
[ "${1##*/state/rollback/}" = "$(cat "@S@/run/unreadable" 2>/dev/null)" ] && exit 1
[ -x /usr/bin/ditto ] && exec /usr/bin/ditto "$1" "$2"
exec cp -a "$1" "$2"
"#;

/// CLI stand-in, installed as `bin/parabellum`.
const CLI: &str = r#"#!/bin/bash
[ -e "@S@/run/loaded" ] || exit 2
case "$(cat "@S@/run/kind")" in
    good | crashloop | safemode) exit 0 ;;
    flaky) # every other answer is lost
        if [ -e "@S@/run/lost" ]; then rm "@S@/run/lost"; exit 0; fi
        : >"@S@/run/lost"; exit 2 ;;
    sleepy) # the Mac sleeps before the first answer, longer than the time allowed
        [ -e "@S@/run/slept" ] && exit 0
        : >"@S@/run/slept"; p="$(cat "@S@/run/script-pid")"
        ( kill -STOP "$p"; sleep 7; kill -CONT "$p" ) &
        exit 2 ;;
    frozen) exec sleep 30 ;;
    *) exit 2 ;;
esac
"#;

struct Mac {
    dir: tempfile::TempDir,
}

fn write(path: &Path, text: &str, mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Mac {
    fn new() -> Self {
        let mac = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(mac.at("run")).unwrap();
        std::fs::create_dir_all(mac.at("Applications")).unwrap();
        for (name, body) in [
            ("launchctl", LAUNCHCTL),
            ("pgrep", "#!/bin/bash\nexit 1\n"),
            // No console user: the app is not started. Nothing belongs to root: no CLI link.
            (
                "stat",
                "#!/bin/bash\n[ \"$2\" = %Su ] && echo root || echo 501\n",
            ),
            ("true", "#!/bin/bash\nexit 0\n"),
            ("ditto", DITTO),
        ] {
            mac.put(&format!("shims/{name}"), body, 0o755);
        }
        for (name, text) in [("preinstall", PREINSTALL), ("postinstall", POSTINSTALL)] {
            mac.put(name, &mac.rewrite(text), 0o755);
        }
        mac
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn root(&self, rel: &str) -> PathBuf {
        self.at(ROOT).join(rel)
    }

    fn put(&self, rel: &str, text: &str, mode: u32) {
        let text = text.replace("@S@", &self.dir.path().to_string_lossy());
        write(&self.at(rel), &text, mode);
    }

    fn rewrite(&self, script: &str) -> String {
        let s = self.dir.path().to_string_lossy();
        let mut out = script.to_string();
        for p in [
            "/Library/Application Support/Parabellum",
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/Library/Logs/Parabellum",
            "/Applications/Parabellum.app",
            "/usr/local",
        ] {
            assert!(!out.contains(&format!("{s}{p}")));
            out = out.replace(p, &format!("{s}{p}"));
        }
        let shims = [
            ("/bin/launchctl", "launchctl"),
            ("/usr/bin/pgrep", "pgrep"),
            ("/usr/bin/pkill", "true"),
            ("/usr/sbin/chown", "true"),
            ("/usr/bin/xattr", "true"),
            ("/usr/bin/stat", "stat"),
            ("/usr/bin/ditto", "ditto"),
        ];
        for (cmd, shim) in shims {
            out = out.replace(cmd, &format!("{s}/shims/{shim}"));
        }
        // Same logic, shorter waits.
        out.replace("HEALTH_TIMEOUT=60", "HEALTH_TIMEOUT=4")
            .replace("HEALTH_STABLE=10", "HEALTH_STABLE=2")
            .replace("HEALTH_STEP_MAX=8", "HEALTH_STEP_MAX=1")
            .replace("ticks >= 60", "ticks >= 10")
    }

    fn payload(&self, version: &str, kind: &str) {
        self.put(
            &format!("{ROOT}/bin/parabellumd"),
            &format!("#!/bin/bash\n# version: {version}\n# kind: {kind}\n"),
            0o755,
        );
        self.put(&format!("{ROOT}/bin/parabellum"), CLI, 0o755);
        self.put(
            &format!("{ROOT}/bin/restore-dns.sh"),
            "echo \"$@\" >\"@S@/run/dns-restored\"\n",
            0o755,
        );
        for f in [
            &format!("{ROOT}/signatures/builtin.yar"),
            "Applications/Parabellum.app/Contents/MacOS/Parabellum",
            DAEMON_PLIST,
            AGENT_PLIST,
        ] {
            self.put(f, &format!("{version}\n"), 0o644);
        }
        let sha = hex::encode(sha2::Sha256::digest(format!("{version}\n")));
        // Same layout as scripts/build-manifest.sh.
        self.put(
            &format!("{ROOT}/manifest.json"),
            &format!(
                r#"{{
  "format": 1,
  "version": "{version}",
  "built_at": 1,
  "files": [
    {{"path": "/Applications/Parabellum.app/Contents/MacOS/Parabellum", "sha256": "{sha}", "size": 6}}
  ]
}}
"#
            ),
            0o644,
        );
    }

    fn script(&self, name: &str) -> i32 {
        let out = Command::new("/bin/bash")
            .args(["-c", "echo $$ >\"$1\"; shift; exec /bin/bash \"$@\"", "-"])
            .arg(self.at("run/script-pid"))
            .arg(self.at(name))
            .args(["/tmp/x.pkg", "/", "/"])
            .output()
            .unwrap();
        println!(
            "{name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.status.code().unwrap()
    }

    /// Install a package; `new` lays the payload down between the two scripts.
    fn install(&self, new: impl FnOnce(&Self)) -> i32 {
        assert_eq!(self.script("preinstall"), 0);
        new(self);
        self.script("postinstall")
    }

    /// Everything the package lays down, with modes.
    fn installed(&self) -> Vec<(PathBuf, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![
            self.root("bin"),
            self.root("signatures"),
            self.root("manifest.json"),
            self.at("Applications"),
            self.at("Library/LaunchDaemons"),
            self.at("Library/LaunchAgents"),
        ];
        while let Some(p) = stack.pop() {
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                stack.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            } else {
                let data = std::fs::read(&p).unwrap();
                out.push((p, meta.permissions().mode() & 0o7777, data));
            }
        }
        out.sort();
        out
    }

    fn running(&self) -> String {
        if !self.at("run/loaded").exists() {
            return "stopped".into();
        }
        let kind = std::fs::read_to_string(self.at("run/kind")).unwrap();
        kind.trim().to_string()
    }

    fn state(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.root("state").join(name)).ok()
    }

    fn state_at_start(&self) -> String {
        std::fs::read_to_string(self.at("run/state-at-start")).unwrap()
    }

    /// A Mac with 1.0.0 installed, running, and some user data.
    fn with_1_0_0() -> Self {
        let mac = Self::new();
        assert_eq!(mac.install(|m| m.payload("1.0.0", "good")), 0);
        for (f, text) in USER_DATA {
            mac.put(&format!("{ROOT}/{f}"), text, 0o600);
        }
        mac
    }

    fn assert_user_data_untouched(&self) {
        for (f, text) in USER_DATA {
            assert_eq!(std::fs::read_to_string(self.root(f)).unwrap(), text, "{f}");
        }
    }

    fn assert_back_to(&self, before: &[(PathBuf, u32, Vec<u8>)], failed: &str) {
        assert_eq!(self.installed(), before);
        assert_eq!(self.running(), "good");
        // launchd runs the restored plist, not the one of the failed version.
        assert_eq!(
            std::fs::read(self.at("run/loaded")).unwrap(),
            std::fs::read(self.at(DAEMON_PLIST)).unwrap()
        );
        for f in ["update-rolled-back", "update-failed-version"] {
            let note = self.state(f).unwrap();
            let lines: Vec<&str> = note.lines().collect();
            assert_eq!(lines.len(), 2, "{note}");
            assert_eq!(lines[0], failed);
            assert!((pb_core::now_ts() - lines[1].parse::<i64>().unwrap()).abs() < 300);
        }
        let seen = self.state_at_start();
        assert!(seen.contains("update-rolled-back"), "{seen}");
        for f in ["safe-mode", "crash-streak", "self-update.marker"] {
            assert!(!seen.lines().any(|l| l == f), "{f}: {seen}");
        }
        for f in ["rollback", "rollback.partial", "rollback.work"] {
            assert!(!self.root("state").join(f).exists(), "{f}");
        }
        assert!(!self.at("run/dns-restored").exists());
        self.assert_user_data_untouched();
    }
}

const USER_DATA: [(&str, &str); 3] = [
    ("state/state.db", "alerts"),
    ("config.toml", "[dns]\n"),
    ("quarantine/1.pbq", "eicar"),
];

#[test]
fn good_update_replaces_the_version_and_drops_the_copy() {
    let mac = Mac::with_1_0_0();
    mac.put(
        &format!("{ROOT}/state/update-rolled-back"),
        "0.9.0\n1\n",
        0o600,
    );
    mac.put(
        &format!("{ROOT}/state/update-failed-version"),
        "0.9.0\n1\n",
        0o600,
    );
    // Left by the old version: must not count against the new one.
    mac.put(&format!("{ROOT}/state/safe-mode"), "1.0.0\n", 0o600);
    assert_eq!(
        mac.install(|m| {
            let copy = m.root("state/rollback");
            assert!(copy.join("bin/parabellumd").exists());
            let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            m.payload("1.1.0", "good");
        }),
        0
    );
    assert_eq!(mac.running(), "good");
    assert!(mac.state("rollback/manifest.json").is_none());
    assert!(mac.state("update-rolled-back").is_none());
    assert!(mac.state("update-failed-version").is_none());
    assert!(std::fs::read_to_string(mac.root("manifest.json"))
        .unwrap()
        .contains("1.1.0"));
    mac.assert_user_data_untouched();
}

fn rolled_back(kind: &str) {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    let rc = mac.install(|m| {
        m.payload("1.1.0", kind);
        // Files that only exist in the new version must go.
        m.put(&format!("{ROOT}/bin/extra"), "x", 0o755);
        m.put(
            "Applications/Parabellum.app/Contents/Frameworks/New",
            "x",
            0o644,
        );
    });
    assert_eq!(rc, 1, "the installation must be reported as failed");
    mac.assert_back_to(&before, "1.1.0");
}

#[test]
fn a_service_that_does_not_start_is_rolled_back() {
    rolled_back("dead");
}

#[test]
fn a_service_that_hangs_is_rolled_back() {
    rolled_back("frozen");
}

#[test]
fn a_service_that_answers_between_crashes_is_rolled_back() {
    rolled_back("crashloop");
}

#[test]
fn a_service_in_safe_mode_is_rolled_back() {
    rolled_back("safemode");
}

#[test]
fn a_self_update_that_does_not_work_is_rolled_back() {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    mac.put(
        &format!("{ROOT}/state/self-update.marker"),
        "1.1.0\n1\n",
        0o644,
    );
    let rc = mac.install(|m| {
        assert_eq!(m.running(), "good", "the daemon keeps running meanwhile");
        m.payload("1.1.0", "dead");
    });
    assert_eq!(rc, 1);
    mac.assert_back_to(&before, "1.1.0");
}

#[test]
fn an_incomplete_package_is_rolled_back() {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    let rc = mac.install(|m| {
        m.payload("1.1.0", "good");
        std::fs::remove_file(m.root("bin/parabellumd")).unwrap();
    });
    assert_eq!(rc, 1);
    mac.assert_back_to(&before, "1.1.0");
}

#[test]
fn a_broken_first_installation_has_nothing_to_restore() {
    let mac = Mac::new();
    assert_eq!(mac.install(|m| m.payload("1.0.0", "dead")), 1);
    assert!(mac.state("update-rolled-back").is_none());
    assert!(mac.at("run/dns-restored").exists());
}

/// An installation cut short leaves a broken version and the copy of the one before: the next one must not
/// replace that copy with the broken version.
#[test]
fn an_unconfirmed_installation_keeps_the_older_copy() {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    assert_eq!(mac.script("preinstall"), 0);
    mac.payload("1.1.0", "dead");
    // postinstall never ran.
    assert_eq!(mac.install(|m| m.payload("1.2.0", "dead")), 1);
    mac.assert_back_to(&before, "1.2.0");
}

/// `/Applications` is writable by administrators: a link planted there is replaced, never followed.
#[test]
fn a_link_planted_in_applications_is_not_followed() {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    let victim = mac.at("victim");
    write(&victim.join("keep"), "keep", 0o644);
    let rc = mac.install(|m| {
        m.payload("1.1.0", "dead");
        let app = m.at("Applications/Parabellum.app");
        std::fs::remove_dir_all(&app).unwrap();
        std::os::unix::fs::symlink(&victim, &app).unwrap();
    });
    assert_eq!(rc, 1);
    mac.assert_back_to(&before, "1.1.0");
    assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 1);
}

#[test]
fn a_lost_answer_is_not_a_failure() {
    let mac = Mac::with_1_0_0();
    assert_eq!(mac.install(|m| m.payload("1.1.0", "flaky")), 0);
    assert_eq!(mac.running(), "flaky");
}

#[test]
fn a_mac_that_sleeps_during_the_check_is_not_a_failure() {
    let mac = Mac::with_1_0_0();
    assert_eq!(mac.install(|m| m.payload("1.1.0", "sleepy")), 0);
    assert_eq!(mac.running(), "sleepy");
}

const APP_BINARY: &str = "Applications/Parabellum.app/Contents/MacOS/Parabellum";

/// What an administrator's program put in `/Applications` before the update is not brought back by root.
#[test]
fn an_app_that_is_not_ours_is_not_restored() {
    let tamper: [fn(&Mac); 4] = [
        |m| m.put(APP_BINARY, "evil", 0o755),
        |m| m.put("Applications/Parabellum.app/Contents/evil", "x", 0o755),
        |m| {
            let inside = m.at("Applications/Parabellum.app/Contents/link");
            std::os::unix::fs::symlink(m.root("state"), inside).unwrap();
        },
        |m| {
            let app = m.at("Applications/Parabellum.app");
            std::fs::rename(&app, m.at("elsewhere")).unwrap();
            std::os::unix::fs::symlink(m.at("elsewhere"), &app).unwrap();
        },
    ];
    std::thread::scope(|s| {
        for t in tamper {
            s.spawn(move || {
                let mac = Mac::with_1_0_0();
                t(&mac);
                let rc = mac.install(|m| {
                    assert!(!m.root("state/rollback/Parabellum.app").exists());
                    // The installer replaces the bundle as a whole.
                    let app = m.at("Applications/Parabellum.app");
                    if app.is_symlink() {
                        std::fs::remove_file(&app).unwrap();
                    } else {
                        std::fs::remove_dir_all(&app).unwrap();
                    }
                    m.payload("1.1.0", "dead");
                });
                assert_eq!(rc, 1);
                // The service went back, the app is the package's.
                assert_eq!(mac.running(), "good");
                let app = std::fs::read_to_string(mac.at(APP_BINARY)).unwrap();
                assert_eq!(app, "1.1.0\n");
                assert!(std::fs::read_to_string(mac.root("manifest.json"))
                    .unwrap()
                    .contains("1.0.0"));
            });
        }
    });
}

/// After an incomplete restoration the installed files are a mix: the good copy outlives the next
/// preinstall even though the service answers by then, and still serves.
#[test]
fn an_incomplete_restoration_keeps_the_copy() {
    let mac = Mac::with_1_0_0();
    let before = mac.installed();
    mac.put("run/unreadable", "bin", 0o644);
    assert_eq!(mac.install(|m| m.payload("1.1.0", "dead")), 1);
    assert_eq!(mac.running(), "dead", "bin/ could not be restored");
    assert!(mac.at("run/dns-restored").exists());

    std::fs::remove_file(mac.at("run/unreadable")).unwrap();
    std::fs::remove_file(mac.at("run/dns-restored")).unwrap();
    mac.put("run/kind", "good\n", 0o644);
    assert_eq!(mac.install(|m| m.payload("1.2.0", "dead")), 1);
    mac.assert_back_to(&before, "1.2.0");
}

/// Same contents but writable by everyone: restored with the modes of an installation.
#[test]
fn the_restored_app_gets_the_modes_of_an_installation() {
    let mac = Mac::with_1_0_0();
    let mode = |m: u32| std::fs::Permissions::from_mode(m);
    std::fs::set_permissions(mac.at(APP_BINARY), mode(0o6777)).unwrap();
    let rc = mac.install(|m| {
        m.payload("1.1.0", "dead");
    });
    assert_eq!(rc, 1);
    let meta = std::fs::metadata(mac.at(APP_BINARY)).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
    assert_eq!(std::fs::read(mac.at(APP_BINARY)).unwrap(), b"1.0.0\n");
}
