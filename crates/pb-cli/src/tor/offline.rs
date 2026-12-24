//! `sudo parabellum tor off` when the daemon does not answer: the way back to the Internet. The daemon puts the pf
//! rules back at every start as long as its record exists, so it is stopped first, then the record goes with the
//! rules, then the configuration, and only then does it start again.

use crate::commands::{CliError, Output};
use pb_core::config::Config;
use pb_core::paths::{Paths, DEFAULT_ROOT, LAUNCH_DAEMON_PLIST};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LAUNCHCTL: &str = "/bin/launchctl";
const PGREP: &str = "/usr/bin/pgrep";
const PKILL: &str = "/usr/bin/pkill";
const SERVICE: &str = "system/com.wldeus.parabellum.daemon";
/// Time given to one command.
const COMMAND: Duration = Duration::from_secs(30);
/// Time given to the daemon to stop, before and after SIGKILL.
const STOP: Duration = Duration::from_secs(20);
const KILLED: Duration = Duration::from_secs(5);
const RELAUNCH_TRIES: u32 = 5;

/// What acts on the system.
pub trait Machine {
    /// Stop the service and wait for the process to be gone.
    fn stop(&self) -> Result<(), String>;
    /// Remove the pf rules and their record.
    fn release(&self) -> Result<(), String>;
    fn relaunch(&self) -> Result<(), String>;
}

pub struct Mac;

/// Run a system tool; true when it succeeded in time.
fn run(program: &str, args: &[&str]) -> bool {
    exit_code(program, args) == Some(0)
}

/// `None`: not started, killed, or too slow.
fn exit_code(program: &str, args: &[&str]) -> Option<i32> {
    let child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return None };
    let deadline = Instant::now() + COMMAND;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Command line of the installed daemon, for `pgrep -f`.
fn daemon_pattern() -> String {
    format!("^{DEFAULT_ROOT}/bin/parabellumd( |$)")
}

/// Is every daemon gone within `max`?
fn gone_within(max: Duration) -> bool {
    let deadline = Instant::now() + max;
    // 1: no such process. Any other failure of `pgrep` proves nothing.
    while exit_code(PGREP, &["-f", &daemon_pattern()]) != Some(1) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    true
}

impl Machine for Mac {
    fn stop(&self) -> Result<(), String> {
        // Fails when the service is not loaded: what counts is that no process is left.
        run(LAUNCHCTL, &["bootout", SERVICE]);
        run(PKILL, &["-TERM", "-f", &daemon_pattern()]);
        if gone_within(STOP) {
            return Ok(());
        }
        run(PKILL, &["-KILL", "-f", &daemon_pattern()]);
        if gone_within(KILLED) {
            return Ok(());
        }
        Err("le service ne s'arrête pas : redémarrez le Mac, puis relancez cette commande".into())
    }

    fn release(&self) -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(pb_vpn::release_tor_guard(&Paths::system()))
            .map_err(|e| e.to_string())
    }

    fn relaunch(&self) -> Result<(), String> {
        for _ in 0..RELAUNCH_TRIES {
            // Refused for a moment after `bootout`, or when launchd already has it.
            if !run(LAUNCHCTL, &["bootstrap", "system", LAUNCH_DAEMON_PLIST]) {
                run(LAUNCHCTL, &["kickstart", SERVICE]);
            }
            std::thread::sleep(Duration::from_secs(1));
            if run(PGREP, &["-f", &daemon_pattern()]) {
                return Ok(());
            }
        }
        Err(format!(
            "le service ne redémarre pas : redémarrez le Mac. Si les sites ne s'ouvrent pas d'ici là : \
             sudo \"{DEFAULT_ROOT}/bin/restore-dns.sh\""
        ))
    }
}

/// `tor.enabled = false` in one file. An absent or unreadable one is left alone: false.
fn turn_off_in(file: &Path) -> std::io::Result<bool> {
    let Ok(text) = std::fs::read_to_string(file) else {
        return Ok(false);
    };
    let Ok(mut cfg) = Config::from_toml(&text) else {
        return Ok(false);
    };
    if cfg.tor.enabled {
        cfg.tor.enabled = false;
        let text = cfg.to_toml().map_err(std::io::Error::other)?;
        // 0600: it may hold secrets.
        pb_vpn::fsutil::write_private(file, text.as_bytes())?;
    }
    Ok(true)
}

/// The configuration and the copy the daemon falls back to.
fn turn_off_config(paths: &Paths) -> std::io::Result<bool> {
    let file = paths.config_file();
    let mut copy = file.clone().into_os_string();
    copy.push(".bak");
    let copied = turn_off_in(Path::new(&copy));
    let read = turn_off_in(&file)?;
    copied?;
    Ok(read)
}

/// Turn the mode off without the daemon. Every step is said on `err`; an error is what is left to do. A closed
/// terminal must not leave the Mac without its daemon: what cannot be printed is not.
pub fn turn_off(io: &mut Output<'_>, machine: &dyn Machine, paths: &Paths) -> Result<(), CliError> {
    let mut say = |text: &str| {
        let _ = writeln!(io.err, "{text}");
    };
    say("Le service Parabellum ne répond pas : désactivation du mode Tor sans lui.");
    say("1/4 Arrêt du service…");
    let opened = machine.stop().and_then(|()| {
        say("2/4 Retrait du coupe-circuit…");
        machine.release()
    });
    if let Err(e) = opened {
        // Nothing has changed: better a daemon than none.
        let again = machine.relaunch().err();
        let again = again.map(|e| format!("\nDe plus, {e}")).unwrap_or_default();
        return Err(CliError::Usage(format!(
            "le mode Tor n'est pas désactivé : {e}{again}"
        )));
    }
    say("    Internet est rendu ; les apps choisies se connectent de nouveau en direct.");
    say("3/4 Mise à jour de la configuration…");
    let mut left = Vec::new();
    match turn_off_config(paths) {
        Ok(true) => {}
        Ok(false) => say("    Configuration absente ou illisible : laissée telle quelle."),
        Err(e) => left.push(format!(
            "la configuration n'a pas pu être modifiée ({e}) : le mode Tor se réactivera au démarrage du service"
        )),
    }
    say("4/4 Redémarrage du service…");
    if let Err(e) = machine.relaunch() {
        left.push(e);
    }
    if left.is_empty() {
        return Ok(());
    }
    Err(CliError::Usage(format!(
        "Internet est rendu, mais {}",
        left.join("\nDe plus, ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    struct Fake {
        steps: RefCell<Vec<&'static str>>,
        fails: &'static str,
    }

    impl Fake {
        fn step(&self, name: &'static str) -> Result<(), String> {
            self.steps.borrow_mut().push(name);
            if self.fails == name {
                return Err(format!("{name} refusé"));
            }
            Ok(())
        }
    }

    impl Machine for Fake {
        fn stop(&self) -> Result<(), String> {
            self.step("stop")
        }
        fn release(&self) -> Result<(), String> {
            self.step("release")
        }
        fn relaunch(&self) -> Result<(), String> {
            self.step("relaunch")
        }
    }

    const ON: &str =
        "[dns]\nenabled = true\n[tor]\nenabled = true\napps = [\"/Applications/A.app\"]\n";

    /// Result, steps, what was printed.
    fn off(
        paths: &Paths,
        fails: &'static str,
    ) -> (Result<(), CliError>, Vec<&'static str>, String) {
        let fake = Fake {
            fails,
            ..Default::default()
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Output {
            out: &mut out,
            err: &mut err,
            progress: false,
            is_root: true,
        };
        let r = turn_off(&mut io, &fake, paths);
        (r, fake.steps.into_inner(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn stops_releases_and_starts_again() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        let file = paths.config_file();
        let copy = d.path().join("config.toml.bak");
        std::fs::write(&file, ON).unwrap();
        std::fs::write(&copy, ON).unwrap();
        let (r, steps, said) = off(&paths, "");
        r.unwrap();
        assert_eq!(steps, ["stop", "release", "relaunch"]);
        assert!(
            said.contains("1/4") && said.contains("4/4") && said.contains("Internet est rendu")
        );
        for f in [&file, &copy] {
            let cfg = Config::load(f).unwrap();
            assert!(!cfg.tor.enabled && cfg.dns.enabled && cfg.tor.apps.len() == 1);
            let mode = std::fs::metadata(f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn an_unusable_configuration_is_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        let (r, _, said) = off(&paths, "");
        r.unwrap();
        assert!(said.contains("absente ou illisible") && !paths.config_file().exists());
        std::fs::write(paths.config_file(), "[[[").unwrap();
        off(&paths, "").0.unwrap();
        assert_eq!(std::fs::read_to_string(paths.config_file()).unwrap(), "[[[");
    }

    #[test]
    fn a_failed_step_is_said_and_the_service_comes_back() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        std::fs::write(paths.config_file(), ON).unwrap();
        for (fails, expected) in [
            ("stop", vec!["stop", "relaunch"]),
            ("release", vec!["stop", "release", "relaunch"]),
        ] {
            let (r, steps, said) = off(&paths, fails);
            let e = r.unwrap_err().to_string();
            assert!(
                e.contains("n'est pas désactivé") && e.contains(fails),
                "{e}"
            );
            assert_eq!(steps, expected);
            assert!(!said.contains("Internet est rendu"));
            assert!(Config::load(&paths.config_file()).unwrap().tor.enabled);
        }
        let e = off(&paths, "relaunch").0.unwrap_err().to_string();
        assert!(e.starts_with("Internet est rendu, mais"), "{e}");
    }
    #[test]
    fn a_closed_terminal_does_not_stop_it_halfway() {
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        std::fs::write(paths.config_file(), ON).unwrap();
        let fake = Fake::default();
        let (mut out, mut err) = (Vec::new(), Closed);
        let mut io = Output {
            out: &mut out,
            err: &mut err,
            progress: false,
            is_root: true,
        };
        turn_off(&mut io, &fake, &paths).unwrap();
        assert_eq!(fake.steps.into_inner(), ["stop", "release", "relaunch"]);
        assert!(!Config::load(&paths.config_file()).unwrap().tor.enabled);
    }
}
