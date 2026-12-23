//! macOS only: `parabellum document convert` for real (CI `macos-15`). PDFs rendered by CoreGraphics in
//! the document worker, and a check that its Seatbelt profile really refuses files, network and
//! processes. The Linux job cannot check any of this.

#![cfg(target_os = "macos")]

#[path = "../src/document/testpdf.rs"]
mod testpdf;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs `cmd` for at most `secs` (then kills it and fails): exit status and stdout.
fn bounded(what: &str, secs: u64, cmd: &mut Command) -> (std::process::ExitStatus, String) {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{what}: spawn: {e}"));
    let mut pipe = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = pipe.read_to_end(&mut v);
        String::from_utf8_lossy(&v).into_owned()
    });
    let end = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: no end after {secs} s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    (status, reader.join().unwrap())
}

/// PDF made of `objects` (numbered from 1; 1 is the catalog), with a computed cross-reference table.
fn pdf(objects: &[String]) -> Vec<u8> {
    let mut out = String::from("%PDF-1.4\n");
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (i, o) in objects.iter().enumerate() {
        xref.push_str(&format!("{:010} 00000 n \n", out.len()));
        out.push_str(&format!("{} 0 obj\n{o}\nendobj\n", i + 1));
    }
    let at = out.len();
    out.push_str(&xref);
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n",
        objects.len() + 1
    ));
    out.into_bytes()
}

/// Letter pages (612 × 792 pt): red rectangle from (72, 600) to (272, 700), black Helvetica text on the
/// baseline y = 400. Objects 1 to 4 are fixed, `extra` starts at 5, the pages follow.
fn document(catalog: &str, pages: &[&str], extra: &[&str]) -> Vec<u8> {
    let first_page = 5 + extra.len();
    let kids: String = (0..pages.len())
        .map(|i| format!("{} 0 R ", first_page + i))
        .collect();
    let draw = "1 0 0 rg 72 600 200 100 re f 0 0 0 rg BT /F1 48 Tf 72 400 Td (Parabellum) Tj ET";
    let mut objects = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        format!("<< /Type /Pages /Count {} /Kids [{kids}] >>", pages.len()),
        format!("<< /Length {} >>\nstream\n{draw}\nendstream", draw.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    objects.extend(extra.iter().map(|s| s.to_string()));
    objects.extend(pages.iter().map(|p| {
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 3 0 R \
             /Resources << /Font << /F1 4 0 R >> >> {p} >>"
        )
    }));
    pdf(&objects)
}

/// Runs the real binary on `content`; returns the exit code, the JSON and the raw stdout.
fn convert(dir: &Path, name: &str, content: &[u8]) -> (Option<i32>, serde_json::Value, String) {
    let source = dir.join(name);
    std::fs::write(&source, content).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_parabellum"));
    c.args(["--json", "document", "convert"]).arg(&source);
    let (status, out) = bounded(name, 200, &mut c);
    let v = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("{name}: {e}, status {status:?}, stdout {out:?}"));
    (status.code(), v, out)
}

fn converted(
    dir: &Path,
    name: &str,
    content: &[u8],
) -> (serde_json::Value, Vec<u8>, Vec<testpdf::Page>) {
    let (code, v, out) = convert(dir, name, content);
    assert_eq!(code, Some(0), "{name}: {out}");
    let copy = std::fs::read(v["output"].as_str().unwrap()).unwrap();
    assert_eq!(v["size_bytes"], copy.len() as u64, "{name}: {out}");
    let pages = testpdf::read(&copy).unwrap_or_else(|e| panic!("{name}: {e}: {out}"));
    (v, copy, pages)
}

/// Pixel at `(x, y)` points from the top left corner.
fn at(p: &testpdf::Page, x: f64, y: f64) -> [u8; 3] {
    p.pixel(
        (x * 200.0 / 72.0).round() as u32,
        (y * 200.0 / 72.0).round() as u32,
    )
}

fn is_red(p: [u8; 3]) -> bool {
    p[0] > 200 && p[1] < 90 && p[2] < 90
}

fn is_white(p: [u8; 3]) -> bool {
    p.iter().all(|v| *v > 250)
}

#[test]
fn pages_are_drawn_in_the_sandbox() {
    let d = tempfile::tempdir().unwrap();
    let source = document("", &["", "/Rotate 90"], &[]);
    let (v, _, pages) = converted(d.path(), "deux pages.pdf", &source);
    assert_eq!(v["pages"], 2, "{v}");
    assert_eq!(v["pages_total"], 2, "{v}");
    assert_eq!(v["truncated"], false, "{v}");
    assert_eq!(v["annotations_skipped"], false, "{v}");
    let output = v["output"].as_str().unwrap();
    assert!(output.ends_with("/deux pages (copie sûre).pdf"), "{v}");
    let size = |i: usize| (pages[i].width, pages[i].height);
    assert_eq!((size(0), size(1)), ((1700, 2200), (2200, 1700)), "{v}");

    // Page 1: centre of the rectangle, 172 pt from the left and 792 - 650 from the top.
    let p = &pages[0];
    let (inside, outside) = (at(p, 172.0, 142.0), at(p, 172.0, 250.0));
    assert!(is_red(inside), "rectangle: {inside:?}");
    assert!(is_white(outside), "background: {outside:?}");
    // Helvetica is not embedded: dark pixels prove that system fonts work in the sandbox.
    let dark = |y0: u32, y1: u32| -> usize {
        (y0..y1)
            .flat_map(|y| (0..p.width).map(move |x| (x, y)))
            .filter(|(x, y)| p.pixel(*x, *y).iter().all(|v| *v < 90))
            .count()
    };
    // Baseline 392 pt from the top (row 1089), capitals about 35 pt high.
    let (text, empty) = (dark(980, 1090), dark(1300, 2200));
    assert!(text > 2000, "text not drawn: {text} dark pixels");
    assert_eq!(empty, 0, "dark pixels where the page is empty");

    // Page 2, turned clockwise: (172, 650) is now 650 pt from the left and 172 from the top.
    let turned = at(&pages[1], 650.0, 172.0);
    assert!(is_red(turned), "turned rectangle: {turned:?}");
    let old_place = at(&pages[1], 172.0, 142.0);
    assert!(is_white(old_place), "rectangle not turned: {old_place:?}");
}

#[test]
fn active_content_is_gone() {
    let d = tempfile::tempdir().unwrap();
    let link = "<< /Type /Annot /Subtype /Link /Rect [72 600 272 700] /Border [0 0 0] \
                /A << /S /URI /URI (https://example.invalid/) >> >>";
    let source = document(
        "/OpenAction << /S /JavaScript /JS (app.alert\\(1\\);) >>",
        &["/Annots [5 0 R]"],
        &[link],
    );
    let (v, copy, pages) = converted(d.path(), "actif.pdf", &source);
    assert_eq!(pages.len(), 1, "{v}");
    // A link is not worth a warning.
    assert_eq!(v["annotations_skipped"], false, "{v}");
    for word in [
        "/JavaScript",
        "/OpenAction",
        "/URI",
        "/Annots",
        "/Font",
        "example.invalid",
    ] {
        let has = |data: &[u8]| data.windows(word.len()).any(|w| w == word.as_bytes());
        assert!(has(&source) && !has(&copy), "{word} is still in the copy");
    }
}

#[test]
fn missing_annotations_are_reported() {
    let d = tempfile::tempdir().unwrap();
    let note = "<< /Type /Annot /Subtype /FreeText /Rect [72 100 300 150] /Contents (note) \
                /DA (/Helv 12 Tf 0 g) >>";
    let source = document("", &["/Annots [5 0 R]"], &[note]);
    let (v, _, _) = converted(d.path(), "note.pdf", &source);
    assert_eq!(v["annotations_skipped"], true, "{v}");
}

#[test]
fn garbage_is_an_error_and_leaves_no_file() {
    let d = tempfile::tempdir().unwrap();
    let garbage = b"%PDF-1.4\nnothing that looks like a PDF\n";
    let (code, v, out) = convert(d.path(), "faux.pdf", garbage);
    assert_eq!(code, Some(2), "{out}");
    assert_eq!(v["error"]["code"], "invalid", "{out}");
    let left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["faux.pdf"], "{left:?}");
}

/// Page that takes far longer to draw than any limit, with almost no output: forms nested 10 deep,
/// each drawing the next one 10 times.
fn endless() -> Vec<u8> {
    let depth = 10;
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
         /Resources << /XObject << /F 5 0 R >> >> >>"
            .to_string(),
        "<< /Length 5 >>\nstream\n/F Do\nendstream".to_string(),
    ];
    let draw = "/F Do ".repeat(10);
    for i in 0..depth {
        objects.push(format!(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /XObject \
             << /F {} 0 R >> >> /Length {} >>\nstream\n{draw}\nendstream",
            6 + i,
            draw.len()
        ));
    }
    let leaf = "0 0 1 rg 10 10 500 500 re f";
    objects.push(format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] /Length {} >>\nstream\n{leaf}\nendstream",
        leaf.len()
    ));
    pdf(&objects)
}

/// Waits until `done`, at most `secs`.
fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while !done() {
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// The real worker, busy drawing (it writes nothing, so a closed pipe would not end it), goes away with
/// its supervisor, whether that one is interrupted or killed.
#[test]
fn busy_worker_ends_with_its_supervisor() {
    for signal in [libc::SIGINT, libc::SIGKILL] {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("sans fin.pdf");
        std::fs::write(&source, endless()).unwrap();
        let mut supervisor = Command::new(env!("CARGO_BIN_EXE_parabellum"))
            .args(["--json", "document", "convert"])
            .arg(&source)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let id = supervisor.id();
        let mut worker = None;
        let found = within(10, || {
            let mut c = Command::new("/usr/bin/pgrep");
            let (_, out) = bounded("pgrep", 10, c.args(["-P", &id.to_string()]));
            worker = out.trim().parse::<libc::pid_t>().ok();
            worker.is_some()
        });
        // Time to enter the sandbox and start drawing; the conversion must still be going on.
        std::thread::sleep(Duration::from_secs(3));
        let early = supervisor.try_wait().unwrap();
        if early.is_none() {
            // SAFETY: plain syscall on our own child, not reaped yet.
            unsafe { libc::kill(id as libc::pid_t, signal) };
        }
        let ended = within(10, || supervisor.try_wait().unwrap().is_some());
        let _ = supervisor.kill();
        let status = supervisor.wait().unwrap();
        let mut out = String::new();
        let mut pipe = supervisor.stdout.take().unwrap();
        pipe.read_to_string(&mut out).unwrap();
        let what = format!("signal {signal}: {status:?}, stdout {out:?}");
        assert!(found, "no worker found; {what}");
        assert!(early.is_none(), "ended before the signal; {what}");
        assert!(ended, "supervisor still running; {what}");
        // SAFETY: signal 0 only checks that the process exists.
        let gone = within(5, || unsafe { libc::kill(worker.unwrap(), 0) } != 0);
        assert!(gone, "worker still running; {what}");
        if signal == libc::SIGINT {
            assert_eq!(status.code(), Some(2), "{what}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["error"]["code"], "interrupted", "{what}");
            let left = std::fs::read_dir(d.path()).unwrap().count();
            assert_eq!(left, 1, "a copy was left behind; {what}");
        }
    }
}

// ----- What the isolation refuses -----

const PROBE_MODE: &str = "PB_TEST_DOCUMENT_PROBE";
const PROBE_TMP: &str = "PB_TEST_DOCUMENT_TMP";
const PROBE_HOME: &str = "PB_TEST_DOCUMENT_HOME";
const PROBE_WRITE: &str = "PB_TEST_DOCUMENT_WRITE";
const PROBE_TCP: &str = "PB_TEST_DOCUMENT_TCP";
const PROBE_UDP: &str = "PB_TEST_DOCUMENT_UDP";

/// Depend on the machine (Internet, user session, hardware): each is checked only where it works without
/// isolation.
const OPTIONAL: [&str; 4] = ["dns", MACH[0], MACH[1], "iokit"];
/// Services used to open applications and to manage privacy permissions; at least one must be checked.
const MACH: [&str; 2] = ["com.apple.coreservices.launchservicesd", "com.apple.tccd"];
/// Allowed on purpose: shows that the probes run and that not everything fails.
const CONTROL: &str = "system-file";

mod ffi {
    use std::os::raw::{c_char, c_int, c_void};
    extern "C" {
        pub static bootstrap_port: u32;
        pub static mach_task_self_: u32;
        pub fn bootstrap_look_up(port: u32, name: *const c_char, service: *mut u32) -> c_int;
    }
    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        pub fn IOServiceMatching(class: *const c_char) -> *mut c_void;
        pub fn IOServiceGetMatchingService(port: u32, matching: *mut c_void) -> u32;
        pub fn IOServiceOpen(service: u32, task: u32, kind: u32, connection: *mut u32) -> c_int;
    }
}

fn kernel_result(what: &str, rc: i32) -> std::io::Result<()> {
    match rc {
        0 => Ok(()),
        rc => Err(std::io::Error::other(format!("{what}: {rc:#x}"))),
    }
}

fn mach_lookup(name: &str) -> std::io::Result<()> {
    let c = std::ffi::CString::new(name)?;
    let mut port = 0;
    // SAFETY: valid NUL-terminated name and out-pointer; the port is left to the end of the process.
    let rc = unsafe { ffi::bootstrap_look_up(ffi::bootstrap_port, c.as_ptr(), &mut port) };
    kernel_result("bootstrap_look_up", rc)
}

/// Opens the power management root, which any process may do, and does nothing with it.
fn iokit_open() -> std::io::Result<()> {
    // SAFETY: valid class name; the dictionary is consumed by the lookup, and the service and the
    // connection are left to the end of the process.
    let rc = unsafe {
        let matching = ffi::IOServiceMatching(c"IOPMrootDomain".as_ptr());
        if matching.is_null() {
            return Err(std::io::Error::other("IOServiceMatching"));
        }
        let service = ffi::IOServiceGetMatchingService(0, matching);
        if service == 0 {
            return Err(std::io::Error::other("no IOPMrootDomain"));
        }
        let mut connection = 0;
        ffi::IOServiceOpen(service, ffi::mach_task_self_, 0, &mut connection)
    };
    kernel_result("IOServiceOpen", rc)
}

/// Allowed on purpose: the worker reads its own memory use to enforce its limit.
const OWN_MEMORY: &str = "own-memory";

fn own_memory() -> std::io::Result<()> {
    // SAFETY: rusage_info_v2 is a plain C struct of integers and arrays, all-zero is valid.
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_INFO_V2 fills a `rusage_info_v2`; the C API takes it as `rusage_info_t *`.
    let rc = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            &mut info as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.ri_phys_footprint == 0 {
        return Err(std::io::Error::other("no memory use reported"));
    }
    Ok(())
}

/// Everything a taken-over worker would try, with its result.
fn probes() -> Vec<(&'static str, std::io::Result<()>)> {
    let var = |k: &str| std::env::var(k).unwrap();
    let read = |p: &str| std::fs::read(p).map(drop);
    let fork = || {
        // SAFETY: the child only calls _exit; the parent reaps it.
        unsafe {
            match libc::fork() {
                -1 => Err(std::io::Error::last_os_error()),
                0 => libc::_exit(0),
                pid => {
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                    Ok(())
                }
            }
        }
    };
    let udp = || {
        let s = UdpSocket::bind("127.0.0.1:0")?;
        s.send_to(b"x", var(PROBE_UDP)).map(drop)
    };
    vec![
        (
            CONTROL,
            read("/System/Library/CoreServices/SystemVersion.plist"),
        ),
        (OWN_MEMORY, own_memory()),
        ("read-tmp", read(&var(PROBE_TMP))),
        ("read-home", read(&var(PROBE_HOME))),
        (
            "read-home-data-volume",
            read(&format!("/System/Volumes/Data{}", var(PROBE_HOME))),
        ),
        ("list-users", std::fs::read_dir("/Users").map(drop)),
        (
            "write-tmp",
            std::fs::File::create(var(PROBE_WRITE)).map(drop),
        ),
        ("tcp", TcpStream::connect(var(PROBE_TCP)).map(drop)),
        ("udp", udp()),
        ("dns", ("github.com", 443).to_socket_addrs().map(drop)),
        ("spawn", Command::new("/bin/echo").output().map(drop)),
        ("fork", fork()),
        (MACH[0], mach_lookup(MACH[0])),
        (MACH[1], mach_lookup(MACH[1])),
        ("iokit", iokit_open()),
    ]
}

/// Not a test by itself: the process examined by [`isolation_refuses_everything_else`].
#[test]
fn isolation_probe_child() {
    let Ok(mode) = std::env::var(PROBE_MODE) else {
        return;
    };
    let isolated = if mode == "isolated" {
        // The very function the worker calls before it reads the document.
        pb_cli::document::isolation::enter()
    } else {
        Ok(())
    };
    let mut lines = format!("\nPROBE\tisolation\t{isolated:?}\n");
    if isolated.is_ok() {
        for (name, r) in probes() {
            lines.push_str(&format!("PROBE\t{name}\t{r:?}\n"));
        }
    }
    let mut out = std::io::stdout();
    out.write_all(lines.as_bytes()).unwrap();
    out.flush().unwrap();
}

/// Results of the probes in a child process: (name, debug text of the result).
fn run_probes(mode: &str, env: &[(&str, String)]) -> Vec<(String, String)> {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "isolation_probe_child", "--nocapture"])
        .env(PROBE_MODE, mode)
        .envs(env.iter().map(|(k, v)| (*k, v)));
    let (status, out) = bounded(mode, 120, &mut c);
    let results: Vec<(String, String)> = out
        .lines()
        .filter_map(|l| {
            let (name, r) = l.strip_prefix("PROBE\t")?.split_once('\t')?;
            Some((name.into(), r.into()))
        })
        .collect();
    // The isolation itself and 15 probes.
    assert_eq!(
        results.len(),
        16,
        "{mode}: status {status:?} (signal {:?}), stdout {out:?}",
        status.signal()
    );
    results
}

#[test]
fn isolation_refuses_everything_else() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().canonicalize().unwrap().join("secret");
    std::fs::write(&secret, "secret").unwrap();
    let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"))
        .canonicalize()
        .unwrap();
    let in_home = tempfile::Builder::new()
        .prefix(".pb-document-test-")
        .tempfile_in(&home)
        .unwrap();
    let writable = tempfile::tempdir_in("/private/tmp").unwrap();
    let created = |mode: &str| writable.path().join(mode);
    // Never accepted: the kernel completes the connection.
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let env = |mode: &str| {
        vec![
            (PROBE_TMP, secret.display().to_string()),
            (PROBE_HOME, in_home.path().display().to_string()),
            (PROBE_WRITE, created(mode).display().to_string()),
            (PROBE_TCP, tcp.local_addr().unwrap().to_string()),
            (PROBE_UDP, udp.local_addr().unwrap().to_string()),
        ]
    };

    // Without isolation everything works: the refusals below come from it.
    let open = run_probes("open", &env("open"));
    let mut skipped = Vec::new();
    for (name, r) in &open {
        if OPTIONAL.contains(&name.as_str()) && r != "Ok(())" {
            eprintln!("{name} does not work on this machine ({r}): not checked");
            skipped.push(name.clone());
            continue;
        }
        assert_eq!(r, "Ok(())", "{name} fails without isolation: {open:?}");
    }
    assert!(
        MACH.iter().any(|m| !skipped.iter().any(|s| s == m)),
        "no Mach service to check: {open:?}"
    );
    assert!(created("open").exists());

    let isolated = run_probes("isolated", &env("isolated"));
    for (name, r) in &isolated {
        let allowed = matches!(name.as_str(), "isolation" | CONTROL | OWN_MEMORY);
        if !skipped.contains(name) {
            assert_eq!(r == "Ok(())", allowed, "{name}: {r}; all: {isolated:?}");
        }
    }
    assert!(!created("isolated").exists());
}
