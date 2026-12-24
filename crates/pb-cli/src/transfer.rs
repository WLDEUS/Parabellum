//! `parabellum transfer …`: encrypted file transfer (docs/TRANSFER.md), run as the user. The daemon is only asked
//! to scan what was received.
//!
//! The link (it holds the key) and the passwords come on stdin, one per line, or are prompted without echo; they
//! never go in arguments, errors or stderr. With `--json`, each event is one line on stdout, and the end of stdin
//! stops the operation: the app that started it is gone.
//!
//! One thread runs the operation, the calling one writes its events. An interruption triggers a
//! [`CancellationToken`]; the operation then ends by itself, so that every temporary file is removed on the way.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use clap::{Args, Subcommand};
use pb_core::ipc::{JobStarted, Request};
use pb_privacy::metadata;
use pb_transfer::zeroize::Zeroize;
use pb_transfer::{
    CancellationToken, ExposeSecret, FetchEvent, Filter, Limits, Manifest, Outcome, Received,
    SecretString, ServeEvent, ServeOptions, Source, TorConfig, TransferError, TransferKey,
    TransferLink, Zeroizing,
};
use serde::Serialize;
use tokio::runtime::Runtime;
use tokio::sync::mpsc as async_mpsc;

use crate::client::{default_socket, Client};
use crate::commands::{CliError, Output, EXIT_ERROR, EXIT_OK};
use crate::format::bytes;

/// Longest line read on stdin.
const MAX_LINE: usize = 8 * 1024;
const MAX_PASSWORD_TRIES: u32 = 5;
const GIB: u64 = 1 << 30;
/// Largest transfer accepted, encrypted or extracted.
const MAX_RECEIVED: u64 = 50 * GIB;
/// Disk space a reception never touches.
const RESERVED_SPACE: u64 = GIB;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
const SCAN_TIMEOUT: Duration = Duration::from_secs(5);
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(30);
/// Hidden folder of a reception in progress, made by `pb_transfer::unpack`.
const STAGING_PREFIX: &[u8] = b".parabellum-";
const STAGING_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Bytes of file names in one event: the app drops lines over 32 MiB, and a sender could go past that.
const MAX_LISTED_NAMES: usize = 4 * 1024 * 1024;
/// Names shown for each list on a terminal.
const MAX_SHOWN_NAMES: usize = 20;
/// An operation that ended without what was asked, yet without an error.
const EXIT_EXPIRED: i32 = 1;

#[derive(Debug, Args)]
pub struct TransferArgs {
    #[command(subcommand)]
    pub action: TransferCmd,
}

#[derive(Debug, Subcommand)]
pub enum TransferCmd {
    /// Envoyer directement : ce Mac garde le fichier chiffré à disposition, par Tor, jusqu'à la livraison.
    /// Entrée standard : le mot de passe (ligne vide : aucun).
    Send {
        /// Durée de validité du lien, en heures (1 à 72).
        #[arg(long, value_name = "HEURES", default_value_t = 24, value_parser = clap::value_parser!(u64).range(1..=72))]
        hours: u64,
        /// Retirer les métadonnées (auteur, position…) des copies envoyées ; les originaux ne changent pas.
        #[arg(long)]
        clean_metadata: bool,
        /// Fichiers et dossiers à envoyer.
        #[arg(required = true, value_name = "CHEMIN")]
        paths: Vec<PathBuf>,
    },
    /// Écrire un fichier chiffré à déposer soi-même quelque part. Entrée standard : le mot de passe (ligne
    /// vide : aucun).
    Pack {
        /// Dossier où écrire le fichier chiffré.
        #[arg(long, value_name = "DOSSIER")]
        output_dir: PathBuf,
        /// Retirer les métadonnées (auteur, position…) des copies envoyées ; les originaux ne changent pas.
        #[arg(long)]
        clean_metadata: bool,
        /// Fichiers et dossiers à chiffrer.
        #[arg(required = true, value_name = "CHEMIN")]
        paths: Vec<PathBuf>,
    },
    /// Ajouter à un lien l'adresse https où le fichier a été déposé. Entrée standard : le lien, une espace,
    /// l'adresse.
    Link,
    /// Oublier ce que Tor garde d'un transfert à l'autre (relais d'entrée, annuaire du réseau). Le transfert
    /// suivant sera plus lent à démarrer. Rien n'est lu sur l'entrée standard.
    Forget,
    /// Recevoir : télécharger par Tor, déchiffrer, ranger et faire analyser. Entrée standard : le lien.
    Receive {
        /// Fichier chiffré déjà en votre possession : rien n'est téléchargé.
        #[arg(long, value_name = "FICHIER")]
        file: Option<PathBuf>,
        /// Dossier où ranger les fichiers reçus (défaut : ~/Downloads).
        #[arg(long, value_name = "DOSSIER")]
        output_dir: Option<PathBuf>,
    },
}

// ---------------------------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------------------------

/// One line of `--json`, decoded by `app/Sources/ParabellumKit/Transfer.swift`. No `Debug`: links are secret.
#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Sealing,
    Sealed {
        bytes: u64,
        files: u64,
        skipped: Vec<String>,
        cleaned: Vec<String>,
        not_cleaned: Vec<String>,
    },
    Tor {
        percent: u8,
    },
    Ready {
        link: String,
        expires_at: String,
    },
    Connected,
    Progress {
        done: u64,
        total: u64,
    },
    /// The app ignores it.
    Retrying,
    Delivered {
        confirmed: bool,
    },
    Expired,
    Cancelled,
    Packed {
        file: String,
        link: String,
        bytes: u64,
    },
    Link {
        link: String,
    },
    /// Not decoded by the app.
    Forgotten,
    Opening,
    PasswordRequired {
        retry: bool,
    },
    Received {
        folder: String,
        /// Files received; `files` may be cut short, see [`MAX_LISTED_NAMES`].
        count: u64,
        files: Vec<String>,
        bytes: u64,
        scan: Scan,
    },
    Error {
        code: &'static str,
        message: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Scan {
    Started { job_id: String },
    Unavailable,
}

impl Event {
    /// Set for the events that end an operation.
    fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Delivered { .. }
            | Self::Cancelled
            | Self::Packed { .. }
            | Self::Link { .. }
            | Self::Forgotten
            | Self::Received { .. } => Some(EXIT_OK),
            Self::Expired => Some(EXIT_EXPIRED),
            Self::Error { .. } => Some(EXIT_ERROR),
            _ => None,
        }
    }

    /// Text for a person, without a final line break; `None` when there is nothing worth saying.
    fn text(&self) -> Option<String> {
        Some(match self {
            Self::Sealing => "Chiffrement…".into(),
            Self::Sealed {
                bytes: size,
                files,
                skipped,
                cleaned,
                not_cleaned,
            } => {
                let mut text = format!("Fichiers chiffrés : {files} ({})", bytes(*size));
                push_names(&mut text, "Métadonnées retirées", cleaned);
                push_names(
                    &mut text,
                    "ATTENTION, métadonnées non retirées",
                    not_cleaned,
                );
                push_names(&mut text, "Non envoyés (liens, fichiers spéciaux)", skipped);
                text
            }
            Self::Tor { percent: 100 } => {
                "Connecté à Tor. La suite peut prendre quelques minutes…".into()
            }
            Self::Ready { link, expires_at } => format!(
                "Lien à donner au destinataire (qui a le lien a le fichier : utilisez une messagerie chiffrée) :\n\
                 {link}\nValable jusqu'au {}. Laissez cette commande ouverte ; Ctrl-C pour arrêter.",
                chrono::DateTime::parse_from_rfc3339(expires_at)
                    .map_or_else(|_| expires_at.clone(), |date| crate::format::ts(date.timestamp()))
            ),
            Self::Connected => "Le destinataire est connecté.".into(),
            Self::Retrying => {
                "Connexion interrompue, en attente d'une nouvelle tentative…".into()
            }
            Self::Delivered { confirmed: true } => {
                "Livré : le destinataire a déchiffré les fichiers.".into()
            }
            Self::Delivered { confirmed: false } => {
                "Téléchargé en entier, sans confirmation du destinataire.".into()
            }
            Self::Expired => "Délai dépassé : le lien ne fonctionne plus.".into(),
            Self::Cancelled => "Transfert annulé.".into(),
            Self::Packed { file, link, bytes: size } => format!(
                "Fichier chiffré : {} ({})\nLien sans adresse (il contient la clé, gardez-le secret) :\n{link}\n\
                 Après le dépôt en ligne, ajoutez l'adresse avec « parabellum transfer link ».",
                printable(file),
                bytes(*size)
            ),
            Self::Link { link } => link.clone(),
            Self::Forgotten => "État de Tor effacé.".into(),
            Self::Opening => "Déchiffrement…".into(),
            Self::Received { folder, count, files, bytes: size, scan } => {
                let mut text = format!("Reçu dans : {} ({})", printable(folder), bytes(*size));
                push_names(&mut text, &format!("Fichiers ({count})"), files);
                text.push('\n');
                match scan {
                    Scan::Started { job_id } => text.push_str(&format!(
                        "Analyse lancée (suivi : parabellum job {}). Attendez son résultat avant d'ouvrir les fichiers.",
                        printable(job_id)
                    )),
                    Scan::Unavailable => {
                        text.push_str("Non analysé : le service Parabellum ne répond pas");
                    }
                }
                text
            }
            Self::Tor { .. }
            | Self::Progress { .. }
            | Self::PasswordRequired { .. }
            | Self::Error { .. } => return None,
        })
    }
}

/// Names come from the disk or from the sender: nothing in them may drive the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn push_names(text: &mut String, title: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    text.push_str(&format!("\n{title} :"));
    for name in names.iter().take(MAX_SHOWN_NAMES) {
        text.push_str(&format!("\n  {}", printable(name)));
    }
    if names.len() > MAX_SHOWN_NAMES {
        text.push_str(&format!(
            "\n  … et {} de plus",
            names.len() - MAX_SHOWN_NAMES
        ));
    }
}

/// The first names, up to [`MAX_LISTED_NAMES`].
fn listed(mut names: Vec<String>) -> Vec<String> {
    let mut size = 0;
    let keep = names
        .iter()
        .take_while(|name| {
            size += name.len() + 3;
            size <= MAX_LISTED_NAMES
        })
        .count();
    names.truncate(keep);
    names
}

/// Where the operation reports. Usable from any thread.
struct Events {
    to_writer: mpsc::Sender<Event>,
    last_progress: Mutex<Option<Instant>>,
}

impl Events {
    fn send(&self, event: Event) {
        // The writer outlives the operation.
        let _ = self.to_writer.send(event);
    }

    fn progress(&self, done: u64, total: u64) {
        let mut last = self
            .last_progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if done != total && last.is_some_and(|last| last.elapsed() < PROGRESS_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        self.send(Event::Progress { done, total });
    }

    fn sealed(&self, manifest: Manifest, cleaned: Vec<String>, not_cleaned: Vec<String>) {
        self.send(Event::Sealed {
            bytes: manifest.bytes,
            files: manifest.files,
            skipped: listed(manifest.skipped),
            cleaned: listed(cleaned),
            not_cleaned: listed(not_cleaned),
        });
    }
}

fn write_event(io: &mut Output<'_>, json: bool, event: &Event) -> io::Result<()> {
    if json {
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        io.out.write_all(&line)?;
        return io.out.flush();
    }
    if let Event::PasswordRequired { .. } = event {
        // The prompt says it, and may already be on screen.
        return Ok(());
    }
    if io.progress {
        // A line rewritten in place, cleared by whatever comes next.
        let live = match event {
            Event::Tor { percent } if *percent < 100 => format!("Connexion à Tor : {percent} %"),
            Event::Progress { done, total } => {
                format!("Transfert : {} sur {}", bytes(*done), bytes(*total))
            }
            _ => String::new(),
        };
        let _ = write!(io.err, "\r\x1b[K{live}");
        let _ = io.err.flush();
    }
    if let Event::Error { message, .. } = event {
        writeln!(io.err, "parabellum : {}", printable(message))?;
    }
    if let Some(text) = event.text() {
        writeln!(io.out, "{text}")?;
        io.out.flush()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

/// Why an operation stopped. `message` is shown as is: never a link, a password or a full path of the user.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn into_event(self) -> Event {
        if self.code == TransferError::Cancelled.code() {
            return Event::Cancelled;
        }
        Event::Error {
            code: self.code,
            message: self.message,
        }
    }
}

impl From<TransferError> for Failure {
    fn from(error: TransferError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        TransferError::from(error).into()
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// The interruption makes blocking work fail with some I/O error: this gives the real reason.
fn or_cancelled<T>(
    result: std::result::Result<T, TransferError>,
    cancel: &CancellationToken,
) -> std::result::Result<T, TransferError> {
    match result {
        Err(_) if cancel.is_cancelled() => Err(TransferError::Cancelled),
        result => result,
    }
}

fn check(cancel: &CancellationToken) -> std::result::Result<(), TransferError> {
    if cancel.is_cancelled() {
        Err(TransferError::Cancelled)
    } else {
        Ok(())
    }
}

/// A file whose reads and writes fail once the operation is interrupted.
struct Cancellable<'a, T> {
    inner: T,
    cancel: &'a CancellationToken,
}

impl<T> Cancellable<'_, T> {
    fn check(&self) -> io::Result<()> {
        // Not `Interrupted`: that one means "try again".
        check(self.cancel).map_err(io::Error::other)
    }
}

impl<T: Read> Read for Cancellable<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(buf)
    }
}

impl<T: Write> Write for Cancellable<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------------------------------

/// Where the secrets come from.
enum Input {
    Terminal,
    Lines(Box<dyn Read + Send>),
}

enum Secrets {
    Terminal(CancellationToken),
    Lines(
        async_mpsc::UnboundedReceiver<Result<SecretString>>,
        CancellationToken,
    ),
}

impl Secrets {
    /// `stop_at_end`: the end of the lines interrupts the operation.
    fn new(input: Input, stop_at_end: bool, cancel: &CancellationToken) -> Self {
        let Input::Lines(input) = input else {
            return Self::Terminal(cancel.clone());
        };
        let (sender, receiver) = async_mpsc::unbounded_channel();
        let token = cancel.clone();
        // Never joined: it may stay blocked in a read until the process ends.
        thread::spawn(move || {
            let mut input = Lines::new(input);
            while let Some(line) = input.next() {
                let failed = line.is_err();
                if sender.send(line).is_err() || failed {
                    // Nothing more to read but the end.
                    input.skip_to_end();
                    break;
                }
            }
            if stop_at_end {
                token.cancel();
            }
        });
        Self::Lines(receiver, cancel.clone())
    }

    /// The next secret; `None` at the end of stdin.
    async fn next(&mut self, prompt: &'static str) -> Result<Option<SecretString>> {
        match self {
            Self::Lines(lines, cancel) => tokio::select! {
                biased;
                () = cancel.cancelled() => Err(TransferError::Cancelled.into()),
                line = lines.recv() => line.transpose(),
            },
            Self::Terminal(cancel) => {
                let (sender, receiver) = tokio::sync::oneshot::channel();
                // Not a task of the runtime, which would wait for it after an interruption.
                thread::spawn(move || {
                    let _ = sender.send(crate::protect::read_password(prompt));
                });
                let typed = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(TransferError::Cancelled.into()),
                    typed = receiver => typed,
                };
                match typed {
                    Ok(Ok(text)) => Ok(Some(Zeroizing::new(text).as_str().into())),
                    _ => Err(Failure::new("input", "lecture du terminal impossible")),
                }
            }
        }
    }

    /// The password chosen by the sender; `None` for an empty line.
    async fn new_password(&mut self) -> Result<Option<SecretString>> {
        let password = self
            .next("Mot de passe à donner par un autre canal (Entrée : aucun) : ")
            .await?
            .ok_or(Failure::new(
                "input",
                "mot de passe attendu sur l'entrée standard (une ligne vide pour ne pas en mettre)",
            ))?;
        if password.expose_secret().is_empty() {
            return Ok(None);
        }
        if let Self::Terminal(_) = self {
            let again = self.next("Confirmez : ").await?;
            if again.is_none_or(|again| again.expose_secret() != password.expose_secret()) {
                return Err(Failure::new("input", "les deux mots de passe diffèrent"));
            }
        }
        Ok(Some(password))
    }

    async fn link(&mut self) -> Result<SecretString> {
        self.next("Lien de transfert : ")
            .await?
            .ok_or(Failure::new("input", "lien attendu sur l'entrée standard"))
    }
}

/// Reads lines through one buffer of its own, wiped as soon as a line is taken and never reallocated: no copy of a
/// secret read on stdin stays behind in memory.
struct Lines {
    input: Box<dyn Read + Send>,
    /// Always `MAX_LINE + 1` long.
    buffer: Zeroizing<Vec<u8>>,
    /// Bytes read and not taken yet, at the start of `buffer`.
    filled: usize,
}

impl Lines {
    fn new(input: Box<dyn Read + Send>) -> Self {
        Self {
            input,
            buffer: Zeroizing::new(vec![0; MAX_LINE + 1]),
            filled: 0,
        }
    }

    /// One line without its `\n`; `None` at the end of the input. The errors do not repeat what was read.
    fn next(&mut self) -> Option<Result<SecretString>> {
        loop {
            let read = &self.buffer[..self.filled];
            if let Some(end) = read.iter().position(|byte| *byte == b'\n') {
                return Some(self.take(end, end + 1));
            }
            if self.filled == self.buffer.len() {
                return Some(Err(Failure::new(
                    "input",
                    "ligne trop longue sur l'entrée standard",
                )));
            }
            match self.input.read(&mut self.buffer[self.filled..]) {
                Ok(0) if self.filled == 0 => return None,
                Ok(0) => return Some(self.take(self.filled, self.filled)),
                Ok(n) => self.filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }

    /// The first `len` bytes as a secret; the first `used` ones leave the buffer.
    fn take(&mut self, len: usize, used: usize) -> Result<SecretString> {
        // `SecretString::from(&str)` allocates the exact size, and wipes it in the end.
        let line = std::str::from_utf8(&self.buffer[..len])
            .map(SecretString::from)
            .map_err(|_| Failure::new("input", "l'entrée standard n'est pas en UTF-8"));
        self.buffer.copy_within(used..self.filled, 0);
        self.buffer[self.filled - used..self.filled].zeroize();
        self.filled -= used;
        line
    }

    /// Waits for the end of the input, whatever comes.
    fn skip_to_end(&mut self) {
        loop {
            match self.input.read(&mut self.buffer) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
}

/// Puts the terminal back as it was: an interrupted prompt leaves it without echo.
struct TerminalState {
    terminal: File,
    saved: libc::termios,
}

impl TerminalState {
    fn save() -> Option<Self> {
        use std::os::fd::AsRawFd;

        let terminal = OpenOptions::new().read(true).open("/dev/tty").ok()?;
        // SAFETY: termios is a plain C struct of integers, all-zero is a valid value.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `saved` is a valid termios to write to.
        let known = unsafe { libc::tcgetattr(terminal.as_raw_fd(), &mut saved) } == 0;
        known.then_some(Self { terminal, saved })
    }
}

impl Drop for TerminalState {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // SAFETY: the descriptor is still open and `saved` was filled by tcgetattr.
        unsafe { libc::tcsetattr(self.terminal.as_raw_fd(), libc::TCSANOW, &self.saved) };
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------------------------

/// Everything outside of the command itself. The tests give their own.
struct Env {
    socket: PathBuf,
    /// Tor's state, kept from one transfer to the next.
    tor: PathBuf,
    downloads: PathBuf,
    /// Encrypted temporary files, already unlinked.
    temp: PathBuf,
}

pub fn run(
    cli: &crate::Cli,
    io: &mut Output<'_>,
    args: &TransferArgs,
) -> std::result::Result<i32, CliError> {
    let refused = |io: &mut Output<'_>, failure: Failure| {
        let event = failure.into_event();
        write_event(io, cli.json, &event)?;
        Ok(event.exit_code().unwrap_or(EXIT_ERROR))
    };
    if io.is_root {
        let message = "le transfert de fichiers s'utilise sans sudo, avec votre compte";
        return refused(io, Failure::new("root", message));
    }
    let Some(home) = crate::vault::home_dir() else {
        return refused(io, Failure::new("home", "dossier personnel introuvable"));
    };
    let env = Env {
        socket: cli.socket.clone().unwrap_or_else(default_socket),
        tor: home.join("Library/Application Support/Parabellum/Tor"),
        downloads: home.join("Downloads"),
        temp: std::env::temp_dir(),
    };
    let runtime = Runtime::new()?;
    let cancel = CancellationToken::new();
    watch_signals(&runtime, &cancel)?;
    let (input, _terminal) = if io::stdin().is_terminal() {
        (Input::Terminal, TerminalState::save())
    } else {
        // Not `Stdin`, whose own buffer would keep the secrets.
        let stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
        (Input::Lines(Box::new(stdin)), None)
    };
    let code = drive(&runtime, cli.json, io, &args.action, input, &env, &cancel);
    // Tor's background tasks hold nothing that has to be cleaned.
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(code)
}

/// SIGINT (Ctrl-C), SIGTERM and SIGHUP (closed terminal) interrupt the operation instead of killing the process.
fn watch_signals(runtime: &Runtime, cancel: &CancellationToken) -> io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let _context = runtime.enter();
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let cancel = cancel.clone();
    runtime.spawn(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {}
        }
        cancel.cancel();
    });
    Ok(())
}

/// Runs the command on its own thread and writes its events from this one. Returns once everything is cleaned.
fn drive(
    runtime: &Runtime,
    json: bool,
    io: &mut Output<'_>,
    command: &TransferCmd,
    input: Input,
    env: &Env,
    cancel: &CancellationToken,
) -> i32 {
    let (to_writer, from_worker) = mpsc::channel();
    let events = Events {
        to_writer,
        last_progress: Mutex::new(None),
    };
    let mut secrets = Secrets::new(input, json, cancel);
    thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let done = runtime.block_on(perform(command, &mut secrets, &events, env, cancel));
            if let Err(failure) = done {
                events.send(failure.into_event());
            }
        });
        let mut code = None;
        for event in from_worker {
            code = event.exit_code().or(code);
            if write_event(io, json, &event).is_err() {
                // Nobody reads any more.
                cancel.cancel();
            }
        }
        if worker.join().is_err() && code.is_none() {
            let event = Failure::new("internal", "erreur interne").into_event();
            let _ = write_event(io, json, &event);
        }
        code.unwrap_or(EXIT_ERROR)
    })
}

async fn perform(
    command: &TransferCmd,
    secrets: &mut Secrets,
    events: &Events,
    env: &Env,
    cancel: &CancellationToken,
) -> Result<()> {
    match command {
        TransferCmd::Send {
            hours,
            clean_metadata,
            paths,
        } => {
            let password = secrets.new_password().await?;
            let sealed = tempfile::tempfile_in(&env.temp)?;
            let key = seal(paths, password, *clean_metadata, &sealed, events, cancel)?;
            send(
                sealed,
                key,
                Duration::from_secs(hours * 3600),
                events,
                env,
                cancel,
            )
            .await
        }
        TransferCmd::Pack {
            output_dir,
            clean_metadata,
            paths,
        } => {
            let output_dir = existing_folder(output_dir)?;
            // The encrypted file would be read while it is written.
            if paths
                .iter()
                .any(|path| fs::canonicalize(path).is_ok_and(|path| output_dir.starts_with(path)))
            {
                return Err(Failure::new(
                    "output_inside_source",
                    "choisissez un dossier de destination en dehors des dossiers à chiffrer",
                ));
            }
            let password = secrets.new_password().await?;
            let file = NewFile::create(&output_dir)?;
            let key = seal(paths, password, *clean_metadata, &file.file, events, cancel)?;
            file.file.sync_all()?;
            let bytes = file.file.metadata()?.len();
            let link = secret_url(Source::File, key)?;
            check(cancel)?;
            events.send(Event::Packed {
                file: file.keep().display().to_string(),
                link,
                bytes,
            });
            Ok(())
        }
        TransferCmd::Link => {
            let line = secrets.link().await?;
            let mut parts = line.expose_secret().splitn(2, ' ');
            let link: TransferLink = parts.next().unwrap_or_default().parse()?;
            let source = match (parts.next(), secrets) {
                (Some(address), _) => Source::https(address)?,
                (None, Secrets::Terminal(cancel)) => {
                    let address = Secrets::Terminal(cancel.clone())
                        .next("Adresse https du fichier déposé : ")
                        .await?;
                    Source::https(address.as_ref().map_or("", |a| a.expose_secret()))?
                }
                (None, _) => {
                    let missing = "adresse https attendue après le lien, séparée par une espace";
                    return Err(Failure::new("input", missing));
                }
            };
            if let Source::Onion(_) = link.source {
                let refused = "il a déjà une adresse, celle d'un transfert direct";
                return Err(TransferError::InvalidLink(refused).into());
            }
            events.send(Event::Link {
                link: secret_url(source, link.key)?,
            });
            Ok(())
        }
        TransferCmd::Forget => {
            pb_transfer::forget_tor_state(&env.tor)?;
            events.send(Event::Forgotten);
            Ok(())
        }
        TransferCmd::Receive { file, output_dir } => {
            let line = secrets.link().await?;
            let link: TransferLink = line.expose_secret().parse()?;
            drop(line);
            let folder = existing_folder(output_dir.as_deref().unwrap_or(&env.downloads))?;
            receive(
                &link,
                file.as_deref(),
                &folder,
                secrets,
                events,
                env,
                cancel,
            )
            .await
        }
    }
}

fn secret_url(source: Source, key: TransferKey) -> Result<String> {
    let link = TransferLink { source, key }.to_secret_url()?;
    Ok(link.expose_secret().to_owned())
}

/// Absolute path of a folder that must be there and writable: better known before a long download.
fn existing_folder(path: &Path) -> Result<PathBuf> {
    let unusable = |error: io::Error| {
        let reason = match error.kind() {
            io::ErrorKind::NotFound => "il n'existe pas",
            io::ErrorKind::PermissionDenied => "accès refusé",
            io::ErrorKind::NotADirectory => "ce n'est pas un dossier",
            _ => "écriture impossible",
        };
        Failure::new(
            "output_dir",
            format!("dossier de destination inutilisable : {reason}"),
        )
    };
    let folder = fs::canonicalize(path).map_err(unusable)?;
    if !fs::metadata(&folder).map_err(unusable)?.is_dir() {
        return Err(unusable(io::ErrorKind::NotADirectory.into()));
    }
    tempfile::tempfile_in(&folder).map_err(unusable)?;
    Ok(folder)
}

/// Bytes the user can still write on the disk that holds `path`.
fn free_space(path: &Path) -> io::Result<u64> {
    let disk = rustix::fs::statvfs(path)?;
    Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
}

// ---------------------------------------------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------------------------------------------

/// Encrypts `paths` into `out`, the only thing written.
fn seal(
    paths: &[PathBuf],
    password: Option<SecretString>,
    clean_metadata: bool,
    out: &File,
    events: &Events,
    cancel: &CancellationToken,
) -> Result<TransferKey> {
    events.send(Event::Sealing);
    let mut cleaner = Cleaner {
        cancel,
        cleaned: Vec::new(),
        not_cleaned: Vec::new(),
    };
    let filter = clean_metadata.then_some(&mut cleaner as &mut dyn Filter);
    let out = Cancellable { inner: out, cancel };
    let sealed = pb_transfer::seal_filtered(paths, password, out, filter);
    let (key, manifest) = or_cancelled(sealed, cancel)?;
    check(cancel)?;
    events.sealed(manifest, cleaner.cleaned, cleaner.not_cleaned);
    Ok(key)
}

/// The file written by `pack`, removed unless [`NewFile::keep`] is called.
struct NewFile {
    file: File,
    path: PathBuf,
    keep: bool,
}

impl NewFile {
    fn create(folder: &Path) -> io::Result<Self> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        // Random: the name says nothing about the content. The first 8 digits of a v4 UUID are all random.
        let path = folder.join(format!("transfert-{}.age", &id[..8]));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            file,
            path,
            keep: false,
        })
    }

    fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn send(
    sealed: File,
    key: TransferKey,
    lifetime: Duration,
    events: &Events,
    env: &Env,
    cancel: &CancellationToken,
) -> Result<()> {
    let config = tor_config(&env.tor)?;
    let link_failure = OnceLock::new();
    let on_event = |event| match serve_event(event, &key, lifetime) {
        Ok(Some(Event::Progress { done, total })) => events.progress(done, total),
        Ok(Some(event)) => events.send(event),
        Ok(None) => {}
        Err(failure) => {
            // Nobody could ever come: stop there.
            let _ = link_failure.set(failure);
            cancel.cancel();
        }
    };
    let options = ServeOptions { lifetime };
    let outcome = pb_transfer::serve(&config, sealed, options, &on_event, cancel).await?;
    if let Some(failure) = link_failure.into_inner() {
        return Err(failure);
    }
    events.send(match outcome {
        Outcome::Delivered { confirmed } => Event::Delivered { confirmed },
        Outcome::Expired => Event::Expired,
        Outcome::Cancelled => Event::Cancelled,
    });
    Ok(())
}

fn serve_event(event: ServeEvent, key: &TransferKey, lifetime: Duration) -> Result<Option<Event>> {
    Ok(Some(match event {
        ServeEvent::TorProgress(percent) => Event::Tor { percent },
        ServeEvent::Ready { onion } => {
            let expiry = chrono::DateTime::<chrono::Utc>::from(SystemTime::now() + lifetime);
            Event::Ready {
                link: secret_url(Source::onion(&onion)?, key.clone())?,
                expires_at: expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            }
        }
        ServeEvent::RecipientConnected => Event::Connected,
        ServeEvent::Progress { sent, total } => Event::Progress { done: sent, total },
        ServeEvent::Interrupted => Event::Retrying,
        ServeEvent::Publishing | ServeEvent::AllSent => return Ok(None),
    }))
}

fn tor_config(folder: &Path) -> Result<TorConfig> {
    let prepare = || -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
        if !fs::symlink_metadata(folder)?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        fs::set_permissions(folder, Permissions::from_mode(0o700))
    };
    prepare().map_err(|_| TransferError::TorState)?;
    Ok(TorConfig::public(folder))
}

// ---------------------------------------------------------------------------------------------------------------
// Cleaning the metadata of what is sent
// ---------------------------------------------------------------------------------------------------------------

/// Cleans the files on their way into the archive, in memory: no clear copy on the disk. Only the formats that
/// `pb_privacy` handles itself; `exiftool` needs files, and leaves metadata that nobody can list.
struct Cleaner<'a> {
    cancel: &'a CancellationToken,
    /// Names in the archive.
    cleaned: Vec<String>,
    /// Unknown format, failure, or something left: at best cleaned in part.
    not_cleaned: Vec<String>,
}

impl Filter for Cleaner<'_> {
    fn wants(&mut self, name: &str, start: &[u8], size: u64) -> bool {
        let wanted = size <= metadata::MAX_NATIVE && metadata::may_be_native(start);
        if !wanted {
            self.not_cleaned.push(name.to_owned());
        }
        wanted
    }

    fn apply(&mut self, name: &str, content: Vec<u8>) -> Vec<u8> {
        if self.cancel.is_cancelled() {
            // The next write stops everything.
            return content;
        }
        match metadata::clean_bytes(&content) {
            Some(Ok(clean)) => {
                if !clean.remaining.is_empty() {
                    self.not_cleaned.push(name.to_owned());
                } else if !clean.removed.is_empty() {
                    self.cleaned.push(name.to_owned());
                }
                clean.data
            }
            Some(Err(_)) | None => {
                self.not_cleaned.push(name.to_owned());
                content
            }
        }
    }
}

/// Never follows a link nor waits on a FIFO; the caller checks what was opened.
fn open_plain(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

// ---------------------------------------------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------------------------------------------

async fn receive(
    link: &TransferLink,
    file: Option<&Path>,
    folder: &Path,
    secrets: &mut Secrets,
    events: &Events,
    env: &Env,
    cancel: &CancellationToken,
) -> Result<()> {
    remove_old_staging(folder);
    let (mut sealed, fetched) = match file {
        Some(path) => (open_sealed_file(path)?, None),
        None if link.source == Source::File => {
            return Err(Failure::new(
                "file_required",
                "ce lien n'a pas d'adresse : indiquez le fichier chiffré avec --file",
            ));
        }
        None => {
            let config = tor_config(&env.tor)?;
            let mut out = tempfile::tempfile_in(&env.temp)?;
            let on_event = |event| match event {
                FetchEvent::TorProgress(percent) => events.send(Event::Tor { percent }),
                FetchEvent::Progress { received, total } => events.progress(received, total),
                FetchEvent::Retrying { .. } => events.send(Event::Retrying),
                FetchEvent::Connecting => {}
            };
            let max = max_received(&env.temp)?;
            let fetched =
                pb_transfer::fetch(&config, &link.source, &mut out, max, &on_event, cancel)
                    .await
                    .map_err(too_large_for_disk)?;
            (out, Some(fetched))
        }
    };

    events.send(Event::Opening);
    let received = open(&mut sealed, &link.key, folder, secrets, events, cancel).await?;
    // From here on the files are in place: an interruption no longer takes them back.
    let scan = match request_scan(env.socket.clone(), &received.folder) {
        Some(job_id) => Scan::Started { job_id },
        None => Scan::Unavailable,
    };
    events.send(Event::Received {
        folder: received.folder.display().to_string(),
        count: received.files.len() as u64,
        files: listed(received.files),
        bytes: received.bytes,
        scan,
    });
    if let Some(fetched) = fetched {
        // Without it the sender's Mac only stops later: nothing to report.
        tokio::select! {
            () = cancel.cancelled() => {}
            _ = tokio::time::timeout(RECEIPT_TIMEOUT, fetched.acknowledge()) => {}
        }
    }
    Ok(())
}

fn max_received(folder: &Path) -> io::Result<u64> {
    Ok(free_space(folder)?
        .saturating_sub(RESERVED_SPACE)
        .min(MAX_RECEIVED))
}

/// The limit was the disk, not ours.
fn too_large_for_disk(error: TransferError) -> TransferError {
    match error {
        TransferError::TooLarge { max } if max < MAX_RECEIVED => TransferError::DiskFull,
        error => error,
    }
}

fn open_sealed_file(path: &Path) -> Result<File> {
    let refused = |reason: &str| Failure::new("file", format!("fichier chiffré refusé : {reason}"));
    let file = open_plain(path).map_err(|error| match error.raw_os_error() {
        Some(libc::ELOOP) => refused("c'est un lien symbolique"),
        _ => match error.kind() {
            io::ErrorKind::NotFound => refused("il n'existe pas"),
            io::ErrorKind::PermissionDenied => refused("accès refusé"),
            _ => refused("lecture impossible"),
        },
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused("ce n'est pas un fichier ordinaire"));
    }
    if meta.len() > MAX_RECEIVED {
        return Err(TransferError::TooLarge { max: MAX_RECEIVED }.into());
    }
    Ok(file)
}

/// Decrypts and extracts `sealed` into a new folder of `parent`, asking for a password if there is one.
async fn open(
    sealed: &mut (impl Read + Seek),
    key: &TransferKey,
    parent: &Path,
    secrets: &mut Secrets,
    events: &Events,
    cancel: &CancellationToken,
) -> Result<Received> {
    let name = format!("Transfert reçu {}", chrono::Local::now().format("%Y-%m-%d"));
    let limits = Limits::new(max_received(parent)?);
    let mut password = None;
    let mut tries = 0;
    loop {
        sealed.seek(SeekFrom::Start(0))?;
        let input = Cancellable {
            inner: &mut *sealed,
            cancel,
        };
        let opened = pb_transfer::open(input, key, password.take(), parent, &name, limits, |_| {});
        let retry = match or_cancelled(opened, cancel) {
            Ok(received) => return Ok(received),
            Err(TransferError::PasswordRequired) => false,
            Err(TransferError::WrongPassword) if tries < MAX_PASSWORD_TRIES => true,
            Err(error) => return Err(too_large_for_disk(error).into()),
        };
        events.send(Event::PasswordRequired { retry });
        password = secrets
            .next(match retry {
                false => "Mot de passe du transfert : ",
                true => "Mot de passe incorrect, réessayez : ",
            })
            .await?;
        if password.is_none() {
            return Err(TransferError::PasswordRequired.into());
        }
        tries += 1;
    }
}

/// Removes what a killed reception left in `folder`: only real folders of ours, private and a day old.
fn remove_old_staging(folder: &Path) {
    // SAFETY: geteuid has no preconditions.
    let user = unsafe { libc::geteuid() };
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(STAGING_PREFIX)
        {
            continue;
        }
        // Does not follow links; neither does `remove_dir_all`.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let old = meta
            .modified()
            .is_ok_and(|time| time.elapsed().is_ok_and(|age| age > STAGING_MAX_AGE));
        if meta.is_dir() && meta.uid() == user && meta.mode() & 0o7777 == 0o700 && old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Asks the daemon to scan `folder`; the id of the job, or `None` whatever went wrong.
fn request_scan(socket: PathBuf, folder: &Path) -> Option<String> {
    let folder = folder.to_str()?.to_owned();
    let (sender, receiver) = mpsc::channel();
    // On its own thread: the client's timeout restarts with every message, this one covers everything.
    thread::spawn(move || {
        let job = Client::connect(&socket, Some(SCAN_TIMEOUT)).and_then(|mut client| {
            client.call::<JobStarted>(Request::Scan {
                paths: vec![folder],
                recursive: true,
                use_clamav: None,
                report_only: false,
            })
        });
        let _ = sender.send(job.ok().map(|job| job.job_id));
    });
    receiver.recv_timeout(SCAN_TIMEOUT).ok().flatten()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::rc::Rc;

    use clap::CommandFactory;
    use pb_core::ipc::{encode_line, RequestEnvelope, ResponseEnvelope};
    use serde_json::{json, Value};

    use super::*;

    /// A user's Mac, without Tor and with a daemon that does not answer.
    struct Mac {
        root: tempfile::TempDir,
        env: Env,
    }

    impl Mac {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let at = |name: &str| {
                let path = root.path().join(name);
                fs::create_dir(&path).unwrap();
                path.canonicalize().unwrap()
            };
            let env = Env {
                socket: root.path().join("daemon.sock"),
                tor: root.path().join("tor"),
                downloads: at("downloads"),
                temp: at("temp"),
            };
            at("files");
            at("deposit");
            Self { root, env }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.path().canonicalize().unwrap().join(name)
        }

        fn text(&self, name: &str) -> String {
            self.path(name).to_str().unwrap().to_owned()
        }

        /// `parabellum --json transfer <args>`, with a stdin that stays open.
        fn run(&self, args: &[&str], stdin: &str) -> (i32, Vec<Value>) {
            self.run_until(args, stdin, "never")
        }

        /// Same, but stdin is closed when `event` comes out.
        fn run_until(&self, args: &[&str], stdin: &str, event: &str) -> (i32, Vec<Value>) {
            let (ours, theirs) = UnixStream::pair().unwrap();
            // From a thread: macOS buffers 8 KiB, a longer line waits for the reader. The command may also stop
            // before reading everything.
            let (mut writer, text) = (ours.try_clone().unwrap(), stdin.to_owned());
            thread::spawn(move || writer.write_all(text.as_bytes()));
            let mut app = App {
                stdin: Some(ours),
                close_at: format!("{{\"event\":\"{event}\""),
                output: Vec::new(),
            };
            let (code, stderr) = self.execute(true, args, Box::new(theirs), &mut app);
            assert_eq!(stderr, "");
            let lines = String::from_utf8(app.output).unwrap();
            let events = lines
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            (code, events)
        }

        fn execute(
            &self,
            json: bool,
            args: &[&str],
            stdin: Box<dyn Read + Send>,
            out: &mut dyn Write,
        ) -> (i32, String) {
            let args = ["parabellum", "transfer"].iter().chain(args);
            let cli = crate::Cli::try_parse_args(args).unwrap();
            let crate::cli::Command::Transfer(args) = cli.command else {
                panic!("not a transfer");
            };
            let mut err = Vec::new();
            let mut io = Output {
                out,
                err: &mut err,
                progress: false,
                is_root: false,
            };
            let runtime = Runtime::new().unwrap();
            let cancel = CancellationToken::new();
            let input = Input::Lines(stdin);
            let code = drive(
                &runtime,
                json,
                &mut io,
                &args.action,
                input,
                &self.env,
                &cancel,
            );
            (code, String::from_utf8(err).unwrap())
        }

        /// Encrypts `files/` and gives the file and its link.
        fn pack(&self, options: &[&str], password: &str) -> (Value, Vec<Value>) {
            let (files, deposit) = (self.text("files"), self.text("deposit"));
            let mut args = vec!["pack", "--output-dir", &deposit];
            args.extend(options);
            args.extend(["--", &files]);
            let (code, events) = self.run(&args, &format!("{password}\n"));
            assert_eq!(code, EXIT_OK, "{}", names(&events).join(" "));
            (events.last().unwrap().clone(), events)
        }
    }

    /// The app's end: collects stdout and closes stdin at a given event.
    struct App {
        stdin: Option<UnixStream>,
        close_at: String,
        output: Vec<u8>,
    }

    impl Write for App {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            if buf.starts_with(self.close_at.as_bytes()) {
                self.stdin = None;
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn names(events: &[Value]) -> Vec<&str> {
        events
            .iter()
            .map(|event| event["event"].as_str().unwrap())
            .collect()
    }

    fn entries(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Answers one scan request on `socket` and gives the paths it asked for.
    fn daemon(socket: &Path) -> thread::JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let request: RequestEnvelope = serde_json::from_str(&line).unwrap();
            let job = JobStarted {
                job_id: "job-1".into(),
            };
            let answer = ResponseEnvelope::ok(request.id, &job);
            stream.write_all(&encode_line(&answer).unwrap()).unwrap();
            match request.request {
                Request::Scan {
                    paths,
                    recursive: true,
                    report_only: false,
                    ..
                } => paths,
                _ => panic!("not a scan"),
            }
        })
    }

    #[test]
    fn pack_then_receive_round_trip() {
        let mac = Mac::new();
        fs::create_dir(mac.path("files/sous-dossier")).unwrap();
        fs::write(mac.path("files/sous-dossier/note é.txt"), "bonjour").unwrap();
        symlink("/etc/passwd", mac.path("files/lien")).unwrap();

        let (packed, events) = mac.pack(&[], "");
        assert_eq!(names(&events), ["sealing", "sealed", "packed"]);
        assert_eq!(
            events[1],
            json!({"event": "sealed", "bytes": 7, "files": 1, "skipped": ["files/lien"],
                   "cleaned": [], "not_cleaned": []})
        );
        // Name, folder and permissions of the encrypted file.
        let file = packed["file"].as_str().unwrap();
        let name = file
            .strip_prefix(&format!("{}/transfert-", mac.text("deposit")))
            .and_then(|name| name.strip_suffix(".age"))
            .unwrap();
        assert!(name.len() == 8 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let meta = fs::metadata(file).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(packed["bytes"], meta.len());

        let link = packed["link"].as_str().unwrap();
        assert!(link.starts_with("parabellum://receive#v=1&k="));
        let day = chrono::Local::now().format("%Y-%m-%d");
        let receive = ["receive", "--file", file];
        let (code, events) = mac.run(&receive, &format!("{link}\n"));
        assert_eq!(code, EXIT_OK);
        let folder = format!("{}/Transfert reçu {day}", mac.env.downloads.display());
        assert_eq!(names(&events), ["opening", "received"]);
        assert_eq!(
            events[1],
            json!({"event": "received", "folder": folder, "count": 1, "files": ["files/sous-dossier/note é.txt"],
                   "bytes": 7, "scan": {"state": "unavailable"}})
        );
        let received = Path::new(&folder).join("files/sous-dossier/note é.txt");
        assert_eq!(fs::read(received).unwrap(), b"bonjour");

        // Again, with a daemon that answers.
        let asked = daemon(&mac.env.socket);
        let (code, events) = mac.run(&receive, &format!("{link}\n"));
        assert_eq!(code, EXIT_OK);
        let folder = format!("{folder} 2");
        assert_eq!(events[1]["folder"], folder);
        assert_eq!(
            events[1]["scan"],
            json!({"state": "started", "job_id": "job-1"})
        );
        assert_eq!(asked.join().unwrap(), [folder]);
        assert_eq!(entries(&mac.env.temp), [""; 0]);
    }

    #[test]
    fn password_is_asked_and_retried() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), "a").unwrap();
        let (packed, _) = mac.pack(&[], "sésame");
        let link = packed["link"].as_str().unwrap();
        let receive = ["receive", "--file", packed["file"].as_str().unwrap()];

        let (code, events) = mac.run(&receive, &format!("{link}\nfaux\nsésame\n"));
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            events[..3],
            [
                json!({"event": "opening"}),
                json!({"event": "password_required", "retry": false}),
                json!({"event": "password_required", "retry": true}),
            ]
        );
        assert_eq!(events[3]["event"], "received");
        assert_eq!(entries(&mac.env.downloads).len(), 1);

        let (code, events) = mac.run(&receive, &format!("{link}\n{}", "faux\n".repeat(9)));
        assert_eq!(code, EXIT_ERROR);
        let asked = names(&events)
            .iter()
            .filter(|name| **name == "password_required")
            .count();
        assert_eq!(asked, 5);
        assert_eq!(events.last().unwrap()["code"], "wrong_password");
        assert_eq!(entries(&mac.env.downloads).len(), 1);
    }

    #[test]
    fn closed_stdin_stops_a_reception_without_leftovers() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), "a").unwrap();
        let (packed, _) = mac.pack(&[], "sésame");
        let link = packed["link"].as_str().unwrap();
        let receive = ["receive", "--file", packed["file"].as_str().unwrap()];
        let (code, events) = mac.run_until(&receive, &format!("{link}\n"), "password_required");
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            names(&events),
            ["opening", "password_required", "cancelled"]
        );
        assert_eq!(entries(&mac.env.downloads), [""; 0]);
        assert_eq!(entries(&mac.env.temp), [""; 0]);

        // Closed before anything was said.
        let mut out = Vec::new();
        let (code, _) = mac.execute(true, &receive, Box::new(io::empty()), &mut out);
        assert_eq!(code, EXIT_OK);
        assert_eq!(out, b"{\"event\":\"cancelled\"}\n");
    }

    /// Interrupts the operation once `left` bytes were read.
    struct Interrupting<'a> {
        inner: File,
        left: usize,
        cancel: &'a CancellationToken,
        folder: &'a Path,
        seen: Rc<RefCell<Vec<String>>>,
    }

    impl Read for Interrupting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.left = self.left.saturating_sub(n);
            if self.left == 0 {
                *self.seen.borrow_mut() = entries(self.folder);
                self.cancel.cancel();
            }
            Ok(n)
        }
    }

    impl Seek for Interrupting<'_> {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.inner.seek(to)
        }
    }

    #[test]
    fn interrupted_extraction_and_encryption_leave_nothing() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), vec![7; 2_000_000]).unwrap();
        let (packed, _) = mac.pack(&[], "");
        let link: TransferLink = packed["link"].as_str().unwrap().parse().unwrap();

        let runtime = Runtime::new().unwrap();
        let cancel = CancellationToken::new();
        let (to_writer, _from_worker) = mpsc::channel();
        let events = Events {
            to_writer,
            last_progress: Mutex::new(None),
        };
        let mut secrets = Secrets::Terminal(cancel.clone());
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut sealed = Interrupting {
            inner: File::open(packed["file"].as_str().unwrap()).unwrap(),
            left: 1_000_000,
            cancel: &cancel,
            folder: &mac.env.downloads,
            seen: seen.clone(),
        };
        let opened = runtime.block_on(open(
            &mut sealed,
            &link.key,
            &mac.env.downloads,
            &mut secrets,
            &events,
            &cancel,
        ));
        assert_eq!(opened.unwrap_err().code, "cancelled");
        // The test did interrupt it in the middle.
        assert!(seen.borrow()[0].starts_with(".parabellum-"));
        assert_eq!(entries(&mac.env.downloads), [""; 0]);

        // The app dies during the encryption.
        let before = entries(&mac.path("deposit"));
        let (files, deposit) = (mac.text("files"), mac.text("deposit"));
        fs::write(mac.path("files/b"), vec![7; 60_000_000]).unwrap();
        for options in [&[][..], &["--clean-metadata"]] {
            let args = [
                &["pack", "--output-dir", &deposit],
                options,
                &["--", &files],
            ]
            .concat();
            let (code, events) = mac.run_until(&args, "\n", "sealing");
            assert_eq!(
                (code, names(&events)),
                (EXIT_OK, vec!["sealing", "cancelled"])
            );
            assert_eq!(entries(&mac.path("deposit")), before);
            assert_eq!(entries(&mac.env.temp), [""; 0]);
        }
    }

    #[test]
    fn links() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), "a").unwrap();
        let (packed, _) = mac.pack(&[], "");
        let link = packed["link"].as_str().unwrap();
        let key = link.rsplit_once("&k=").unwrap().1;

        let address = "https://exemple.fr/f.age?jeton=a%20b";
        let (code, events) = mac.run(&["link"], &format!("{link} {address}\n"));
        assert_eq!(code, EXIT_OK);
        let full: TransferLink = events[0]["link"].as_str().unwrap().parse().unwrap();
        assert_eq!(full.source, Source::https(address).unwrap());
        assert_eq!(full.key.to_secret_string().expose_secret(), key);

        let onion = format!("{}d.onion", "a".repeat(55));
        let failing = [
            (vec!["link"], link.to_string(), "input"),
            (
                vec!["link"],
                format!("{link} http://exemple.fr/f"),
                "invalid_link",
            ),
            (vec!["link"], format!("{link} {link}"), "invalid_link"),
            (vec!["receive"], "https://exemple.fr".into(), "invalid_link"),
            (vec!["receive"], format!("{link}x"), "invalid_link"),
            (vec!["receive"], link.to_string(), "file_required"),
            (
                vec!["receive"],
                format!("parabellum://receive#v=1&o={onion}&k={key}"),
                "invalid_link",
            ),
            (vec!["receive"], "x".repeat(MAX_LINE + 1), "input"),
        ];
        for (args, line, code) in failing {
            let (exit, events) = mac.run(&args, &format!("{line}\n"));
            assert_eq!(exit, EXIT_ERROR, "{args:?}, {code}");
            assert_eq!(names(&events), ["error"]);
            assert_eq!(events[0]["code"], code, "{args:?}");
            let message = events[0]["message"].as_str().unwrap();
            assert!(
                !message.contains(key) && !message.contains("exemple"),
                "{message}"
            );
        }
        assert_eq!(entries(&mac.env.downloads), [""; 0]);
    }

    #[test]
    fn link_of_a_direct_transfer_is_refused() {
        // The address of rend-spec-v3's examples: a valid checksum.
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let source = Source::onion(onion).unwrap();
        let link = secret_url(source, TransferKey::generate()).unwrap();
        let mac = Mac::new();
        let (code, events) = mac.run(&["link"], &format!("{link} https://exemple.fr/f\n"));
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(events[0]["code"], "invalid_link");
    }

    #[test]
    fn encrypted_file_must_be_an_ordinary_one() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), "a line of text\n".repeat(100)).unwrap();
        let (packed, _) = mac.pack(&[], "");
        let stdin = format!("{}\n", packed["link"].as_str().unwrap());
        symlink(packed["file"].as_str().unwrap(), mac.path("lien.age")).unwrap();
        let fifo = std::ffi::CString::new(mac.text("tube.age")).unwrap();
        // SAFETY: a valid NUL-terminated path, not kept by the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for (name, code) in [
            ("lien.age", "file"),
            ("tube.age", "file"),
            ("deposit", "file"),
            ("absent", "file"),
            ("files/a", "not_a_transfer"),
        ] {
            let (exit, events) = mac.run(&["receive", "--file", &mac.text(name)], &stdin);
            assert_eq!(exit, EXIT_ERROR, "{name}");
            assert_eq!(events.last().unwrap()["code"], code, "{name}");
        }
        assert_eq!(entries(&mac.env.downloads), [""; 0]);
    }

    /// The smallest PNG, with an author.
    fn png() -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, data) in [
            (b"IHDR", &b"\0\0\0\x01\0\0\0\x01\x08\0\0\0\0"[..]),
            (b"tEXt", b"Author\0Personne Exemple"),
            (b"IDAT", b"x"),
            (b"IEND", b""),
        ] {
            png.extend_from_slice(&(data.len() as u32).to_be_bytes());
            png.extend_from_slice(kind);
            png.extend_from_slice(data);
            png.extend_from_slice(&[0; 4]);
        }
        png
    }

    #[test]
    fn metadata_is_removed_from_the_copies_only() {
        let mac = Mac::new();
        fs::create_dir(mac.path("files/photos")).unwrap();
        fs::write(mac.path("files/photos/a.png"), png()).unwrap();
        fs::write(mac.path("files/z.txt"), "texte").unwrap();
        fs::write(mac.path("files/.DS_Store"), "x").unwrap();
        // Last in the folder on purpose: only a chosen item that is a link is an error.
        symlink("/etc/passwd", mac.path("files/zz")).unwrap();
        // Same name as the other item.
        fs::create_dir(mac.path("autre")).unwrap();
        fs::write(mac.path("autre/a.png"), png()).unwrap();
        fs::copy(mac.path("autre/a.png"), mac.path("a.png")).unwrap();

        let (deposit, files) = (mac.text("deposit"), mac.text("files"));
        let (first, second) = (mac.text("a.png"), mac.text("autre/a.png"));
        let args = [
            "pack",
            "--clean-metadata",
            "--output-dir",
            &deposit,
            "--",
            &files,
            &first,
            &second,
        ];
        let (code, events) = mac.run(&args, "\n");
        assert_eq!(code, EXIT_OK);
        let sealed = &events[1];
        assert_eq!(sealed["files"], 4);
        assert_eq!(sealed["skipped"], json!(["files/zz"]));
        let mut cleaned: Vec<_> = sealed["cleaned"].as_array().unwrap().iter().collect();
        cleaned.sort_by_key(|name| name.to_string());
        assert_eq!(cleaned, ["a (2).png", "a.png", "files/photos/a.png"]);
        assert_eq!(sealed["not_cleaned"], json!(["files/z.txt"]));
        assert_eq!(fs::read(mac.path("files/photos/a.png")).unwrap(), png());
        assert_eq!(entries(&mac.path("files/photos")), ["a.png"]);
        assert_eq!(entries(&mac.env.temp), [""; 0]);

        let packed = events.last().unwrap();
        let (code, events) = mac.run(
            &["receive", "--file", packed["file"].as_str().unwrap()],
            &format!("{}\n", packed["link"].as_str().unwrap()),
        );
        assert_eq!(code, EXIT_OK);
        let folder = PathBuf::from(events[1]["folder"].as_str().unwrap());
        assert_eq!(entries(&folder), ["a (2).png", "a.png", "files"]);
        assert_eq!(entries(&folder.join("files")), ["photos", "z.txt"]);
        for name in ["a.png", "a (2).png", "files/photos/a.png"] {
            let data = fs::read(folder.join(name)).unwrap();
            assert!(data.starts_with(b"\x89PNG"));
            assert!(!data.windows(8).any(|bytes| bytes == b"Personne"), "{name}");
        }

        // A chosen link is refused, as without the cleaning.
        let link = mac.text("files/zz");
        let args = [
            "pack",
            "--clean-metadata",
            "--output-dir",
            &deposit,
            "--",
            &link,
        ];
        let (code, events) = mac.run(&args, "\n");
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(events.last().unwrap()["code"], "unsupported_source");
        assert_eq!(entries(&mac.path("deposit")).len(), 1);
    }

    fn zip(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        for (name, data) in parts {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn office_documents_are_cleaned_inside_or_announced() {
        // EXIF with a GPS position, then a scan of one byte.
        let exif = b"Exif\0\0MM\0*\0\0\0\x08\0\x01\x88\x25\0\x04\0\0\0\x01\0\0\0\x1aPOSITION";
        let mut photo = b"\xFF\xD8\xFF\xE1".to_vec();
        photo.extend((exif.len() as u16 + 2).to_be_bytes());
        photo.extend(exif);
        photo.extend(b"\xFF\xDA\0\x02\x12\xFF\xD9");
        let types: (&str, &[u8]) = ("[Content_Types].xml", b"<Types/>");
        let core: (&str, &[u8]) = ("docProps/core.xml", b"<cp:coreProperties/>");
        let mac = Mac::new();
        let with_photo = zip(&[types, core, ("word/media/image1.jpeg", &photo)]);
        fs::write(mac.path("files/photo.docx"), with_photo).unwrap();
        let comment = br#"<w:comments><w:comment w:author="Personne Exemple"/></w:comments>"#;
        let commented = zip(&[types, core, ("word/comments.xml", comment)]);
        fs::write(mac.path("files/relu.docx"), commented).unwrap();
        fs::write(mac.path("files/film.mov"), "x").unwrap();
        fs::write(mac.path("files/coupé.png"), &png()[..40]).unwrap();

        let (packed, events) = mac.pack(&["--clean-metadata"], "");
        assert_eq!(events[1]["cleaned"], json!(["files/photo.docx"]));
        assert_eq!(
            events[1]["not_cleaned"],
            json!(["files/coupé.png", "files/film.mov", "files/relu.docx"])
        );
        let (code, events) = mac.run(
            &["receive", "--file", packed["file"].as_str().unwrap()],
            &format!("{}\n", packed["link"].as_str().unwrap()),
        );
        assert_eq!((code, &events[1]["count"]), (EXIT_OK, &json!(4)));
        let received = Path::new(events[1]["folder"].as_str().unwrap()).join("files/photo.docx");
        let mut document = zip::ZipArchive::new(File::open(received).unwrap()).unwrap();
        let mut image = Vec::new();
        document
            .by_name("word/media/image1.jpeg")
            .unwrap()
            .read_to_end(&mut image)
            .unwrap();
        assert_eq!(image, b"\xFF\xD8\xFF\xDA\0\x02\x12\xFF\xD9");
    }

    #[test]
    fn stdin_lines_leave_nothing_in_the_buffer() {
        let mut lines = Lines::new(Box::new(io::Cursor::new("un\n\nmot de passe\nfin")));
        let mut next = || match lines.next() {
            Some(Ok(line)) => Some(line.expose_secret().to_owned()),
            Some(Err(failure)) => panic!("{}", failure.message),
            None => None,
        };
        assert_eq!(next().as_deref(), Some("un"));
        assert_eq!(next().as_deref(), Some(""));
        assert_eq!(next().as_deref(), Some("mot de passe"));
        assert_eq!(next().as_deref(), Some("fin"));
        assert_eq!(next(), None);
        assert!(lines.buffer.iter().all(|byte| *byte == 0));

        let accepted = |text: Vec<u8>| Lines::new(Box::new(io::Cursor::new(text))).next();
        let longest = [vec![b'x'; MAX_LINE], b"\n".to_vec()].concat();
        assert!(accepted(longest).unwrap().is_ok());
        assert!(accepted(vec![b'x'; MAX_LINE + 1]).unwrap().is_err());
        assert!(accepted(b"\xff\n".to_vec()).unwrap().is_err());
    }

    #[test]
    fn output_inside_a_source_is_refused() {
        let mac = Mac::new();
        fs::create_dir(mac.path("files/sortie")).unwrap();
        let (output, files) = (mac.text("files/sortie"), mac.text("files"));
        let (code, events) = mac.run(&["pack", "--output-dir", &output, "--", &files], "\n");
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(events[0]["code"], "output_inside_source");
    }

    #[test]
    fn old_staging_folders_are_removed() {
        let mac = Mac::new();
        let folder = &mac.env.downloads;
        let old = filetime::FileTime::from_unix_time(1_700_000_000, 0);
        for (name, mode, aged) in [
            (".parabellum-old", 0o700, true),
            (".parabellum-recent", 0o700, false),
            (".parabellum-shared", 0o755, true),
            ("autre", 0o700, true),
        ] {
            let path = folder.join(name);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("x"), "x").unwrap();
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            if aged {
                filetime::set_file_mtime(&path, old).unwrap();
            }
        }
        let outside = mac.path("files");
        fs::write(outside.join("précieux"), "x").unwrap();
        symlink(&outside, folder.join(".parabellum-link")).unwrap();
        filetime::set_symlink_file_times(folder.join(".parabellum-link"), old, old).unwrap();
        fs::write(folder.join(".parabellum-file"), "x").unwrap();
        filetime::set_file_mtime(folder.join(".parabellum-file"), old).unwrap();

        remove_old_staging(folder);
        assert_eq!(
            entries(folder),
            [
                ".parabellum-file",
                ".parabellum-link",
                ".parabellum-recent",
                ".parabellum-shared",
                "autre"
            ]
        );
        assert_eq!(entries(&outside), ["précieux"]);
    }

    #[test]
    fn text_output() {
        let mac = Mac::new();
        fs::write(mac.path("files/a"), "a").unwrap();
        let (packed, _) = mac.pack(&[], "sésame");
        // The end of stdin does not interrupt a command without `--json`.
        let stdin = format!("{}\nsésame", packed["link"].as_str().unwrap());
        let file = packed["file"].as_str().unwrap();
        let mut out = Vec::new();
        let args = ["receive", "--file", file];
        let stdin = Box::new(io::Cursor::new(stdin.into_bytes()));
        let (code, err) = mac.execute(false, &args, stdin, &mut out);
        let out = String::from_utf8(out).unwrap();
        assert_eq!((code, err.as_str()), (EXIT_OK, ""), "{out}");
        assert!(out.contains("\n  files/a\n"), "{out}");
        assert!(out.ends_with("Non analysé : le service Parabellum ne répond pas\n"));

        let (code, err) = mac.execute(false, &args, Box::new(io::empty()), &mut Vec::new());
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(err, "parabellum : lien attendu sur l'entrée standard\n");
        assert_eq!(printable("a\x1b[2Jb\n"), "a\u{fffd}[2Jb\u{fffd}");
    }

    #[test]
    fn root_is_refused() {
        let cli = crate::Cli::try_parse_args(["parabellum", "--json", "transfer", "link"]).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Output {
            out: &mut out,
            err: &mut err,
            progress: false,
            is_root: true,
        };
        assert_eq!(crate::run(&cli, &mut io), EXIT_ERROR);
        let event: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            (&event["event"], &event["code"]),
            (&json!("error"), &json!("root"))
        );
    }

    /// Arguments are visible to every program: none may hold a link or a password.
    #[test]
    fn no_argument_holds_a_secret() {
        let parse = |args: &[&str]| {
            crate::Cli::try_parse_args(["parabellum", "transfer"].iter().chain(args))
        };
        let command = crate::Cli::command();
        let transfer = command.find_subcommand("transfer").unwrap();
        let mut found = Vec::new();
        for action in transfer.get_subcommands() {
            for arg in action.get_arguments() {
                found.push(format!("{} {}", action.get_name(), arg.get_id()));
            }
        }
        assert_eq!(
            found,
            [
                "send hours",
                "send clean_metadata",
                "send paths",
                "pack output_dir",
                "pack clean_metadata",
                "pack paths",
                "receive file",
                "receive output_dir",
            ]
        );
        assert!(parse(&["receive", "parabellum://receive#v=1"]).is_err());
        assert!(parse(&["link", "parabellum://receive#v=1"]).is_err());
        // The calls of the app.
        assert!(parse(&["send", "--hours", "72", "--clean-metadata", "--", "-x"]).is_ok());
        assert!(parse(&["pack", "--output-dir", "/d", "--", "/a", "/b"]).is_ok());
        for hours in ["0", "73"] {
            assert!(parse(&["send", "--hours", hours, "--", "/a"]).is_err());
        }
        assert!(parse(&["send"]).is_err());
    }

    #[test]
    fn events_are_those_the_app_decodes() {
        let swift = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../app/Sources/ParabellumKit/Transfer.swift"
        );
        let swift = fs::read_to_string(swift).unwrap();
        let text = String::new;
        let events = [
            Event::Sealing,
            Event::Sealed {
                bytes: 0,
                files: 0,
                skipped: vec![],
                cleaned: vec![],
                not_cleaned: vec![],
            },
            Event::Tor { percent: 0 },
            Event::Ready {
                link: text(),
                expires_at: text(),
            },
            Event::Connected,
            Event::Progress { done: 0, total: 0 },
            Event::Delivered { confirmed: true },
            Event::Expired,
            Event::Cancelled,
            Event::Packed {
                file: text(),
                link: text(),
                bytes: 0,
            },
            Event::Link { link: text() },
            Event::Opening,
            Event::PasswordRequired { retry: false },
            Event::Received {
                folder: text(),
                count: 0,
                files: vec![],
                bytes: 0,
                scan: Scan::Started { job_id: text() },
            },
            Event::Error {
                code: "",
                message: text(),
            },
        ];
        for event in events {
            let event = serde_json::to_value(event).unwrap();
            let name = event["event"].as_str().unwrap();
            assert!(swift.contains(&format!("case \"{name}\":")), "{name}");
            for (field, value) in event.as_object().unwrap() {
                assert!(swift.contains(&format!("\"{field}\"")), "{name}.{field}");
                for (field, _) in value.as_object().into_iter().flatten() {
                    assert!(swift.contains(&format!("\"{field}\"")), "{name}.{field}");
                }
            }
        }
        // Ignored by the app.
        for (event, name) in [
            (Event::Retrying, "retrying"),
            (Event::Forgotten, "forgotten"),
        ] {
            assert_eq!(serde_json::to_value(event).unwrap(), json!({"event": name}));
        }
    }

    #[test]
    fn events_of_a_direct_transfer() {
        let key = TransferKey::generate();
        let lifetime = Duration::from_secs(3600);
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let ready = ServeEvent::Ready {
            onion: onion.into(),
        };
        let Ok(Some(Event::Ready { link, expires_at })) = serve_event(ready, &key, lifetime) else {
            panic!("no link");
        };
        let link: TransferLink = link.parse().unwrap();
        assert_eq!(link.source, Source::Onion(onion.into()));
        // What `ISO8601DateFormatter` reads.
        let expiry = chrono::NaiveDateTime::parse_from_str(&expires_at, "%Y-%m-%dT%H:%M:%SZ");
        let left = expiry.unwrap().and_utc() - chrono::Utc::now();
        assert!((3590..=3600).contains(&left.num_seconds()));
        let bad = ServeEvent::Ready { onion: "x".into() };
        assert!(serve_event(bad, &key, lifetime).is_err());

        let (to_writer, received) = mpsc::channel();
        let events = Events {
            to_writer,
            last_progress: Mutex::new(None),
        };
        for done in 0..=1000 {
            events.progress(done, 1000);
        }
        // The first and the last ones, and few others.
        let progress: Vec<Event> = received.try_iter().collect();
        assert!((2..10).contains(&progress.len()));
        assert!(matches!(
            progress.last(),
            Some(Event::Progress { done: 1000, .. })
        ));
    }

    #[test]
    fn forget_deletes_the_state_of_tor() {
        let mac = Mac::new();
        // Nothing to forget yet: fine too.
        let forgotten = (EXIT_OK, vec![json!({"event": "forgotten"})]);
        assert_eq!(mac.run(&["forget"], ""), forgotten);

        let role = mac.env.tor.join("send");
        fs::create_dir_all(role.join("state")).unwrap();
        fs::write(role.join("state/guards.json"), "x").unwrap();
        // A transfer in progress holds this lock.
        let lock = File::create(role.join("lock")).unwrap();
        lock.lock().unwrap();
        let (code, events) = mac.run(&["forget"], "");
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(
            (names(&events), &events[0]["code"]),
            (vec!["error"], &json!("busy"))
        );
        assert!(role.join("state/guards.json").exists());

        // Not just closed: a program started by another test at this moment may still hold a copy of the
        // descriptor, and the lock with it.
        lock.unlock().unwrap();
        assert_eq!(mac.run(&["forget"], ""), forgotten);
        assert_eq!(entries(&mac.env.tor), [""; 0]);
    }

    #[test]
    fn tor_folder_is_private() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("Parabellum/Tor");
        assert!(tor_config(&folder).is_ok());
        assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o777, 0o700);
        fs::remove_dir(&folder).unwrap();
        symlink(root.path(), &folder).unwrap();
        let Err(failure) = tor_config(&folder) else {
            panic!("link accepted");
        };
        assert_eq!(failure.code, "tor_state");
    }
}
