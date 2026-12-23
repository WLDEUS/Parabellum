//! Daemon side of the scan worker: [`WorkerEngine`] implements [`ScanEngine`] by forwarding scans to
//! `parabellumd --scan-worker` (see the module doc of [`super`]).
//!
//! - **Who runs the worker**: the console user (so it can read what that user downloads), `nobody`
//!   when nobody is logged in. A new console user gets a new worker.
//! - **What it cannot read**: a file the worker is refused is never handed to root's parsers when the
//!   refusal could be attacker-made (`chmod 000` on one's own file): the daemon hashes it and checks
//!   the hash only. Root-owned files the worker cannot read (writing them already took root) go to the
//!   in-process engine, loaded only the first time it is needed — after the daemon checked the refusal
//!   (audit AN-2) : fichier régulier `uid 0` lu par `lstat`, dossiers du chemin verrouillés par root, bits
//!   de mode qui interdisent vraiment la lecture au worker. Un dossier, un lien ou un faux refus n'est
//!   jamais analysé en root ; un faux refus arrête le worker (voir `classify_refusal`).
//! - **Crashes**: requests of a worker that died are retried once on a fresh worker; a file that
//!   crashes it twice is reported as suspicious (`Evasion.ScannerCrash`) and never retried as root.
//!   Restarts are rate-limited ([`MAX_RESTARTS`] per [`RESTART_WINDOW`]).
//! - **Startup**: `sandbox` falls back to `user` if the Seatbelt profile cannot be applied (before any
//!   file is read), and the loader falls back to the in-process engine only if no worker starts at all.

use super::{
    read_line, write_msg, FromWorker, ToWorker, WorkerInfo, EXIT_ISOLATION_FAILED, WORKER_ARG,
};
use crate::adapters::{EngineAdapter, EngineLoaderImpl};
use crate::backends::{BackendError, ReportSink, ScanEngine, ScanOpts};
use pb_core::config::{Config, ISOLATION_SANDBOX, ISOLATION_USER};
use pb_core::model::*;
use pb_core::paths::Paths;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Engine load (YARA-X compilation on a cold cache) can take a while.
const READY_TIMEOUT: Duration = Duration::from_secs(180);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SIGNING_TIMEOUT: Duration = Duration::from_secs(180);
/// A single-file scan (a 4 GB DMG mounted and walked) may legitimately take long; beyond this the
/// worker is considered stuck, killed, and the file reported (`Evasion.ScannerCrash` after a retry).
const SCAN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const MAX_RESTARTS: usize = 6;
pub const RESTART_WINDOW: Duration = Duration::from_secs(600);

/// How scans are isolated right now (status view).
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
pub struct IsolationStatus {
    /// Requested `scan.isolation`.
    pub requested: String,
    /// Effective: `sandbox`, `user`, `off`.
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_uid: Option<u32>,
    pub restarts: u32,
    /// Files whose verdict comes from their hash only (worker refused, not root-owned).
    pub hash_only: u64,
    /// Root-owned files scanned inside the daemon.
    pub in_daemon: u64,
    /// Refus d'accès du worker démentis par les droits du fichier (audit AN-2) : worker arrêté.
    #[serde(default)]
    pub suspect_refusals: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Dernier échec de chargement du moteur « en process » (fichiers root illisibles par le worker) :
    /// posé à l'échec, effacé au prochain chargement réussi. Tant qu'il est posé, ces fichiers ne sont
    /// vérifiés que par leur empreinte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inproc_error: Option<String>,
}

static STATUS: OnceLock<Mutex<IsolationStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<IsolationStatus> {
    STATUS.get_or_init(|| {
        Mutex::new(IsolationStatus {
            requested: ISOLATION_SANDBOX.into(),
            mode: "off".into(),
            ..Default::default()
        })
    })
}

fn update_status(f: impl FnOnce(&mut IsolationStatus)) {
    f(&mut status_cell().lock().unwrap_or_else(|e| e.into_inner()));
}

/// Current isolation state.
pub fn isolation_status() -> IsolationStatus {
    status_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The loader could not start any worker: scans run in the daemon.
pub fn note_fallback(err: &BackendError) {
    update_status(|s| {
        s.mode = "off".into();
        s.worker_uid = None;
        s.message = Some(format!("analyse isolée indisponible : {err}"));
    });
}

/// The configuration a worker gets: only what the engine reads (no tokens, passwords, API keys).
pub fn worker_config(cfg: &Config) -> Config {
    Config {
        scan: cfg.scan.clone(),
        ml: cfg.ml.clone(),
        ..Config::default()
    }
}

/// `report_path` (`<file>` or `<container>!/<member>`) is one of `roots` or inside one.
pub fn path_allowed(report_path: &str, roots: &[PathBuf]) -> bool {
    let top = report_path.split("!/").next().unwrap_or(report_path);
    let p = Path::new(top);
    p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && roots.iter().any(|r| p.starts_with(r))
}

/// An error string that means "permission denied" (`os error 13` / `EPERM`).
pub fn is_permission_error(err: &str) -> bool {
    err.contains("os error 13")
        || err.contains("os error 1)")
        || err.contains("Permission denied")
        || err.contains("Operation not permitted")
}

/// Refus par les droits POSIX (`EACCES`), le seul que les bits de mode permettent de vérifier.
/// `EPERM` vient de TCC, de SIP ou d'un profil : les bits n'en disent rien.
fn is_eacces(err: &str) -> bool {
    err.contains("os error 13") || err.contains("Permission denied")
}

/// Identité du worker telle que le noyau la voit : `sandbox::drop_privileges` ne lui laisse que
/// son gid principal comme groupe.
#[derive(Debug, Clone, PartialEq)]
struct WorkerCred {
    uid: u32,
    gids: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum NodeKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Métadonnées d'un élément lues par `lstat` (jamais en suivant un lien).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Node {
    kind: NodeKind,
    uid: u32,
    gid: u32,
    mode: u32,
    /// `st_nlink` : plus d'un lien physique, le fichier a pu être relié ailleurs par un autre.
    nlink: u64,
}

impl Node {
    fn of(m: &std::fs::Metadata) -> Self {
        let t = m.file_type();
        let kind = if t.is_symlink() {
            NodeKind::Symlink
        } else if t.is_dir() {
            NodeKind::Dir
        } else if t.is_file() {
            NodeKind::File
        } else {
            NodeKind::Other
        };
        Self {
            kind,
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
            nlink: m.nlink(),
        }
    }

    /// Le worker a le bit `bit` (4 = lecture, 1 = traversée) : classe propriétaire, sinon groupe,
    /// sinon « autres », comme le noyau (la première classe qui s'applique décide). Les ACL sont
    /// ignorées : une ACL qui accorde la lecture rend le refus vrai (fichier analysé en root alors que
    /// le worker aurait pu le lire, sans danger nouveau : il est root et non modifiable) ; une ACL qui
    /// refuse la lecture d'un fichier root aux bits ouverts fait signaler le worker à tort, cas que
    /// macOS ne pose pas sur ses fichiers système. Dans le doute le fichier compte comme lisible,
    /// donc il n'est pas analysé en root.
    fn worker_has(&self, w: &WorkerCred, bit: u32) -> bool {
        if w.uid == 0 {
            return true;
        }
        let shift = if self.uid == w.uid {
            6
        } else if w.gids.contains(&self.gid) {
            3
        } else {
            0
        };
        (self.mode >> shift) & bit != 0
    }

    /// Dossier qu'aucun autre que root ne peut modifier : propriétaire root, pas d'écriture groupe ni
    /// « autres ». Le bit collant ne suffit pas : dans `/private/tmp` ou `/Users/Shared` (1777),
    /// l'utilisateur crée un fichier 000 (refus réel du worker) puis le remplace par `rename` par un
    /// lien physique vers un fichier root de son choix.
    fn locked_dir(&self) -> bool {
        self.kind == NodeKind::Dir && self.uid == 0 && self.mode & 0o022 == 0
    }
}

/// Ce que le daemon fait d'un « accès refusé » annoncé par le worker (audit AN-2).
#[derive(Debug, Clone, Copy, PartialEq)]
enum RefusalCheck {
    /// Pas un élément root (ou disparu) : traitement d'avant, empreinte seule pour un fichier.
    NotRoot { regular_file: bool },
    /// Fichier régulier root, non modifiable par groupe ni « autres », réellement illisible par le
    /// worker, dans des dossiers que seul root modifie : moteur en process.
    Verified,
    /// Dossier root : jamais parcouru en root. Le parcourir demanderait de revérifier chaque entrée
    /// et chaque sous-dossier ; un dossier système illisible par l'utilisateur reste signalé en
    /// erreur (couverture réduite assumée, voir AN-2 dans `docs/AUDIT-2026-12-21.md`).
    Dir,
    /// Lien symbolique ou fichier spécial : jamais ouvert en root.
    NotRegular,
    /// Un dossier du chemin est modifiable par un autre que root : le fichier pourrait être échangé
    /// entre la vérification et l'ouverture, et ses droits ne prouvent rien (lien physique posé par
    /// l'utilisateur, droits d'un dossier à lui changés entre-temps). Chaîne illisible : même cas.
    /// Ni analyse root ni empreinte (un lien physique vers un fichier root illisible ferait remonter
    /// son SHA-256), worker non signalé.
    UnsafeParent,
    /// Fichier root modifiable par groupe ou « autres » : son contenu ne prouve pas qu'il vient de
    /// root. Empreinte seule.
    WritableFile,
    /// Fichier root à plusieurs liens physiques : un autre nom, ailleurs, désigne le même fichier ;
    /// ni analyse root ni conclusion sur le worker. Empreinte seule (chaîne verrouillée).
    /// macOS n'a pas l'équivalent de `protected_hardlinks` : un utilisateur peut `link()` un fichier
    /// root d'un dossier qu'il traverse vers un dossier à lui (même volume). Un worker compromis peut
    /// donc obtenir `HardLinked` au lieu de `FalseRefusal` et éviter d'être signalé ; aucune
    /// élévation pour autant, puisque ni l'un ni l'autre n'est analysé en root.
    HardLinked,
    /// Le worker pouvait lire le fichier et l'a dit refusé (`EACCES`), alors que seul root peut
    /// changer ces droits (chaîne verrouillée) : worker suspect. Empreinte seule.
    FalseRefusal,
    /// Lisible selon les bits (chaîne verrouillée) mais refus `EPERM` (TCC, SIP) : rien ne permet de
    /// trancher. Empreinte seule.
    Unverifiable,
    /// Chemin canonique hors des racines de la demande (ou impossible à résoudre) : ni analyse root
    /// ni empreinte.
    OutsideRoots,
    /// Dossier parent sur un volume non fiable : non local (réseau, FUSE : uid et droits choisis par
    /// le serveur), ou, sur macOS, monté par un autre que root ou sans respect des propriétaires
    /// (image disque attachée par l'utilisateur : il y fabrique une chaîne « verrouillée » et des
    /// fichiers root ;
    /// lectures qui peuvent bloquer) : ni analyse root ni empreinte.
    RemoteVolume,
    /// Vérification trop longue (volume lent ou bloqué) ou trop de vérifications en cours : ni
    /// analyse root ni empreinte.
    Stalled,
}

impl RefusalCheck {
    /// Erreur du rapport quand l'élément n'est pas analysé en root.
    fn note(self) -> &'static str {
        match self {
            Self::Dir => "dossier refusé par le worker : non parcouru, non analysé",
            Self::NotRegular => "lien ou fichier spécial refusé par le worker : non analysé",
            Self::UnsafeParent => {
                "refus du worker sur un fichier root : parent modifiable (ou illisible), non analysé"
            }
            Self::WritableFile => {
                "refus du worker sur un fichier root modifiable par d'autres que root : non analysé en root"
            }
            Self::HardLinked => {
                "refus du worker sur un fichier root à plusieurs liens physiques : non analysé en root"
            }
            Self::FalseRefusal => "refus du worker non vérifié : non analysé en root",
            Self::Unverifiable => {
                "refus du worker non vérifiable (protection système) : non analysé en root"
            }
            Self::OutsideRoots => {
                "refus du worker sur un chemin hors de la demande une fois résolu : non analysé"
            }
            Self::RemoteVolume => {
                "refus du worker sur un volume non fiable (réseau, FUSE, image montée par l'utilisateur) : non analysé en root"
            }
            Self::Stalled => {
                "vérification du refus du worker trop longue ou saturée : non analysé en root"
            }
            Self::NotRoot { .. } | Self::Verified => "",
        }
    }

    /// Fichier régulier non analysé en root mais dont l'empreinte (bornée, `O_NOFOLLOW`, sans
    /// analyse du contenu) reste vérifiée : seulement sur une chaîne verrouillée par root.
    fn hash_only(self) -> bool {
        matches!(
            self,
            Self::WritableFile | Self::HardLinked | Self::FalseRefusal | Self::Unverifiable
        )
    }
}

/// Décision pure sur les métadonnées : `file` (lu par `lstat`), `ancestors` = dossiers de son chemin
/// canonique, de `/` au parent direct (`None` : chemin illisible), `eacces` : le worker a dit
/// `EACCES` (sinon `EPERM`).
///
/// La chaîne est vérifiée **avant** les droits : si un dossier n'est pas verrouillé par root, un
/// utilisateur a pu fabriquer le refus (lien physique vers un fichier root 0644 dans un dossier à
/// lui, `chmod 000` puis `755` sur ce dossier entre le refus et le `lstat`) ; conclure au faux refus
/// lui permettrait de faire arrêter le vrai worker. Une chaîne verrouillée, elle, ne change que par
/// root : des droits lisibles y prouvent que le refus annoncé est faux.
fn classify_refusal(
    file: &Node,
    ancestors: Option<&[Node]>,
    w: &WorkerCred,
    eacces: bool,
) -> RefusalCheck {
    match file.kind {
        NodeKind::Symlink | NodeKind::Other => return RefusalCheck::NotRegular,
        NodeKind::Dir if file.uid == 0 => return RefusalCheck::Dir,
        NodeKind::Dir => {
            return RefusalCheck::NotRoot {
                regular_file: false,
            }
        }
        NodeKind::File if file.uid != 0 => return RefusalCheck::NotRoot { regular_file: true },
        NodeKind::File => {}
    }
    let Some(ancestors) = ancestors else {
        return RefusalCheck::UnsafeParent;
    };
    if !ancestors.iter().all(Node::locked_dir) {
        return RefusalCheck::UnsafeParent;
    }
    // Ni `Verified` ni `FalseRefusal` sur un fichier à plusieurs noms (voir `HardLinked` : sur macOS
    // ce lien a pu être posé par l'utilisateur, ce cas ne prouve rien sur le worker).
    if file.nlink != 1 {
        return RefusalCheck::HardLinked;
    }
    // Le worker lit le fichier s'il traverse tous les dossiers du chemin et a le bit de lecture.
    let readable = ancestors.iter().all(|d| d.worker_has(w, 1)) && file.worker_has(w, 4);
    if readable {
        return if eacces {
            RefusalCheck::FalseRefusal
        } else {
            RefusalCheck::Unverifiable
        };
    }
    if file.mode & 0o022 != 0 {
        return RefusalCheck::WritableFile;
    }
    RefusalCheck::Verified
}

/// Résultat de [`check_refusal`].
#[derive(Debug, Clone, PartialEq)]
struct Checked {
    check: RefusalCheck,
    /// Chemin canonique (parent résolu, dernier composant jamais suivi) : le seul à ouvrir en root.
    canon: PathBuf,
    /// `st_dev` / `st_ino` relevés par le `lstat` de la vérification (0 si absent) : le moteur en
    /// process refuse un fichier ouvert dont l'identité diffère.
    dev: u64,
    ino: u64,
    /// `st_uid` du même `lstat`.
    uid: u32,
}

/// Identité `(st_dev, st_ino, st_uid)` relevée à la vérification : toute lecture root ultérieure
/// (empreinte comprise) exige le même fichier par `fstat` du descripteur ouvert. Un dossier du chemin
/// changé en lien entre-temps (`O_NOFOLLOW` ne protège que le dernier composant) mène à un autre
/// fichier, donc à un refus.
type Pin = (u64, u64, u32);

impl Checked {
    fn pin(&self) -> Pin {
        (self.dev, self.ino, self.uid)
    }
}

/// [`classify_refusal`] sur le disque : `lstat` du chemin canonique et de chacun de ses dossiers.
/// Le chemin canonique doit rester sous une des racines (canonicalisées) de la demande : un worker
/// ne peut pas faire lire par root, même pour une empreinte, un fichier atteint par un lien placé
/// dans un dossier du chemin. Tous les dossiers d'un `Verified` sont verrouillés par root :
/// personne d'autre ne peut échanger le fichier après la vérification.
///
/// `canonicalize`, `statfs` et `lstat` peuvent bloquer sur un volume FUSE ou SMB tenu par
/// l'utilisateur : tout tourne dans un fil borné ([`run_bounded`], [`CHECK_BUDGET`],
/// [`MAX_CHECKING`] vérifications en cours ou abandonnées), sinon `Stalled`.
fn check_refusal(path: &Path, roots: &[PathBuf], w: &WorkerCred, eacces: bool) -> Checked {
    let (p, r, cred) = (path.to_path_buf(), roots.to_vec(), w.clone());
    run_bounded(&CHECKING, MAX_CHECKING, CHECK_BUDGET, move || {
        check_refusal_now(&p, &r, &cred, eacces)
    })
    .unwrap_or_else(|_| Checked {
        check: RefusalCheck::Stalled,
        canon: path.to_path_buf(),
        dev: 0,
        ino: 0,
        uid: u32::MAX,
    })
}

/// Durée maximale d'une vérification de refus.
const CHECK_BUDGET: Duration = Duration::from_secs(5);
/// Vérifications de refus en cours ou abandonnées (fil bloqué) au plus.
const MAX_CHECKING: usize = 8;
static CHECKING: AtomicUsize = AtomicUsize::new(0);

/// [`check_refusal`] sans borne de temps (dans le fil borné).
fn check_refusal_now(path: &Path, roots: &[PathBuf], w: &WorkerCred, eacces: bool) -> Checked {
    let mut out = Checked {
        check: RefusalCheck::NotRoot {
            regular_file: false,
        },
        canon: path.to_path_buf(),
        dev: 0,
        ino: 0,
        uid: u32::MAX,
    };
    let parent = match (path.parent(), path.file_name()) {
        (Some(p), Some(n)) => std::fs::canonicalize(p)
            .ok()
            .inspect(|c| out.canon = c.join(n)),
        _ => None,
    };
    let Some(parent) = parent else {
        // Introuvable : rapport du worker conservé ; présent mais irrésoluble : rien en root.
        if std::fs::symlink_metadata(path).is_ok() {
            out.check = RefusalCheck::OutsideRoots;
        }
        return out;
    };
    let inside = roots
        .iter()
        .any(|r| std::fs::canonicalize(r).is_ok_and(|r| out.canon.starts_with(&r)));
    if !inside {
        out.check = RefusalCheck::OutsideRoots;
        return out;
    }
    // Volume du parent canonique avant tout `lstat` du fichier.
    if !local_path(&parent).unwrap_or(false) {
        out.check = RefusalCheck::RemoteVolume;
        return out;
    }
    let Ok(m) = std::fs::symlink_metadata(&out.canon) else {
        return out;
    };
    out.dev = m.dev();
    out.ino = m.ino();
    out.uid = m.uid();
    let ancestors: Option<Vec<Node>> = parent
        .ancestors()
        .map(|a| std::fs::symlink_metadata(a).ok().map(|m| Node::of(&m)))
        .collect::<Option<Vec<_>>>()
        .map(|mut v| {
            v.reverse();
            v
        });
    out.check = classify_refusal(&Node::of(&m), ancestors.as_deref(), w, eacces);
    out
}

/// Journal et état d'isolation d'un faux refus (le worker est arrêté par l'appelant à la fin de sa
/// demande).
fn note_suspect_refusal(path: &Path) {
    tracing::warn!(path = %path.display(), "scan worker claimed a refusal on a file it can read: worker will be stopped as suspect");
    update_status(|s| {
        s.suspect_refusals = s.suspect_refusals.saturating_add(1);
        s.message = Some(format!(
            "processus d'analyse suspect : refus d'accès démenti sur {} ; arrêté",
            path.display()
        ));
    });
}

/// Rapport d'un refus que le daemon n'analyse pas.
fn refusal_report(path: &Path, check: RefusalCheck) -> ScanReport {
    ScanReport {
        path: path.to_string_lossy().into_owned(),
        error: Some(check.note().to_string()),
        ..Default::default()
    }
}

struct Conn {
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    pending: Mutex<HashMap<u64, mpsc::Sender<FromWorker>>>,
    alive: AtomicBool,
    uid: u32,
    gid: u32,
    home: Option<PathBuf>,
    cfg_sent: Mutex<String>,
    /// From the worker's `Ready`: disk images may only be mounted under `<work_dir>/mnt`.
    work_dir: Mutex<Option<PathBuf>>,
    /// Images attached for this worker (detached if it dies), with the private copy `hdiutil` got.
    attached: Mutex<Vec<Attachment>>,
    /// Folder and bounds of the private copies of the images attached for the worker.
    copies: CopyArea,
    /// Roots of the scan requests in flight: the only images the worker may ask to attach, besides
    /// images inside its own `mnt/` (audit 2026-12, SBX-1).
    scan_roots: Mutex<HashMap<u64, Vec<PathBuf>>>,
    /// `hdiutil attach` threads running for this worker (audit 2026-12, SBX-3).
    attaching: std::sync::atomic::AtomicUsize,
    /// Vers le fil qui vérifie les empreintes avant écriture des `Clean` du worker (audit AN-9 ; le
    /// [`CleanCache`] est tenu par ce fil et par le lecteur, qui le purge à l'arrêt du worker).
    verify_tx: mpsc::SyncSender<CleanClaim>,
}

/// An image attached for the worker: its detach targets, and the copy removed once it is detached.
struct Attachment {
    targets: Vec<String>,
    copy: PrivateCopy,
}

impl Attachment {
    fn detach(self, run_as: Option<(u32, u32)>) {
        for t in &self.targets {
            if pb_engine::diskimage::hdiutil_detach(t, run_as) {
                break;
            }
        }
        self.copy.remove();
    }
}

/// Concurrent `hdiutil attach` asked by one worker (it attaches one image at a time; a flood means a
/// broken or hostile worker).
const MAX_ATTACHING: usize = 4;

/// Largest clean report a worker may store in the verdict cache.
const MAX_CACHED_REPORT: usize = 64 * 1024;
/// `CachePut` en attente du rapport du fichier qu'ils décrivent (le moteur envoie le `CachePut` juste
/// avant le `Report` du même fichier) ; au-delà, les plus anciens sont oubliés.
const MAX_CACHE_OFFERS: usize = 64;
/// Fichiers dont le daemon vérifie l'empreinte en attente ; file pleine : pas de mise en cache.
const VERIFY_QUEUE: usize = 256;
/// Clés écrites pour un worker entre deux fins normales de requête ; au-delà, plus d'écriture.
const MAX_CACHE_JOURNAL: usize = 200_000;
/// Refus journalisés en `warn` par worker (les suivants en `debug` : un worker hostile ne noie pas
/// le journal).
const MAX_CACHE_WARNINGS: usize = 20;
/// Contenu écrit à la place d'une entrée purgée : illisible comme `ScanReport`, donc un échec de
/// cache (nouvelle analyse) pour le worker comme pour le moteur root ; l'entrée vieillit et disparaît
/// avec `prune`.
const CACHE_TOMBSTONE: &str = "null";

/// Verdict `Clean` proposé par le worker, pas encore vérifié.
struct CacheOffer {
    digest: String,
    key: String,
    json: String,
}

/// Un fichier d'une requête en cours dont le worker veut mettre le verdict `Clean` en cache : le
/// daemon recalcule lui-même son empreinte avant d'écrire.
struct CleanClaim {
    path: PathBuf,
    roots: Vec<PathBuf>,
    digest: String,
    offers: Vec<CacheOffer>,
}

#[derive(Default)]
struct CacheJournal {
    keys: Vec<String>,
    /// Worker arrêté : plus aucune écriture (une vérification en file ne réécrit pas après la purge).
    closed: bool,
}

/// Cache de verdicts persistant vu du worker (audit AN-9). Ce cache est partagé avec le moteur root :
/// le worker ne peut y écrire un `Clean` que pour un fichier d'une requête en cours, et seulement si
/// l'empreinte de la clé est celle que le daemon relit lui-même sur ce fichier. Les clés écrites
/// depuis la dernière fin normale de requête sont purgées si le worker s'arrête (plantage, délai,
/// fin anormale).
#[derive(Default)]
struct CleanCache {
    offers: Mutex<VecDeque<CacheOffer>>,
    journal: Mutex<CacheJournal>,
    refused: AtomicUsize,
}

/// Empreinte SHA-256 en tête d'une clé de verdict (`<sha256>:<type>:…`, voir `pb_engine`).
fn key_digest(key: &str) -> Option<&str> {
    let d = key.split(':').next()?;
    (d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(d)
}

impl CleanCache {
    fn refuse(&self, why: &str, key: &str) {
        let shown: String = key.chars().take(80).collect();
        if self.refused.fetch_add(1, Ordering::Relaxed) < MAX_CACHE_WARNINGS {
            tracing::warn!(key = %shown, reason = why, "scan worker verdict cache write refused");
        } else {
            tracing::debug!(key = %shown, reason = why, "scan worker verdict cache write refused");
        }
    }

    /// `CachePut` du worker : gardé en attente du rapport du fichier, jamais écrit tel quel.
    fn offer(&self, key: String, report: &ScanReport, in_flight: bool) {
        if !in_flight {
            return self.refuse("aucune requête en cours", &key);
        }
        if key.len() > 512 || report.verdict != Verdict::Clean || !report.detections.is_empty() {
            return self.refuse("pas un verdict Clean valide", &key);
        }
        let Some(digest) = key_digest(&key).map(str::to_string) else {
            return self.refuse("clé sans empreinte", &key);
        };
        if report.sha256.as_deref() != Some(digest.as_str()) {
            return self.refuse("empreinte du rapport différente de la clé", &key);
        }
        let Ok(json) = serde_json::to_string(report) else {
            return;
        };
        // A clean report is a few hundred bytes: a huge one is a worker filling root's database
        // (audit 2026-12, SBX-4).
        if json.len() > MAX_CACHED_REPORT {
            return self.refuse("rapport trop gros", &key);
        }
        let mut o = self.offers.lock().unwrap_or_else(|e| e.into_inner());
        if o.len() >= MAX_CACHE_OFFERS {
            o.pop_front();
        }
        o.push_back(CacheOffer { digest, key, json });
    }

    /// `Report` du worker pour une requête en cours (`roots` : ses racines, `None` si inconnue) :
    /// les offres de même empreinte deviennent une demande de vérification.
    fn claim(&self, report: &ScanReport, roots: Option<&[PathBuf]>) -> Option<CleanClaim> {
        let h = report.sha256.as_deref()?;
        let offers: Vec<CacheOffer> = {
            let mut o = self.offers.lock().unwrap_or_else(|e| e.into_inner());
            let (mine, rest): (Vec<_>, Vec<_>) = o.drain(..).partition(|x| x.digest == h);
            o.extend(rest);
            mine
        };
        let first = offers.first()?;
        let clean = report.verdict == Verdict::Clean && report.detections.is_empty();
        let top_level = !report.path.contains("!/");
        match roots {
            Some(r) if clean && top_level && path_allowed(&report.path, r) => Some(CleanClaim {
                path: PathBuf::from(&report.path),
                roots: r.to_vec(),
                digest: h.to_string(),
                offers,
            }),
            _ => {
                self.refuse("fichier hors des requêtes en cours", &first.key);
                None
            }
        }
    }

    /// Vérifie `claim` (empreinte relue par le daemon) puis écrit ses clés et les journalise.
    fn verify(
        &self,
        claim: CleanClaim,
        w: &WorkerCred,
        store: &Mutex<Option<crate::store::Store>>,
    ) {
        if let Err(e) = verify_clean_claim(&claim.path, &claim.roots, w, &claim.digest) {
            let key = claim.offers.first().map(|o| o.key.as_str()).unwrap_or("");
            self.refuse(&format!("empreinte non confirmée ({e})"), key);
            return;
        }
        let mut j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        if j.closed {
            return;
        }
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = s.as_ref() else { return };
        for o in claim.offers {
            if j.keys.len() >= MAX_CACHE_JOURNAL {
                tracing::debug!("scan worker verdict journal full: not cached");
                break;
            }
            if s.verdict_put(&o.key, &o.json, pb_core::now_ts()).is_ok() {
                j.keys.push(o.key);
            }
        }
    }

    /// Fin normale d'une requête sans autre requête en cours : ses écritures sont acquises.
    fn settle(&self) {
        self.journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .clear();
    }

    /// Worker arrêté : neutralise les clés écrites depuis la dernière fin normale de requête et
    /// refuse toute écriture ultérieure. Renvoie le nombre de clés purgées.
    fn purge(&self, store: &Mutex<Option<crate::store::Store>>) -> usize {
        let keys = {
            let mut j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
            j.closed = true;
            std::mem::take(&mut j.keys)
        };
        self.offers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if keys.is_empty() {
            return 0;
        }
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = s.as_ref() else { return 0 };
        let now = pb_core::now_ts();
        keys.iter()
            .filter(|k| s.verdict_put(k, CACHE_TOMBSTONE, now).is_ok())
            .count()
    }
}

/// Chemin absolu, sans lien, à ouvrir composant par composant pour vérifier `path` : la racine de
/// requête qui le contient (choisie par le daemon) résolue par `canonicalize`, puis la suite écrite
/// par le worker, faite seulement de noms (ni `.`, ni `..`). Une racine qui est le fichier même
/// (`ScanFile`) : son dossier résolu, puis son nom.
fn claim_target(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    use std::path::Component;
    let root = roots
        .iter()
        .find(|r| path.starts_with(r))
        .ok_or("hors des racines de la requête")?;
    let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err("chemin non normalisé".into());
    }
    let canon = |p: &Path| std::fs::canonicalize(p).map_err(|e| e.to_string());
    if rel.as_os_str().is_empty() {
        let name = root.file_name().ok_or("chemin sans nom")?;
        let parent = root.parent().ok_or("chemin sans dossier")?;
        Ok(canon(parent)?.join(name))
    } else {
        Ok(canon(root)?.join(rel))
    }
}

/// Ouvre `target` (absolu) en descendant depuis `/` : chaque dossier par `openat(O_DIRECTORY |
/// O_NOFOLLOW)` sur le descripteur du précédent, traversable par le worker d'après son `fstat`
/// (comme `classify_refusal`), puis le fichier par `openat(O_NOFOLLOW | O_NONBLOCK)`, lisible par le
/// worker. Un lien planté dans n'importe quel composant fait échouer l'ouverture (`ELOOP` /
/// `ENOTDIR`) : root ne lit jamais un fichier que le worker ne pourrait pas lire lui-même, ni hors
/// du chemin vérifié.
fn open_as_worker_could(target: &Path, w: &WorkerCred) -> std::io::Result<std::fs::File> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let denied = |what: &str| Error::new(ErrorKind::PermissionDenied, what.to_string());
    let openat = |dir: Option<&std::fs::File>, name: &[u8], flags: i32| {
        let c = std::ffi::CString::new(name).map_err(|_| Error::from(ErrorKind::InvalidInput))?;
        let base = dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd());
        // SAFETY: chaîne C valide terminée par NUL ; `base` est un descripteur ouvert (emprunté) ou
        // `AT_FDCWD` (jamais utilisé avec un nom relatif ici : le premier nom est `/`).
        let fd = unsafe { libc::openat(base, c.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `fd` vient d'être ouvert et n'appartient à personne d'autre.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    };
    let mut comps = target.components();
    if comps.next() != Some(Component::RootDir) {
        return Err(Error::from(ErrorKind::InvalidInput));
    }
    let names: Vec<&[u8]> = comps
        .map(|c| match c {
            Component::Normal(n) => Ok(n.as_bytes()),
            _ => Err(Error::from(ErrorKind::InvalidInput)),
        })
        .collect::<std::io::Result<_>>()?;
    let (last, dirs) = names
        .split_last()
        .ok_or_else(|| Error::from(ErrorKind::InvalidInput))?;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let mut dir = openat(None, b"/", dir_flags)?;
    for name in dirs.iter().copied().map(Some).chain([None]) {
        let node = Node::of(&dir.metadata()?);
        if node.kind != NodeKind::Dir || !node.worker_has(w, 1) {
            return Err(denied("dossier non traversable par le worker"));
        }
        match name {
            Some(n) => dir = openat(Some(&dir), n, dir_flags)?,
            None => break,
        }
    }
    let f = openat(
        Some(&dir),
        last,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    let node = Node::of(&f.metadata()?);
    if node.kind != NodeKind::File || !node.worker_has(w, 4) {
        return Err(denied("fichier illisible par le worker"));
    }
    Ok(f)
}

/// Le fichier `path` (rapporté par le worker) est sous une des `roots`, atteint sans lien par des
/// dossiers que le worker traverse, lisible par lui, et son SHA-256 relu par le daemon depuis ce
/// descripteur (volume local, taille bornée) vaut `digest`. Descente et lecture dans le fil borné
/// des hachages ([`bounded_hash`]) : un volume qui bloque ne fige pas le fil appelant.
fn verify_clean_claim(
    path: &Path,
    roots: &[PathBuf],
    w: &WorkerCred,
    digest: &str,
) -> Result<(), String> {
    let (path, roots, w) = (path.to_path_buf(), roots.to_vec(), w.clone());
    let fb = bounded_hash(HASH_FALLBACK_BUDGET, move || {
        let mut fb = Fallback {
            size: 0,
            dir: false,
            sha: Ok(String::new()),
        };
        fb.sha = claim_target(&path, &roots)
            .map_err(std::io::Error::other)
            .and_then(|t| open_as_worker_could(&t, &w))
            .and_then(|f| hash_opened(f, HASH_FALLBACK_BUDGET, None, &mut fb.size, &mut fb.dir));
        fb
    });
    match fb.sha {
        Ok(h) if h == digest => Ok(()),
        Ok(_) => Err("contenu différent de la clé".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Work folder announced by the worker: `<tmp>/parabellum-scan-<uid>-<id>` and nothing else
/// (audit 2026-12, SBX-2: a worker could otherwise move the allowed mount root anywhere).
pub fn work_dir_ok(dir: &Path, uid: u32) -> bool {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    let prefix = format!("parabellum-scan-{uid}-");
    dir.parent() == Some(base.as_path())
        && dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.len() > prefix.len()
                && n.starts_with(&prefix)
                && n[prefix.len()..].bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// An image the worker may have attached: inside a root of a request in flight, or inside its `mnt/`
/// (an image found in an image).
pub fn attach_allowed(image: &Path, roots: &[PathBuf], mount_root: &Path) -> bool {
    use std::path::Component;
    // `starts_with` compares components as written: only a normalised path can be trusted to it.
    if !image
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return false;
    }
    // Une image est un fichier : elle se compare telle quelle aux racines du scan.
    image.is_absolute()
        && (image.starts_with(mount_root) || roots.iter().any(|r| image.starts_with(r)))
}

/// Bounds of the private copies made for one worker (an APFS clone shares the blocks of the source
/// and is not counted).
#[derive(Debug, Clone, Copy)]
pub struct CopyLimits {
    /// Largest image copied: beyond it the attach is refused, an image is never truncated.
    pub max_file: u64,
    /// Total size of the copies held at once for one worker.
    pub max_total: u64,
    /// Free space that must remain on the destination volume once the copy is made.
    pub free_margin: u64,
    /// Try an APFS clone first (free and unbounded); `false` always makes a bounded copy.
    pub clone: bool,
}

/// Production bounds: 8 GiB per image, 16 GiB at once, 2 GiB left free on the volume.
pub const COPY_LIMITS: CopyLimits = CopyLimits {
    max_file: 8 << 30,
    max_total: 16 << 30,
    free_margin: 2 << 30,
    clone: true,
};

/// Images attached at once for one worker, attaches in progress included.
const MAX_ATTACHED: usize = 8;

/// Refuses a new attach when `attached` images plus `in_flight` attaches (the new one included)
/// exceed [`MAX_ATTACHED`].
fn attach_slots_ok(attached: usize, in_flight: usize) -> Result<(), String> {
    if attached.saturating_add(in_flight) > MAX_ATTACHED {
        return Err(format!(
            "trop d'images montées pour l'analyse en cours (limite {MAX_ATTACHED})"
        ));
    }
    Ok(())
}

/// `CLONE_NOOWNERCOPY` (`<sys/clonefile.h>`): the clone belongs to the daemon, not to the source's owner.
#[cfg(target_os = "macos")]
const CLONE_NOOWNERCOPY: u32 = 0x0002;

#[cfg(target_os = "macos")]
mod darwin {
    use libc::{c_int, c_void, gid_t, uid_t};
    /// `KAUTH_UID_NONE` / `KAUTH_GID_NONE` (`<sys/kauth.h>`): back to the process credentials.
    pub const KAUTH_UID_NONE: uid_t = !0 - 100;
    pub const KAUTH_GID_NONE: gid_t = !0 - 100;
    extern "C" {
        pub fn pthread_setugid_np(uid: uid_t, gid: gid_t) -> c_int;
        pub fn acl_init(count: c_int) -> *mut c_void;
        pub fn acl_set_fd(fd: c_int, acl: *mut c_void) -> c_int;
        pub fn acl_free(obj: *mut c_void) -> c_int;
    }
}

/// Root-owned folder (0711) holding the private copies of the images attached for the worker. Under
/// the daemon's root, outside the worker's work folder, on the volume of the user's files when the
/// layout allows it (so the copy is an APFS clone).
pub fn attach_copies_dir(paths: &Paths) -> PathBuf {
    paths.root.join("attach")
}

/// Bytes of the (non-cloned) copies of one worker: held until removed, and not yet written (the
/// volume's free space does not show them yet).
#[derive(Debug, Default)]
struct CopyBudget {
    held: u64,
    pending: u64,
}

/// Reserves `len` bytes on `b` for a copy, given `free` bytes free now on the destination volume:
/// the copies not yet written count against that space, every copy held against `max_total`.
fn reserve_copy(
    b: &mut CopyBudget,
    limits: &CopyLimits,
    len: u64,
    free: u64,
) -> Result<(), String> {
    let needed = b
        .pending
        .saturating_add(len)
        .saturating_add(limits.free_margin);
    if free < needed {
        return Err(format!(
            "espace libre insuffisant pour copier l'image ({len} octets, {free} libres, {} en cours, marge {})",
            b.pending, limits.free_margin
        ));
    }
    match b.held.checked_add(len) {
        Some(t) if t <= limits.max_total => {}
        _ => {
            return Err(format!(
                "trop de copies d'images en cours ({} octets, limite {})",
                b.held, limits.max_total
            ))
        }
    }
    b.held += len;
    b.pending += len;
    Ok(())
}

/// Where the copies of one worker go, their bounds, and the bytes they hold now.
#[derive(Debug)]
pub struct CopyArea {
    pub base: PathBuf,
    pub limits: CopyLimits,
    budget: Arc<Mutex<CopyBudget>>,
}

impl CopyArea {
    pub fn new(base: PathBuf, limits: CopyLimits) -> Self {
        Self {
            base,
            limits,
            budget: Arc::new(Mutex::new(CopyBudget::default())),
        }
    }

    /// Bytes of the (non-cloned) copies held now.
    pub fn used(&self) -> u64 {
        self.budget.lock().unwrap_or_else(|e| e.into_inner()).held
    }
}

/// Bytes reserved for a copy being written: given back to `pending` once written or abandoned.
struct PendingWrite<'a> {
    budget: &'a Mutex<CopyBudget>,
    len: u64,
}

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        let mut b = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        b.pending = b.pending.saturating_sub(self.len);
    }
}

/// Clears the BSD flags of `path` (not followed) so that it can be removed; nothing to do elsewhere.
fn clear_flags(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: `c` is a NUL-terminated path.
            unsafe { libc::lchflags(c.as_ptr(), 0) };
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
}

/// Removes the copies left by a previous run (daemon stopped while an image was attached).
fn purge_private_copies(base: &Path) {
    let Ok(rd) = std::fs::read_dir(base) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let r = match e.file_type() {
            Ok(t) if t.is_dir() => {
                if let Ok(inner) = std::fs::read_dir(&p) {
                    for f in inner.flatten() {
                        clear_flags(&f.path());
                    }
                }
                clear_flags(&p);
                std::fs::remove_dir_all(&p)
            }
            _ => {
                clear_flags(&p);
                std::fs::remove_file(&p)
            }
        };
        if let Err(err) = r {
            tracing::warn!(path = %p.display(), error = %err, "stale attach copy not removed");
        }
    }
}

/// Copy of an image made by the daemon for `hdiutil`, in its own root-owned folder: removed with its
/// folder when dropped (detach, failed attach, worker stopped), its bytes given back to the area.
#[derive(Debug)]
pub struct PrivateCopy {
    dir: PathBuf,
    file: PathBuf,
    reserved: u64,
    budget: Arc<Mutex<CopyBudget>>,
}

impl PrivateCopy {
    /// Path handed to `hdiutil` (never the one the worker sent).
    pub fn path(&self) -> &Path {
        &self.file
    }

    /// Removes the copy and its folder.
    pub fn remove(self) {}
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        clear_flags(&self.file);
        match std::fs::remove_file(&self.file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(path = %self.file.display(), error = %e, "attach copy not removed")
            }
        }
        if let Err(e) = std::fs::remove_dir(&self.dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %self.dir.display(), error = %e, "attach copy folder not removed");
            }
        }
        if self.reserved > 0 {
            let mut b = self.budget.lock().unwrap_or_else(|e| e.into_inner());
            b.held = b.held.saturating_sub(self.reserved);
        }
    }
}

/// Opens the image read-only, final component not followed, never as a terminal nor blocking.
/// With `as_user` and a root daemon, the open is made on a dedicated thread carrying the worker's
/// uid / gid: the daemon reads nothing the worker could not open itself.
fn open_source(image: &Path, as_user: Option<(u32, u32)>) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let open = || {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(image)
    };
    let Some((uid, gid)) = as_user else {
        return open();
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return open();
    }
    std::thread::scope(|s| {
        // This thread only opens the file, then ends with the identity it took.
        s.spawn(|| {
            become_on_this_thread(uid, gid)?;
            let r = open();
            restore_on_this_thread();
            r
        })
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("ouverture de l'image interrompue")))
    })
}

/// Gives the calling thread (and only it) the file-access identity `uid` / `gid`.
fn become_on_this_thread(uid: u32, gid: u32) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: per-thread credentials; the thread is dedicated to one open and restored after.
        if unsafe { darwin::pthread_setugid_np(uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the raw setgroups syscall, setfsgid and setfsuid only change the calling thread
        // (the glibc setgroups wrapper would change the whole process); passing an invalid id
        // (`u32::MAX`) to setfsgid / setfsuid changes nothing and returns the current one.
        let ok = unsafe {
            if libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::setfsgid(gid);
            libc::setfsuid(uid);
            libc::setfsgid(u32::MAX) as u32 == gid && libc::setfsuid(u32::MAX) as u32 == uid
        };
        if !ok {
            return Err(std::io::Error::other("identité de lecture refusée"));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (uid, gid);
        Err(std::io::Error::other(
            "identité de lecture indisponible sur ce système",
        ))
    }
}

/// Back to the process credentials on the calling thread (macOS). Elsewhere nothing: the dedicated
/// thread ends with the identity it took and serves nothing else.
fn restore_on_this_thread() {
    #[cfg(target_os = "macos")]
    // SAFETY: KAUTH_UID_NONE / KAUTH_GID_NONE drop the per-thread credentials.
    unsafe {
        darwin::pthread_setugid_np(darwin::KAUTH_UID_NONE, darwin::KAUTH_GID_NONE);
    }
}

/// Path of an open file as the kernel resolved it.
fn open_file_path(f: &std::fs::File) -> Result<PathBuf, String> {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes (NUL included) into `buf`, which is larger.
        let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
        if r == -1 {
            return Err(format!(
                "chemin de l'image introuvable : {}",
                std::io::Error::last_os_error()
            ));
        }
        let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n])))
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
            .map_err(|e| format!("chemin de l'image introuvable : {e}"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = f.as_raw_fd();
        Err("chemin de l'image introuvable sur ce système".into())
    }
}

/// [`attach_allowed`] for the path the kernel gave for the opened image. The roots and the mount
/// root are also compared resolved (`/tmp` is `/private/tmp` once resolved on macOS).
fn real_path_allowed(real: &Path, roots: &[PathBuf], mount_root: &Path) -> bool {
    let all = resolved_roots(roots);
    resolved_mounts(mount_root)
        .iter()
        .any(|m| attach_allowed(real, &all, m))
}

/// The scan roots as given and as resolved (`/tmp` → `/private/tmp`).
fn resolved_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = roots.to_vec();
    all.extend(roots.iter().filter_map(|r| std::fs::canonicalize(r).ok()));
    all
}

/// `mount_root` as given and with only its grand-parent resolved: the work folder and its `mnt`
/// belong to the worker, so they are compared as written, never followed.
fn resolved_mounts(mount_root: &Path) -> Vec<PathBuf> {
    let mut mounts = vec![mount_root.to_path_buf()];
    let resolved = (|| {
        let mnt = mount_root.file_name()?;
        let work = mount_root.parent()?;
        let base = std::fs::canonicalize(work.parent()?).ok()?;
        Some(base.join(work.file_name()?).join(mnt))
    })();
    mounts.extend(resolved);
    mounts
}

/// Creates (or checks) the folder of the private copies: a real folder of the daemon's user, 0711.
fn ensure_copies_dir(base: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o711).create(base) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("dossier des copies d'images : {e}")),
    }
    let m = std::fs::symlink_metadata(base)
        .map_err(|e| format!("dossier des copies d'images : {e}"))?;
    // SAFETY: geteuid has no preconditions.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        return Err("dossier des copies d'images refusé".into());
    }
    std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o711))
        .map_err(|e| format!("dossier des copies d'images : {e}"))
}

/// Extension kept on the copy (`hdiutil` reads some formats by their name), ASCII and short only.
fn copy_name(image: &Path) -> String {
    match image.extension().and_then(|e| e.to_str()) {
        Some(e)
            if !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            format!("image.{e}")
        }
        _ => "image".into(),
    }
}

/// Places the content of the open image `src` at `copy.file`: an APFS clone made from the descriptor
/// on macOS, otherwise (other volume, other file system, other system) a copy from the same
/// descriptor, within the bounds of `area` (size, total held, free space), its bytes reserved on
/// `copy` until it is dropped.
fn place_copy(
    src: &std::fs::File,
    src_len: u64,
    copy: &mut PrivateCopy,
    area: &CopyArea,
) -> Result<(), String> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let dirf = std::fs::File::open(&copy.dir).map_err(|e| format!("dossier de la copie : {e}"))?;
    #[cfg(target_os = "macos")]
    if area.limits.clone {
        use std::os::unix::ffi::OsStrExt;
        let name = copy.file.file_name().unwrap_or_default();
        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| "nom de copie invalide")?;
        // SAFETY: both descriptors are open for the duration of the call; `cname` is NUL-terminated.
        let r = unsafe {
            libc::fclonefileat(
                src.as_raw_fd(),
                dirf.as_raw_fd(),
                cname.as_ptr(),
                CLONE_NOOWNERCOPY,
            )
        };
        if r == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::EXDEV) | Some(libc::ENOTSUP)) {
            return Err(format!("clone de l'image : {e}"));
        }
    }
    let lim = area.limits;
    if src_len > lim.max_file {
        return Err(format!(
            "image trop grande pour être copiée ({src_len} octets, limite {})",
            lim.max_file
        ));
    }
    // Free space and reservation under the same lock: concurrent copies see each other's bytes.
    let pending = {
        let mut b = area.budget.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: an all-zero statvfs is a valid out-parameter.
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `dirf` is open and `vfs` is a valid statvfs to fill.
        if unsafe { libc::fstatvfs(dirf.as_raw_fd(), &mut vfs) } != 0 {
            return Err(format!(
                "espace libre inconnu pour la copie : {}",
                std::io::Error::last_os_error()
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        let free = (vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64);
        reserve_copy(&mut b, &lim, src_len, free)?;
        copy.reserved = src_len;
        PendingWrite {
            budget: &area.budget,
            len: src_len,
        }
    };
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&copy.file)
        .map_err(|e| format!("copie de l'image : {e}"))?;
    let mut reader = src.take(src_len.saturating_add(1));
    let n = std::io::copy(&mut reader, &mut out).map_err(|e| format!("copie de l'image : {e}"))?;
    if n != src_len {
        return Err("l'image a changé pendant la copie".into());
    }
    // Written to the volume: its free space now shows the copy.
    out.sync_all()
        .map_err(|e| format!("copie de l'image : {e}"))?;
    drop(pending);
    Ok(())
}

/// Resets what a clone may carry over from its source (BSD flags, ACL) on the placed file.
fn reset_placed(placed: &std::fs::File) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let fd = placed.as_raw_fd();
        // SAFETY: `fd` is open for the duration of the calls; the ACL is freed after use.
        unsafe {
            if libc::fchflags(fd, 0) != 0 {
                return Err(format!(
                    "copie de l'image : {}",
                    std::io::Error::last_os_error()
                ));
            }
            let acl = darwin::acl_init(0);
            if acl.is_null() {
                return Err("copie de l'image : ACL vide indisponible".into());
            }
            let r = darwin::acl_set_fd(fd, acl);
            let e = std::io::Error::last_os_error();
            darwin::acl_free(acl);
            if r != 0
                && !matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP)
                )
            {
                return Err(format!("copie de l'image : {e}"));
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = placed;
    Ok(())
}

/// Opens `image` with the worker's identity `as_user` (final component not followed), checks the
/// opened file (regular file, kernel path inside `roots` or `mount_root`, a single name when it lies
/// in the work folder), then copies it from the same descriptor into a fresh root-owned 0711 folder
/// of `area` (file 0400, owned by `as_user` when the daemon is root). The returned copy is what
/// `hdiutil` gets: what the worker does to `image` afterwards changes nothing.
pub fn private_copy(
    image: &Path,
    roots: &[PathBuf],
    mount_root: &Path,
    area: &CopyArea,
    as_user: Option<(u32, u32)>,
) -> Result<PrivateCopy, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let src = open_source(image, as_user).map_err(|e| format!("image illisible : {e}"))?;
    let meta = src
        .metadata()
        .map_err(|e| format!("image illisible : {e}"))?;
    if !meta.file_type().is_file() {
        return Err("l'image n'est pas un fichier ordinaire".into());
    }
    let real = open_file_path(&src)?;
    if !real_path_allowed(&real, roots, mount_root) {
        return Err("image hors de l'analyse en cours".into());
    }
    // Un fichier du dossier de travail (images montées comprises) n'a qu'un seul nom.
    if resolved_mounts(mount_root)
        .iter()
        .any(|m| real.starts_with(m))
        && meta.nlink() != 1
    {
        return Err("image hors de l'analyse en cours".into());
    }
    ensure_copies_dir(&area.base)?;
    let dir = area.base.join(uuid::Uuid::new_v4().simple().to_string());
    std::fs::DirBuilder::new()
        .mode(0o711)
        .create(&dir)
        .map_err(|e| format!("dossier de la copie : {e}"))?;
    let mut copy = PrivateCopy {
        file: dir.join(copy_name(&real)),
        dir,
        reserved: 0,
        budget: area.budget.clone(),
    };
    std::fs::set_permissions(&copy.dir, std::fs::Permissions::from_mode(0o711))
        .map_err(|e| format!("dossier de la copie : {e}"))?;
    place_copy(&src, meta.len(), &mut copy, area)?;
    let placed = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&copy.file)
        .map_err(|e| format!("copie de l'image : {e}"))?;
    if !placed
        .metadata()
        .map_err(|e| format!("copie de l'image : {e}"))?
        .file_type()
        .is_file()
    {
        return Err("copie de l'image invalide".into());
    }
    reset_placed(&placed)?;
    // SAFETY: geteuid has no preconditions.
    if let (Some((uid, gid)), 0) = (as_user, unsafe { libc::geteuid() }) {
        std::os::unix::fs::fchown(&placed, Some(uid), Some(gid))
            .map_err(|e| format!("copie de l'image : {e}"))?;
    }
    placed
        .set_permissions(std::fs::Permissions::from_mode(0o400))
        .map_err(|e| format!("copie de l'image : {e}"))?;
    Ok(copy)
}

impl Conn {
    /// uid / groupes de ce worker tels que le noyau les voit : `sandbox::drop_privileges` ne lui
    /// laisse que son gid principal.
    fn cred(&self) -> WorkerCred {
        WorkerCred {
            uid: self.uid,
            gids: vec![self.gid],
        }
    }

    fn run_as(&self) -> Option<(u32, u32)> {
        // SAFETY: geteuid has no preconditions.
        (unsafe { libc::geteuid() } == 0).then_some((self.uid, self.gid))
    }

    /// `hdiutil attach` for the worker, as its user, outside its sandbox.
    fn attach_for_worker(
        &self,
        image: &Path,
        mount_root: &Path,
    ) -> Result<pb_engine::diskimage::DiskMount, String> {
        let expected = self
            .work_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|w| w.join("mnt"));
        if expected.as_deref() != Some(mount_root) {
            return Err("point de montage refusé".into());
        }
        if !image.is_absolute()
            || image
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("chemin d'image refusé".into());
        }
        let roots: Vec<PathBuf> = self
            .scan_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flatten()
            .cloned()
            .collect();
        if !attach_allowed(image, &roots, mount_root) {
            return Err("image hors de l'analyse en cours".into());
        }
        // `hdiutil` gets a copy the daemon made from the file it opened and checked itself, never the
        // worker's path (dropped, hence removed, on every error below).
        let held = self
            .attached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        attach_slots_ok(held, self.attaching.load(Ordering::SeqCst))?;
        let copy = private_copy(image, &roots, mount_root, &self.copies, self.run_as())?;
        let m = pb_engine::diskimage::hdiutil_attach(
            copy.path(),
            mount_root,
            self.run_as(),
            self.home.as_deref(),
            None,
        )?;
        if m.mounts.iter().any(|p| !p.starts_with(mount_root)) {
            Attachment {
                targets: m.detach_targets(),
                copy,
            }
            .detach(self.run_as());
            return Err("point de montage inattendu".into());
        }
        self.attached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Attachment {
                targets: m.detach_targets(),
                copy,
            });
        Ok(m)
    }

    /// Detach an image this worker had attached (any of its targets names it), then remove its copy.
    fn detach_for_worker(&self, target: &str) {
        let att = {
            let mut a = self.attached.lock().unwrap_or_else(|e| e.into_inner());
            match a.iter().position(|s| s.targets.iter().any(|t| t == target)) {
                Some(i) => a.remove(i),
                None => return,
            }
        };
        att.detach(self.run_as());
    }

    fn detach_all(&self) {
        let all = std::mem::take(&mut *self.attached.lock().unwrap_or_else(|e| e.into_inner()));
        for att in all {
            att.detach(self.run_as());
        }
    }
}

impl Conn {
    fn send(&self, msg: &ToWorker) -> Result<(), String> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err("processus d'analyse arrêté".into());
        }
        match msg {
            ToWorker::ScanFile { id, path, .. } => {
                self.scan_roots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(*id, vec![path.clone()]);
            }
            ToWorker::ScanTree { id, roots, .. } => {
                self.scan_roots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(*id, roots.clone());
            }
            _ => {}
        }
        let mut w = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        write_msg(&mut *w, msg).map_err(|e| {
            self.alive.store(false, Ordering::SeqCst);
            format!("processus d'analyse injoignable : {e}")
        })
    }

    fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let mut c = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = c.kill();
        let _ = c.wait();
    }

    fn register(&self, id: u64) -> mpsc::Receiver<FromWorker> {
        let (tx, rx) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        rx
    }

    fn unregister(&self, id: u64) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.scan_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let c = self.child.get_mut().unwrap_or_else(|e| e.into_inner());
        let _ = c.kill();
        let _ = c.wait();
        self.detach_all();
    }
}

/// Everything the reader thread needs besides the connection.
#[derive(Clone)]
struct Shared {
    store: Arc<Mutex<Option<crate::store::Store>>>,
}

enum Outcome {
    Reports,
    /// The worker died (or stopped answering) during the request.
    Crashed(String),
    Failed(String),
}

/// A lazily loaded value dropped after `idle` without use (the in-daemon engine, like clamd).
///
/// Après un échec de chargement, aucun nouvel essai avant `retry_after` (le chargement se fait sous le
/// verrou : sans ce délai, chaque fichier root d'une analyse complète relancerait une compilation).
struct IdleSlot<T> {
    inner: Mutex<SlotInner<T>>,
}

struct SlotInner<T> {
    value: Option<T>,
    last_used: Option<Instant>,
    idle: Duration,
    last_failure: Option<Instant>,
}

impl<T> Default for IdleSlot<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(SlotInner {
                value: None,
                last_used: None,
                idle: Duration::from_secs(600),
                last_failure: None,
            }),
        }
    }
}

impl<T: Clone> IdleSlot<T> {
    /// The value (loaded on demand); counts as a use. `None` if the load fails or if the last failure
    /// is more recent than `retry_after` at `now` (no new attempt then). The isolation status carries
    /// the failure (`inproc_error`) until a load succeeds.
    fn get_or_load_at(
        &self,
        now: Instant,
        idle: Duration,
        retry_after: Duration,
        load: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.idle = idle;
        if g.value.is_none() {
            if g.last_failure
                .is_some_and(|t| now.saturating_duration_since(t) < retry_after)
            {
                return None;
            }
            match load() {
                Ok(v) => {
                    g.value = Some(v);
                    g.last_failure = None;
                    update_status(|s| s.inproc_error = None);
                }
                Err(e) => {
                    g.last_failure = Some(now);
                    update_status(|s| {
                        s.inproc_error = Some(format!(
                            "moteur en process indisponible ({e}) : fichiers root illisibles par l'analyse isolée vérifiés par empreinte seulement"
                        ));
                    });
                }
            }
        }
        if g.value.is_some() {
            g.last_used = Some(now);
        }
        g.value.clone()
    }

    /// The value if loaded; does not count as a use.
    fn peek(&self) -> Option<T> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .value
            .clone()
    }
}

impl<U> IdleSlot<Arc<U>> {
    /// Drops the value if unused for `idle` at `now` and no clone is alive (an analysis in
    /// progress keeps it). Returns whether it was dropped.
    fn reap_at(&self, now: Instant) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.value.as_ref().is_some_and(|v| Arc::strong_count(v) > 1) {
            // Long analysis still running: counts as use.
            g.last_used = Some(now);
            return false;
        }
        let expired = g.value.is_some()
            && g.last_used
                .is_none_or(|t| now.saturating_duration_since(t) >= g.idle);
        if expired {
            g.value = None;
            g.last_used = None;
        }
        expired
    }
}

fn spawn_inproc_reaper(slot: std::sync::Weak<IdleSlot<Arc<EngineAdapter>>>) {
    std::thread::Builder::new()
        .name("inproc-engine-reaper".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(30));
            let Some(s) = slot.upgrade() else { break };
            if s.reap_at(Instant::now()) {
                tracing::info!("in-daemon engine unloaded (idle)");
            }
        })
        .ok();
}

/// [`ScanEngine`] backed by the unprivileged worker.
pub struct WorkerEngine {
    paths: Paths,
    exe: PathBuf,
    /// Effective mode for new workers (`sandbox` may have been downgraded to `user`).
    mode: Mutex<String>,
    conn: Mutex<Option<Arc<Conn>>>,
    restarts: Mutex<VecDeque<Instant>>,
    info: Mutex<WorkerInfo>,
    shared: Shared,
    allowlist: Mutex<Vec<String>>,
    inproc: Arc<IdleSlot<Arc<EngineAdapter>>>,
    next_id: AtomicU64,
}

fn worker_ids() -> (u32, u32, Option<PathBuf>) {
    // SAFETY: geteuid / getegid have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if euid != 0 {
        return (euid, egid, std::env::var_os("HOME").map(PathBuf::from));
    }
    if let Some(u) = pb_monitor::console_user().filter(|u| u.uid != 0) {
        return (u.uid, u.gid, Some(u.home));
    }
    // Nobody logged in.
    match crate::clamd::nobody_ids() {
        Some((u, g)) => (u, g, None),
        None => (u32::MAX - 1, u32::MAX - 1, None),
    }
}

static WORKER_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Tests: the `parabellumd` binary to start as worker (default: the running executable).
pub fn set_worker_exe(path: impl Into<PathBuf>) {
    let _ = WORKER_EXE.set(path.into());
}

impl WorkerEngine {
    /// Starts the first worker (blocking until it has loaded the engine).
    pub fn start(paths: &Paths, cfg: &Config) -> Result<Self, BackendError> {
        let exe = match WORKER_EXE.get() {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| {
                BackendError::Failed(format!("binaire du daemon introuvable : {e}"))
            })?,
        };
        let requested = cfg.scan.isolation.clone();
        let mode = if requested == ISOLATION_SANDBOX && !cfg!(target_os = "macos") {
            ISOLATION_USER.to_string()
        } else {
            requested.clone()
        };
        let w = Self {
            paths: paths.clone(),
            exe,
            mode: Mutex::new(mode),
            conn: Mutex::new(None),
            restarts: Mutex::new(VecDeque::new()),
            info: Mutex::new(WorkerInfo::default()),
            shared: Shared {
                store: Arc::new(Mutex::new(None)),
            },
            allowlist: Mutex::new(Vec::new()),
            inproc: Arc::new(IdleSlot::default()),
            next_id: AtomicU64::new(1),
        };
        update_status(|s| {
            s.requested = requested;
            s.message = None;
        });
        spawn_inproc_reaper(Arc::downgrade(&w.inproc));
        purge_private_copies(&attach_copies_dir(paths));
        let c = w.spawn(cfg).map_err(BackendError::Failed)?;
        *w.conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
        Ok(w)
    }

    fn spawn(&self, cfg: &Config) -> Result<Arc<Conn>, String> {
        let mode = self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match self.spawn_mode(cfg, &mode) {
            Ok(c) => Ok(c),
            Err((code, e)) if code == Some(EXIT_ISOLATION_FAILED) && mode == ISOLATION_SANDBOX => {
                tracing::error!(error = %e, "Seatbelt profile refused: worker runs unprivileged without it");
                *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = ISOLATION_USER.into();
                update_status(|s| {
                    s.message = Some(format!(
                        "profil Seatbelt refusé ({e}) : analyse non privilégiée sans bac à sable"
                    ));
                });
                self.spawn_mode(cfg, ISOLATION_USER).map_err(|(_, e)| e)
            }
            Err((_, e)) => Err(e),
        }
    }

    fn spawn_mode(&self, cfg: &Config, mode: &str) -> Result<Arc<Conn>, (Option<i32>, String)> {
        let (uid, gid, home) = worker_ids();
        let mut cmd = Command::new(&self.exe);
        cmd.arg(WORKER_ARG)
            .arg("--uid")
            .arg(uid.to_string())
            .arg("--gid")
            .arg(gid.to_string())
            .arg("--isolation")
            .arg(mode)
            .arg("--root")
            .arg(&self.paths.root);
        if let Some(s) = crate::clamd::socket_path() {
            cmd.arg("--clamd-socket").arg(s);
        }
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(h) = &home {
            cmd.env("HOME", h);
        }
        if let Ok(l) = std::env::var("RUST_LOG") {
            cmd.env("RUST_LOG", l);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| (None, format!("lancement du processus d'analyse : {e}")))?;
        let stdin = child.stdin.take().ok_or((None, "stdin".to_string()))?;
        let stdout = child.stdout.take().ok_or((None, "stdout".to_string()))?;
        if let Some(err) = child.stderr.take() {
            std::thread::Builder::new()
                .name("scan-worker-log".into())
                .spawn(move || {
                    for line in BufReader::new(err).lines().map_while(Result::ok) {
                        let line: String = line.chars().take(1000).collect();
                        tracing::info!(target: "scan_worker", "{line}");
                    }
                })
                .ok();
        }
        let cache = Arc::new(CleanCache::default());
        let (verify_tx, verify_rx) = mpsc::sync_channel::<CleanClaim>(VERIFY_QUEUE);
        let conn = Arc::new(Conn {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            pending: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            uid,
            gid,
            home: home.clone(),
            cfg_sent: Mutex::new(String::new()),
            work_dir: Mutex::new(None),
            attached: Mutex::new(Vec::new()),
            copies: CopyArea::new(attach_copies_dir(&self.paths), COPY_LIMITS),
            scan_roots: Mutex::new(HashMap::new()),
            attaching: std::sync::atomic::AtomicUsize::new(0),
            verify_tx,
        });
        {
            let (cache, shared) = (cache.clone(), self.shared.clone());
            let cred = conn.cred();
            std::thread::Builder::new()
                .name("scan-worker-cache".into())
                .spawn(move || {
                    for claim in verify_rx {
                        cache.verify(claim, &cred, &shared.store);
                    }
                })
                .map_err(|e| (None, format!("thread : {e}")))?;
        }
        // The worker loads its engine with the first message: the (scrubbed) configuration.
        let wc = worker_config(cfg);
        let json = serde_json::to_string(&wc).unwrap_or_default();
        conn.send(&ToWorker::Config {
            config: Box::new(wc),
        })
        .map_err(|e| (None, e))?;
        *conn.cfg_sent.lock().unwrap_or_else(|e| e.into_inner()) = json;

        let (ready_tx, ready_rx) = mpsc::channel::<WorkerInfo>();
        let reader_conn = Arc::downgrade(&conn);
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("scan-worker-io".into())
            .spawn(move || reader_loop(stdout, reader_conn, shared, cache, ready_tx))
            .map_err(|e| (None, format!("thread : {e}")))?;

        match ready_rx.recv_timeout(READY_TIMEOUT) {
            Ok(info) => {
                if info.uid == 0 {
                    conn.kill();
                    return Err((
                        None,
                        "le processus d'analyse est resté root : refusé".into(),
                    ));
                }
                for w in &info.warnings {
                    tracing::warn!(warning = %w, "engine (worker)");
                }
                tracing::info!(uid = info.uid, sandboxed = info.sandboxed, db = ?info.db.version, "scan worker ready");
                let hashes = self
                    .allowlist
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if !hashes.is_empty() {
                    let _ = conn.send(&ToWorker::Allowlist { hashes });
                }
                let effective = if info.sandboxed {
                    ISOLATION_SANDBOX
                } else {
                    ISOLATION_USER
                };
                update_status(|s| {
                    s.mode = effective.into();
                    s.worker_uid = Some(info.uid);
                });
                *self.info.lock().unwrap_or_else(|e| e.into_inner()) = info;
                Ok(conn)
            }
            Err(_) => {
                // Gone before Ready: read its exit code (isolation failure is reported distinctly).
                let code = {
                    let mut c = conn.child.lock().unwrap_or_else(|e| e.into_inner());
                    let deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match c.try_wait() {
                            Ok(Some(st)) => break st.code(),
                            _ if Instant::now() > deadline => break None,
                            _ => std::thread::sleep(Duration::from_millis(50)),
                        }
                    }
                };
                conn.kill();
                Err((
                    code,
                    match code {
                        Some(EXIT_ISOLATION_FAILED) => "isolation impossible".to_string(),
                        Some(c) => {
                            format!("le processus d'analyse s'est arrêté au démarrage (code {c})")
                        }
                        None => "le processus d'analyse n'a pas répondu".to_string(),
                    },
                ))
            }
        }
    }

    /// A live connection for the current console user, (re)started if needed.
    fn connection(&self, cfg: &Config) -> Result<Arc<Conn>, String> {
        let mut g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let want_uid = worker_ids().0;
        if let Some(c) = g.as_ref() {
            let idle = c
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            if c.alive.load(Ordering::SeqCst) && (c.uid == want_uid || !idle) {
                let c = c.clone();
                drop(g);
                self.sync_config(&c, cfg)?;
                return Ok(c);
            }
            if c.alive.load(Ordering::SeqCst) {
                tracing::info!(
                    old = c.uid,
                    new = want_uid,
                    "console user changed: new scan worker"
                );
                c.kill();
            }
        }
        *g = None;
        {
            let mut r = self.restarts.lock().unwrap_or_else(|e| e.into_inner());
            while r.front().is_some_and(|t| t.elapsed() > RESTART_WINDOW) {
                r.pop_front();
            }
            if r.len() >= MAX_RESTARTS {
                let msg =
                    "processus d'analyse arrêté trop souvent : nouvel essai dans quelques minutes";
                update_status(|s| s.message = Some(msg.into()));
                return Err(msg.into());
            }
            r.push_back(Instant::now());
        }
        update_status(|s| s.restarts = s.restarts.saturating_add(1));
        let c = self.spawn(cfg)?;
        *g = Some(c.clone());
        Ok(c)
    }

    fn sync_config(&self, c: &Conn, cfg: &Config) -> Result<(), String> {
        let wc = worker_config(cfg);
        let json = serde_json::to_string(&wc).unwrap_or_default();
        let mut sent = c.cfg_sent.lock().unwrap_or_else(|e| e.into_inner());
        if *sent != json {
            c.send(&ToWorker::Config {
                config: Box::new(wc),
            })?;
            *sent = json;
        }
        Ok(())
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// One scan request; collects the reports until `Done`.
    #[allow(clippy::too_many_arguments)]
    fn run_scan(
        &self,
        cfg: &Config,
        build: impl Fn(u64) -> ToWorker,
        roots: &[PathBuf],
        cancel: Option<&AtomicBool>,
        on_report: &mut dyn FnMut(ScanReport, &Arc<Conn>) -> bool,
    ) -> Outcome {
        let c = match self.connection(cfg) {
            Ok(c) => c,
            Err(e) => return Outcome::Failed(e),
        };
        let id = self.id();
        let rx = c.register(id);
        if let Err(e) = c.send(&build(id)) {
            c.unregister(id);
            return Outcome::Crashed(e);
        }
        let started = Instant::now();
        let mut cancel_sent = false;
        let result = loop {
            if !cancel_sent && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                let _ = c.send(&ToWorker::Cancel { id });
                cancel_sent = true;
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(FromWorker::Report { report, .. }) => {
                    if !path_allowed(&report.path, roots) {
                        tracing::error!(path = %report.path, "scan worker reported a path that was not asked: dropped");
                        continue;
                    }
                    if !on_report(*report, &c) && !cancel_sent {
                        let _ = c.send(&ToWorker::Cancel { id });
                        cancel_sent = true;
                    }
                }
                Ok(FromWorker::Done { .. }) => break Outcome::Reports,
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let limit = if roots.len() == 1 && cancel.is_none() {
                        SCAN_TIMEOUT
                    } else {
                        Duration::MAX
                    };
                    if started.elapsed() > limit {
                        c.kill();
                        break Outcome::Crashed("délai dépassé".into());
                    }
                    if !c.alive.load(Ordering::SeqCst) {
                        break Outcome::Crashed("processus d'analyse arrêté".into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Outcome::Crashed("processus d'analyse arrêté".into())
                }
            }
        };
        c.unregister(id);
        result
    }

    fn rpc(
        &self,
        cfg: Option<&Config>,
        build: impl Fn(u64) -> ToWorker,
        timeout: Duration,
    ) -> Option<FromWorker> {
        let c = match cfg {
            Some(cfg) => self.connection(cfg).ok()?,
            None => {
                let g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_ref() {
                    Some(c) if c.alive.load(Ordering::SeqCst) => c.clone(),
                    _ => {
                        drop(g);
                        self.connection(&Config::default()).ok()?
                    }
                }
            }
        };
        let id = self.id();
        let rx = c.register(id);
        let r = c
            .send(&build(id))
            .ok()
            .and_then(|_| rx.recv_timeout(timeout).ok());
        c.unregister(id);
        r
    }

    fn inproc(&self, cfg: &Config) -> Option<Arc<EngineAdapter>> {
        let idle = Duration::from_secs(u64::from(cfg.scan.clamd_idle_minutes.max(1)) * 60);
        self.inproc
            .get_or_load_at(Instant::now(), idle, crate::clamd::RETRY_AFTER, || {
                match EngineLoaderImpl::load_adapter(&self.paths, cfg) {
                    Ok(a) => {
                        tracing::info!(
                            "in-daemon engine loaded for root-owned files the worker cannot read"
                        );
                        if let Some(s) = self
                            .shared
                            .store
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                        {
                            a.set_verdict_store(s);
                        }
                        a.set_local_allowlist(
                            &self.allowlist.lock().unwrap_or_else(|e| e.into_inner()),
                        );
                        Ok(a)
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "in-daemon engine unavailable");
                        Err(e.to_string())
                    }
                }
            })
    }

    /// Verdict from the hash only (file the worker may not read, not owned by root).
    fn hash_only(&self, path: &Path, cfg: &Config, reason: &str, pin: Pin) -> ScanReport {
        let note =
            format!("illisible pour l'analyse isolée ({reason}) : empreinte vérifiée seulement");
        self.hash_checked(path, cfg, &note, pin)
    }

    /// Root-owned item the in-daemon engine could not analyse (load failed or retry delay running).
    fn inproc_unavailable(&self, path: &Path, cfg: &Config, pin: Pin) -> ScanReport {
        self.hash_checked(path, cfg, INPROC_UNAVAILABLE, pin)
    }

    fn hash_checked(&self, path: &Path, cfg: &Config, note: &str, pin: Pin) -> ScanReport {
        update_status(|s| s.hash_only += 1);
        hash_report_pinned(path, note, Some(pin), |h| {
            match self.rpc(
                Some(cfg),
                |id| ToWorker::LookupHash {
                    id,
                    sha256: h.to_string(),
                },
                RPC_TIMEOUT,
            ) {
                Some(FromWorker::Hash { detection, .. }) => detection,
                _ => None,
            }
        })
    }

    fn crash_report(path: &Path, why: &str) -> ScanReport {
        ScanReport {
            path: path.to_string_lossy().into_owned(),
            verdict: Verdict::Suspicious,
            score: 0.5,
            detections: vec![Detection {
                engine: DetectionEngine::Heuristic,
                name: "Evasion.ScannerCrash".into(),
                severity: Severity::Medium,
                confidence: 0.5,
                details: Some(format!(
                    "ce fichier a arrêté deux fois le processus d'analyse isolé ({why}) : à examiner, pas analysé en root"
                )),
            }],
            error: Some(format!("analyse interrompue : {why}")),
            ..Default::default()
        }
    }

    /// Re-routes a worker refusal (see the module doc).
    fn reroute(
        &self,
        report: ScanReport,
        path: &Path,
        cfg: &Config,
        opts: &ScanOpts,
        conn: &Arc<Conn>,
    ) -> ScanReport {
        let refused = report.error.as_deref().is_some_and(is_permission_error)
            && report.sha256.is_none()
            && report.detections.is_empty();
        if !refused {
            return report;
        }
        let eacces = report.error.as_deref().is_some_and(is_eacces);
        let roots = [path.to_path_buf()];
        let k = check_refusal(path, &roots, &conn.cred(), eacces);
        match k.check {
            RefusalCheck::NotRoot { .. } => self.hash_at(&k, path, cfg, "accès refusé"),
            RefusalCheck::Verified => {
                if let Some(a) = self.inproc(cfg) {
                    update_status(|s| s.in_daemon += 1);
                    let mut r = a.scan_file_pinned(&k.canon, k.dev, k.ino, cfg, opts);
                    r.path = path.to_string_lossy().into_owned();
                    return r;
                }
                let mut r = self.inproc_unavailable(&k.canon, cfg, k.pin());
                r.path = path.to_string_lossy().into_owned();
                r
            }
            check => {
                let r = self.refused_unscanned(path, &k, cfg);
                if check == RefusalCheck::FalseRefusal {
                    // La demande est finie : le worker qui a répondu est arrêté maintenant.
                    note_suspect_refusal(path);
                    conn.kill();
                }
                r
            }
        }
    }

    /// Empreinte seule (bornée, `O_NOFOLLOW`) du fichier vérifié `canon`, rapportée sous `shown`.
    fn hash_at(&self, k: &Checked, shown: &Path, cfg: &Config, reason: &str) -> ScanReport {
        let mut r = self.hash_only(&k.canon, cfg, reason, k.pin());
        r.path = shown.to_string_lossy().into_owned();
        r
    }

    /// Refus non analysé en root : empreinte seule pour un fichier régulier (avec l'erreur
    /// explicite), simple erreur sinon (dossier, lien, chemin hors de la demande).
    fn refused_unscanned(&self, shown: &Path, k: &Checked, cfg: &Config) -> ScanReport {
        if k.check.hash_only() {
            let note = format!("{} ; empreinte vérifiée seulement", k.check.note());
            let mut r = self.hash_checked(&k.canon, cfg, &note, k.pin());
            r.path = shown.to_string_lossy().into_owned();
            return r;
        }
        refusal_report(shown, k.check)
    }
}

/// Note d'un élément root que le moteur en process n'a pas pu analyser (empreinte vérifiée seulement).
const INPROC_UNAVAILABLE: &str =
    "moteur en process indisponible : non analysé, empreinte vérifiée seulement";

/// Durée maximale du hachage complet du repli : au-delà, le fichier est signalé non analysé plutôt que
/// de tenir un créneau temps réel.
const HASH_FALLBACK_BUDGET: Duration = Duration::from_secs(20);
/// Même rapport taille / espace alloué que le moteur (FILE-1) pour reconnaître un fichier creux.
const SPARSE_RATIO: u64 = 8;

/// Hachages du repli en cours ou abandonnés (fil bloqué dans `open` ou `read`, descripteur root
/// encore ouvert) au plus : au-delà, refus explicite plutôt qu'épuisement des descripteurs.
const MAX_HASHING: usize = 4;
static HASHING: AtomicUsize = AtomicUsize::new(0);

/// Échec d'une opération bornée.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Bounded {
    /// Plafond atteint : rien n'a été lancé.
    Busy,
    /// Délai dépassé : le fil continue seul et garde sa place jusqu'à sa vraie fin.
    TimedOut,
}

/// Lance `f` dans un fil dédié et l'attend au plus `budget`. `slots` compte les fils vivants (en
/// cours ou abandonnés) : une place se libère seulement quand le fil se termine vraiment, et au-delà
/// de `cap` rien n'est lancé.
fn run_bounded<T: Send + 'static>(
    slots: &'static AtomicUsize,
    cap: usize,
    budget: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Bounded> {
    struct Slot(&'static AtomicUsize);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    // Prend une place seulement si `n < cap` (boucle `compare_exchange` : `fetch_update` est
    // déprécié sur les versions récentes et `try_update` n'existe pas en 1.95).
    let mut n = slots.load(Ordering::SeqCst);
    loop {
        if n >= cap {
            return Err(Bounded::Busy);
        }
        match slots.compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(current) => n = current,
        }
    }
    let slot = Slot(slots);
    let (tx, rx) = mpsc::channel();
    // Échec du lancement : la fermeture (et `slot`) est rendue tout de suite, la place aussi.
    std::thread::Builder::new()
        .name("bounded-fs".into())
        .spawn(move || {
            let _slot = slot;
            let _ = tx.send(f());
        })
        .map_err(|_| Bounded::Busy)?;
    rx.recv_timeout(budget).map_err(|_| Bounded::TimedOut)
}

/// Résultat du hachage de repli : taille et nature lues par `fstat` du descripteur.
struct Fallback {
    size: u64,
    dir: bool,
    sha: std::io::Result<String>,
}

fn timed_out_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "hachage trop long : empreinte abandonnée, non analysé",
    )
}

/// SHA-256 intégral d'un fichier, avec la politique FILE-1 du moteur : au-delà de `FULL_HASH_LIMIT`
/// ou pour un fichier creux, pas d'empreinte (une empreinte partielle ne serait jamais comparée) et
/// une erreur ; la taille est lue par `fstat` sur le descripteur ouvert (`O_NOFOLLOW`, `O_NONBLOCK`),
/// avant toute lecture. Le hachage est aussi borné en temps par `budget`.
#[cfg(test)]
fn bounded_sha256(path: &Path, budget: Duration) -> std::io::Result<String> {
    fallback_hash(path, budget, None).sha
}

/// Tout le repli par empreinte (`statfs` du parent, `open`, `fstat`, `fstatfs`, lectures) dans un
/// fil borné ([`run_bounded`], [`MAX_HASHING`]) : un volume FUSE ou SMB qui bloque n'importe quel
/// appel ne tient pas le créneau de l'appelant au-delà du budget.
fn fallback_hash(path: &Path, budget: Duration, pin: Option<Pin>) -> Fallback {
    let p = path.to_path_buf();
    bounded_hash(budget, move || fallback_hash_now(&p, budget, pin))
}

/// `hash` (ouvertures et lectures comprises) dans un fil borné ([`run_bounded`], [`MAX_HASHING`]).
fn bounded_hash(budget: Duration, hash: impl FnOnce() -> Fallback + Send + 'static) -> Fallback {
    let wait = budget.saturating_add(Duration::from_millis(200));
    match run_bounded(&HASHING, MAX_HASHING, wait, hash) {
        Ok(mut fb) => {
            if fb
                .sha
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
            {
                fb.sha = Err(timed_out_error());
            }
            fb
        }
        Err(b) => Fallback {
            size: 0,
            dir: false,
            sha: Err(match b {
                Bounded::TimedOut => timed_out_error(),
                Bounded::Busy => std::io::Error::other(
                    "trop de hachages en cours ou bloqués : empreinte non calculée, non analysé",
                ),
            }),
        },
    }
}

/// [`fallback_hash`] sans borne (dans le fil borné). Avec `pin` : le `fstat` du descripteur doit
/// redonner le `dev` / `ino` / `uid` de la vérification (audit AN-2). Refusé hors volume local
/// (parent puis descripteur) et pour un fichier « dataless » (le lire le téléchargerait).
fn fallback_hash_now(path: &Path, budget: Duration, pin: Option<Pin>) -> Fallback {
    let mut fb = Fallback {
        size: 0,
        dir: false,
        sha: Ok(String::new()),
    };
    fb.sha = fallback_hash_into(path, budget, pin, &mut fb.size, &mut fb.dir);
    fb
}

fn fallback_hash_into(
    path: &Path,
    budget: Duration,
    pin: Option<Pin>,
    size_out: &mut u64,
    dir_out: &mut bool,
) -> std::io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !local_path(parent)? {
            return Err(remote_volume_error());
        }
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    hash_opened(f, budget, pin, size_out, dir_out)
}

fn remote_volume_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "volume non fiable (réseau, FUSE, image montée par l'utilisateur) : empreinte non calculée, non analysé",
    )
}

/// Suite de [`fallback_hash_into`] sur un descripteur déjà ouvert : `fstat`, identité `pin`, fichier
/// régulier, ni « dataless » ni trop gros ou creux, volume local, puis SHA-256 borné.
fn hash_opened(
    f: std::fs::File,
    budget: Duration,
    pin: Option<Pin>,
    size_out: &mut u64,
    dir_out: &mut bool,
) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind};
    let m = f.metadata()?;
    *size_out = m.len();
    if m.is_dir() {
        *dir_out = true;
        return Err(Error::new(ErrorKind::InvalidInput, "dossier"));
    }
    if !m.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    if pin.is_some_and(|(dev, ino, uid)| m.dev() != dev || m.ino() != ino || m.uid() != uid) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "fichier changé depuis la vérification : empreinte non calculée",
        ));
    }
    if pb_engine::is_dataless(&m) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "fichier dans le nuage (dataless) : empreinte non calculée, non analysé",
        ));
    }
    let size = m.len();
    let allocated = m.blocks().saturating_mul(512);
    if size > pb_engine::FULL_HASH_LIMIT
        || (size > pb_engine::IN_MEMORY_LIMIT && allocated.saturating_mul(SPARSE_RATIO) < size)
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "fichier trop gros / creux : empreinte partielle, non analysé",
        ));
    }
    if !local_volume(&f) {
        return Err(remote_volume_error());
    }
    hash_reader(f, budget)
}

/// `MNT_LOCAL` (`sys/mount.h`).
const MNT_LOCAL: u64 = 0x0000_1000;
/// `MNT_IGNORE_OWNERSHIP` (= `MNT_UNKNOWNPERMISSIONS`, `sys/mount.h`) : propriétaires ignorés.
const MNT_IGNORE_OWNERSHIP: u64 = 0x0020_0000;

/// Décision pure, macOS : volume fiable pour une lecture root d'après `statfs` (`f_flags`,
/// `f_owner`, `f_fstypename`). Local (`MNT_LOCAL`), pas macFUSE, monté par root (`f_owner == 0` :
/// une image attachée par l'utilisateur avec `hdiutil`, sans root, a `f_owner` = son uid) et
/// propriétaires respectés (sans `MNT_IGNORE_OWNERSHIP`, sinon tout fichier y paraît à qui le lit).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn mac_volume_trusted(flags: u64, owner: u32, fstypename: &[u8]) -> bool {
    let fuse = fstypename.starts_with(b"macfuse")
        || fstypename.starts_with(b"osxfuse")
        || fstypename.starts_with(b"fuse");
    flags & MNT_LOCAL != 0 && flags & MNT_IGNORE_OWNERSHIP == 0 && owner == 0 && !fuse
}

/// Volume fiable pour une lecture root d'après `statfs` (macOS : [`mac_volume_trusted`] ;
/// ailleurs, sans `f_owner` : type absent de la liste des types réseau / FUSE connus).
fn statfs_is_local(st: &libc::statfs) -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `f_fstypename` est une chaîne C terminée par NUL écrite par le noyau.
        let name = unsafe { std::ffi::CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_bytes();
        mac_volume_trusted(u64::from(st.f_flags), st.f_owner, name)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // NFS, SMB, CIFS, SMB2, FUSE, AFS, Ceph, 9P, Lustre (`linux/magic.h`).
        const REMOTE: [u64; 9] = [
            0x6969,
            0x517B,
            0xFF53_4D42,
            0xFE53_4D42,
            0x6573_5546,
            0x5346_414F,
            0x00C3_6400,
            0x0102_1997,
            0x0BD0_0BD0,
        ];
        let t = (st.f_type as u64) & 0xFFFF_FFFF;
        !REMOTE.contains(&t)
    }
}

/// Le descripteur est sur un volume local (`fstatfs`) ; échec : non local.
fn local_volume(f: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: `statfs` est une structure C sans pointeur ; tout motif de bits nul est valide.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: descripteur ouvert (emprunté à `f`) et pointeur vers une `statfs` locale valide.
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) } != 0 {
        return false;
    }
    statfs_is_local(&st)
}

/// Le chemin (un dossier) est sur un volume local (`statfs`).
fn local_path(p: &Path) -> std::io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `statfs` est une structure C sans pointeur ; tout motif de bits nul est valide.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: chaîne C valide terminée par NUL et pointeur vers une `statfs` locale valide.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(statfs_is_local(&st))
}

/// SHA-256 de `r`, budget vérifié entre deux lectures (le fil borné couvre une lecture bloquée).
fn hash_reader<R: std::io::Read>(mut r: R, budget: Duration) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::ErrorKind;
    let started = Instant::now();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        if started.elapsed() > budget {
            return Err(timed_out_error());
        }
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// Rapport fondé sur l'empreinte seule : SHA-256 du fichier, puis `lookup` (base d'empreintes du
/// moteur). Empreinte connue : `Malicious`. Sinon le verdict reste `Clean` **avec** `error` posé : la
/// convention existante pour « non analysé » (fichier illisible, analyse interrompue), comptée en
/// erreur et conservée dans le rapport de job, jamais traitée comme menace par `process_report`. Le
/// `sha256` est toujours rempli quand le fichier a pu être lu (liste de blocage locale, VirusTotal,
/// « Autoriser »). Un dossier ou un fichier illisible donne seulement l'erreur.
#[cfg(test)]
fn hash_report(
    path: &Path,
    note: &str,
    lookup: impl FnOnce(&str) -> Option<Detection>,
) -> ScanReport {
    hash_report_pinned(path, note, None, lookup)
}

/// `hash_report` avec l'identité `pin` exigée du fichier haché (voir [`fallback_hash_now`]).
fn hash_report_pinned(
    path: &Path,
    note: &str,
    pin: Option<Pin>,
    lookup: impl FnOnce(&str) -> Option<Detection>,
) -> ScanReport {
    let started = Instant::now();
    let mut r = ScanReport {
        path: path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let fb = fallback_hash(path, HASH_FALLBACK_BUDGET, pin);
    r.size = fb.size;
    if fb.dir {
        r.size = 0;
        r.error = Some(format!("{note} (dossier)"));
    } else {
        match fb.sha {
            Ok(h) => {
                if let Some(d) = lookup(&h) {
                    r.verdict = Verdict::Malicious;
                    r.score = 1.0;
                    r.detections.push(d);
                }
                r.sha256 = Some(h);
                r.error = Some(note.to_string());
            }
            Err(e) => r.error = Some(format!("{note} ; cannot read: {e}")),
        }
    }
    r.duration_ms = started.elapsed().as_millis() as u64;
    r
}

/// One line from the worker. Every score and confidence must be a finite number in 0.0 – 1.0.
fn parse_message(line: &[u8]) -> Result<FromWorker, String> {
    let msg: FromWorker = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    let unit = |x: f32| (0.0..=1.0).contains(&x);
    let valid = match &msg {
        FromWorker::Report { report, .. } | FromWorker::CachePut { report, .. } => {
            unit(report.score) && report.detections.iter().all(|d| unit(d.confidence))
        }
        FromWorker::Hash { detection, .. } => detection.iter().all(|d| unit(d.confidence)),
        _ => true,
    };
    if valid {
        Ok(msg)
    } else {
        Err("score hors bornes".into())
    }
}

fn reader_loop(
    stdout: std::process::ChildStdout,
    conn: std::sync::Weak<Conn>,
    shared: Shared,
    cache: Arc<CleanCache>,
    ready: mpsc::Sender<WorkerInfo>,
) {
    let mut r = BufReader::with_capacity(256 * 1024, stdout);
    let mut buf = Vec::new();
    let mut ready = Some(ready);
    loop {
        match read_line(&mut r, &mut buf) {
            Ok(Some(())) => {}
            Ok(None) => break,
            Err(e) => {
                tracing::error!(error = %e, "scan worker protocol error: worker dropped");
                break;
            }
        }
        let msg = match parse_message(&buf) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "scan worker sent an invalid message: worker dropped");
                break;
            }
        };
        let Some(c) = conn.upgrade() else { break };
        match msg {
            FromWorker::Ready { info } => {
                {
                    // First Ready only, and only a folder shaped like the worker's own.
                    let mut wd = c.work_dir.lock().unwrap_or_else(|e| e.into_inner());
                    if wd.is_none() {
                        match info.work_dir.as_deref() {
                            Some(d) if work_dir_ok(d, c.uid) => *wd = Some(d.to_path_buf()),
                            Some(d) => {
                                tracing::error!(dir = %d.display(), "scan worker announced an unexpected work folder: disk images disabled")
                            }
                            None => {}
                        }
                    }
                }
                if let Some(tx) = ready.take() {
                    let _ = tx.send(*info);
                }
            }
            FromWorker::Attach {
                rid,
                image,
                mount_root,
            } => {
                // hdiutil takes seconds: never block the reader, but bound the threads.
                if c.attaching.fetch_add(1, Ordering::SeqCst) >= MAX_ATTACHING {
                    c.attaching.fetch_sub(1, Ordering::SeqCst);
                    let _ = c.send(&ToWorker::Attached {
                        rid,
                        mount: None,
                        error: Some("trop d'images en cours de montage".into()),
                    });
                    continue;
                }
                let c2 = c.clone();
                std::thread::spawn(move || {
                    let (mount, error) = match c2.attach_for_worker(&image, &mount_root) {
                        Ok(m) => (Some(m), None),
                        Err(e) => {
                            tracing::warn!(image = %image.display(), error = %e, "disk image not attached for the worker");
                            (None, Some(e))
                        }
                    };
                    c2.attaching.fetch_sub(1, Ordering::SeqCst);
                    let _ = c2.send(&ToWorker::Attached { rid, mount, error });
                });
            }
            FromWorker::Detach { target } => {
                let c2 = c.clone();
                std::thread::spawn(move || c2.detach_for_worker(&target));
            }
            FromWorker::CacheGet { rid, key } => {
                let report = if key.len() <= 512 {
                    shared
                        .store
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(|s| s.verdict_get(&key).ok().flatten())
                        .and_then(|j| serde_json::from_str::<ScanReport>(&j).ok())
                } else {
                    None
                };
                let _ = c.send(&ToWorker::CacheReply { rid, report });
            }
            FromWorker::CachePut { key, report } => {
                // Only clean verdicts are ever cached by the engine, and only for a file of a request
                // in flight whose hash the daemon checks itself (audit AN-9): held until its report.
                let in_flight = !c
                    .scan_roots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                cache.offer(key, &report, in_flight);
            }
            other => {
                if let FromWorker::Report { id, report } = &other {
                    let roots = c
                        .scan_roots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(id)
                        .cloned();
                    if let Some(claim) = cache.claim(report, roots.as_deref()) {
                        if c.verify_tx.try_send(claim).is_err() {
                            tracing::debug!("verdict check queue full: not cached");
                        }
                    }
                }
                if let FromWorker::Done { id } = &other {
                    let others = c
                        .scan_roots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .keys()
                        .any(|k| k != id);
                    if !others {
                        cache.settle();
                    }
                }
                let id = match &other {
                    FromWorker::Report { id, .. }
                    | FromWorker::Done { id }
                    | FromWorker::Signing { id, .. }
                    | FromWorker::Bool { id, .. }
                    | FromWorker::Hash { id, .. } => *id,
                    _ => continue,
                };
                let tx = c
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(other);
                }
            }
        }
    }
    // Worker gone (crash, kill, protocol error): its unsettled clean verdicts are not trusted.
    let purged = cache.purge(&shared.store);
    if purged > 0 {
        tracing::warn!(
            purged,
            "scan worker stopped: clean verdicts it wrote since its last finished request purged"
        );
    }
    if let Some(c) = conn.upgrade() {
        c.alive.store(false, Ordering::SeqCst);
        c.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let _ = c.child.lock().unwrap_or_else(|e| e.into_inner()).kill();
        c.detach_all();
    }
}

impl ScanEngine for WorkerEngine {
    fn scan_file(&self, path: &Path, cfg: &Config, opts: &ScanOpts) -> ScanReport {
        let lease = crate::clamd::lease(cfg, opts);
        let roots = [path.to_path_buf()];
        let mut last = String::new();
        for attempt in 0..2 {
            let mut got: Option<(ScanReport, Arc<Conn>)> = None;
            let outcome = self.run_scan(
                cfg,
                |id| ToWorker::ScanFile {
                    id,
                    path: path.to_path_buf(),
                    opts: opts.clone(),
                    clamd_socket: lease.socket(),
                },
                &roots,
                None,
                &mut |r, c| {
                    got = Some((r, c.clone()));
                    true
                },
            );
            match outcome {
                Outcome::Reports => {
                    return match got {
                        Some((r, c)) => self.reroute(r, path, cfg, opts, &c),
                        None => ScanReport {
                            path: path.to_string_lossy().into_owned(),
                            error: Some("aucun résultat du processus d'analyse".into()),
                            ..Default::default()
                        },
                    };
                }
                Outcome::Failed(e) => {
                    return ScanReport {
                        path: path.to_string_lossy().into_owned(),
                        error: Some(e),
                        ..Default::default()
                    }
                }
                Outcome::Crashed(e) => {
                    tracing::warn!(path = %path.display(), attempt, error = %e, "scan worker died during a scan");
                    last = e;
                }
            }
        }
        Self::crash_report(path, &last)
    }

    fn scan_tree(
        &self,
        roots: &[PathBuf],
        cfg: &Config,
        opts: &ScanOpts,
        cancel: &AtomicBool,
        sink: ReportSink<'_>,
    ) {
        let lease = crate::clamd::lease(cfg, opts);
        // (vérification réussie, chemin annoncé par le worker)
        let mut refused_root: Vec<(Checked, PathBuf)> = Vec::new();
        // Worker qui a démenti ses propres droits : arrêté une fois la demande finie.
        let mut suspect: Option<Arc<Conn>> = None;
        let mut stop = false;
        let outcome = self.run_scan(
            cfg,
            |id| ToWorker::ScanTree {
                id,
                roots: roots.to_vec(),
                opts: opts.clone(),
                clamd_socket: lease.socket(),
            },
            roots,
            Some(cancel),
            &mut |r, c| {
                if r.error.as_deref().is_some_and(is_permission_error)
                    && r.sha256.is_none()
                    && !r.path.contains("!/")
                {
                    let p = PathBuf::from(&r.path);
                    let eacces = r.error.as_deref().is_some_and(is_eacces);
                    let k = check_refusal(&p, roots, &c.cred(), eacces);
                    let out = match k.check {
                        RefusalCheck::Verified => {
                            refused_root.push((k, p));
                            return true;
                        }
                        RefusalCheck::NotRoot {
                            regular_file: false,
                        } => r,
                        RefusalCheck::NotRoot { regular_file: true } => {
                            self.hash_at(&k, &p, cfg, "accès refusé")
                        }
                        check => {
                            if check == RefusalCheck::FalseRefusal {
                                // Pas d'arrêt au milieu de l'arbre (les autres rapports de la
                                // demande seraient perdus) : compté maintenant, arrêté après `Done`.
                                note_suspect_refusal(&p);
                                suspect = Some(c.clone());
                            }
                            self.refused_unscanned(&p, &k, cfg)
                        }
                    };
                    if !sink(out) {
                        stop = true;
                        return false;
                    }
                    return true;
                }
                if !sink(r) {
                    stop = true;
                    return false;
                }
                true
            },
        );
        match outcome {
            Outcome::Reports => {}
            Outcome::Failed(e) | Outcome::Crashed(e) => {
                tracing::error!(error = %e, "tree scan in the worker interrupted");
                for root in roots {
                    if !sink(ScanReport {
                        path: root.to_string_lossy().into_owned(),
                        error: Some(format!("analyse interrompue : {e}")),
                        ..Default::default()
                    }) {
                        return;
                    }
                }
            }
        }
        if let Some(c) = suspect {
            c.kill();
        }
        if stop || cancel.load(Ordering::Relaxed) || refused_root.is_empty() {
            return;
        }
        // Fichiers réguliers root réellement illisibles par le worker (vérifiés par `check_refusal`) :
        // le moteur en process reçoit leur chemin canonique, les rapports reprennent le chemin annoncé.
        if let Some(a) = self.inproc(cfg) {
            update_status(|s| s.in_daemon += refused_root.len() as u64);
            let pinned: Vec<(PathBuf, u64, u64)> = refused_root
                .iter()
                .map(|(k, _)| (k.canon.clone(), k.dev, k.ino))
                .collect();
            let names: Vec<(String, String)> = refused_root
                .iter()
                .map(|(k, p)| {
                    (
                        k.canon.to_string_lossy().into_owned(),
                        p.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            a.scan_tree_pinned(&pinned, cfg, opts, cancel, &mut |mut r: ScanReport| {
                if let Some((c, p)) = names.iter().find(|(c, _)| {
                    r.path == *c
                        || r.path
                            .strip_prefix(c.as_str())
                            .is_some_and(|rest| rest.starts_with("!/"))
                }) {
                    r.path = format!("{p}{}", &r.path[c.len()..]);
                }
                sink(r)
            });
        } else {
            for (k, p) in &refused_root {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let mut r = self.inproc_unavailable(&k.canon, cfg, k.pin());
                r.path = p.to_string_lossy().into_owned();
                if !sink(r) {
                    return;
                }
            }
        }
    }

    fn signing_info(&self, path: &Path) -> Option<SigningInfo> {
        match self.rpc(
            None,
            |id| ToWorker::Signing {
                id,
                path: path.to_path_buf(),
            },
            SIGNING_TIMEOUT,
        ) {
            Some(FromWorker::Signing { info, .. }) => info,
            _ => None,
        }
    }

    fn is_trusted_team(&self, team_id: &str) -> bool {
        matches!(
            self.rpc(
                None,
                |id| ToWorker::TrustedTeam {
                    id,
                    team_id: team_id.to_string()
                },
                RPC_TIMEOUT
            ),
            Some(FromWorker::Bool { value: true, .. })
        )
    }

    fn lookup_hash(&self, sha256: &str) -> Option<Detection> {
        match self.rpc(
            None,
            |id| ToWorker::LookupHash {
                id,
                sha256: sha256.to_string(),
            },
            RPC_TIMEOUT,
        ) {
            Some(FromWorker::Hash { detection, .. }) => detection,
            _ => None,
        }
    }

    fn supports_hash_lookup(&self) -> bool {
        true
    }

    fn db_status(&self) -> DbStatus {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .clone()
    }

    fn clamav_available(&self) -> bool {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clamav_available
            || crate::clamd::socket_path().is_some_and(|_| {
                [
                    "/opt/homebrew/sbin/clamd",
                    "/usr/local/sbin/clamd",
                    "/usr/local/clamav/sbin/clamd",
                ]
                .iter()
                .any(|p| Path::new(p).is_file())
            })
    }

    fn ml_loaded(&self) -> bool {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ml_loaded
    }

    fn is_signature_grade(&self, d: &Detection, signing: Option<&SigningInfo>) -> bool {
        match self.rpc(
            None,
            |id| ToWorker::SignatureGrade {
                id,
                detection: d.clone(),
                signing: signing.cloned(),
            },
            RPC_TIMEOUT,
        ) {
            Some(FromWorker::Bool { value, .. }) => value,
            // Worker unavailable: the conservative engine rule (an untrusted signer).
            _ => pb_engine::scoring::is_signature_grade(d, false),
        }
    }

    fn set_local_allowlist(&self, sha256_hex: &[String]) {
        *self.allowlist.lock().unwrap_or_else(|e| e.into_inner()) = sha256_hex.to_vec();
        if let Some(c) = self.conn.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            let _ = c.send(&ToWorker::Allowlist {
                hashes: sha256_hex.to_vec(),
            });
        }
        if let Some(a) = self.inproc.peek() {
            a.set_local_allowlist(sha256_hex);
        }
    }

    fn set_verdict_store(&self, store: crate::store::Store) {
        *self.shared.store.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
    }
}

impl Drop for WorkerEngine {
    fn drop(&mut self) {
        if let Some(c) = self
            .conn
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            c.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Worker du propriétaire des fichiers de test.
    fn owner_worker() -> WorkerCred {
        // SAFETY: geteuid / getegid have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        WorkerCred {
            uid,
            gids: vec![gid],
        }
    }

    fn clean_report(sha: &str) -> ScanReport {
        ScanReport {
            sha256: Some(sha.to_string()),
            ..Default::default()
        }
    }

    fn verdict_store() -> Mutex<Option<crate::store::Store>> {
        Mutex::new(Some(crate::store::Store::open_in_memory().unwrap()))
    }

    fn cached(store: &Mutex<Option<crate::store::Store>>, key: &str) -> Option<ScanReport> {
        let s = store.lock().unwrap();
        let json = s.as_ref().unwrap().verdict_get(key).unwrap()?;
        serde_json::from_str(&json).ok()
    }

    /// Le parcours du lecteur pour un `CachePut` puis le `Report` du même fichier, vérification
    /// comprise (synchrone ici).
    fn worker_puts(
        cache: &CleanCache,
        store: &Mutex<Option<crate::store::Store>>,
        key: &str,
        report: ScanReport,
        roots: Option<&[PathBuf]>,
    ) {
        cache.offer(key.to_string(), &report, roots.is_some());
        if let Some(claim) = cache.claim(&report, roots) {
            cache.verify(claim, &owner_worker(), store);
        }
    }

    /// AN-9 : le worker ne fait écrire un `Clean` persistant que pour l'empreinte réelle d'un fichier
    /// d'une requête en cours.
    #[test]
    fn worker_cannot_persist_clean_for_foreign_key() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        std::fs::create_dir(&root).unwrap();
        let f = root.join("doc.txt");
        std::fs::write(&f, b"contenu ordinaire").unwrap();
        let outside = d.path().join("ailleurs.txt");
        std::fs::write(&outside, b"hors analyse").unwrap();
        let real = pb_engine::sha256_file(&f).unwrap();
        let out_sha = pb_engine::sha256_file(&outside).unwrap();
        let malware = "ab".repeat(32);
        let roots = vec![root.clone()];
        let store = verdict_store();
        let cache = CleanCache::default();
        let path = |p: &Path| p.to_string_lossy().into_owned();

        // Empreinte étrangère (un malware connu) annoncée pour un fichier de la requête : refusée.
        let foreign = format!("{malware}:Unknown:0:0:1:2");
        let mut r = clean_report(&malware);
        r.path = path(&f);
        worker_puts(&cache, &store, &foreign, r, Some(&roots));
        assert!(cached(&store, &foreign).is_none());

        // Aucune requête en cours : refusée, même avec la bonne empreinte.
        let real_key = format!("{real}:Unknown:0:0:1:2");
        let mut r = clean_report(&real);
        r.path = path(&f);
        worker_puts(&cache, &store, &real_key, r, None);
        assert!(cached(&store, &real_key).is_none());

        // Fichier hors des racines de la requête : refusé.
        let out_key = format!("{out_sha}:Unknown:0:0:1:2");
        let mut r = clean_report(&out_sha);
        r.path = path(&outside);
        worker_puts(&cache, &store, &out_key, r, Some(&roots));
        assert!(cached(&store, &out_key).is_none());

        // Clé sans empreinte, ou empreinte du rapport différente : refusées.
        let mut r = clean_report(&real);
        r.path = path(&f);
        worker_puts(&cache, &store, "nimporte-quoi", r, Some(&roots));
        assert!(cached(&store, "nimporte-quoi").is_none());
        let mut r = clean_report(&malware);
        r.path = path(&f);
        worker_puts(&cache, &store, &real_key, r, Some(&roots));
        assert!(cached(&store, &real_key).is_none());

        // Un CachePut sans rapport du fichier n'est jamais écrit.
        cache.offer(foreign.clone(), &clean_report(&malware), true);
        assert!(cached(&store, &foreign).is_none());

        // Le cas légitime : empreinte relue par le daemon égale à la clé.
        let mut r = clean_report(&real);
        r.path = path(&f);
        worker_puts(&cache, &store, &real_key, r, Some(&roots));
        assert!(cached(&store, &real_key).is_some());
        assert!(cache.refused.load(Ordering::Relaxed) >= 5);
    }

    /// Un worker d'un autre utilisateur (classe « autres » pour les fichiers de test).
    fn foreign_worker() -> WorkerCred {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        WorkerCred {
            uid: if uid == 4242 { 4243 } else { 4242 },
            gids: vec![],
        }
    }

    /// AN-9 : root ne confirme pas l'empreinte d'un fichier que le worker ne pourrait pas lire
    /// lui-même (dossier ancêtre 0700) : pas d'oracle « ce fichier privé vaut-il H ? ».
    #[test]
    fn clean_claim_refused_under_an_untraversable_folder() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        let private = root.join("prive");
        std::fs::create_dir_all(&private).unwrap();
        let f = private.join("secret");
        std::fs::write(&f, b"secret").unwrap();
        for (p, mode) in [
            (d.path(), 0o755),
            (root.as_path(), 0o755),
            (&private, 0o700),
        ] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sha = pb_engine::sha256_file(&f).unwrap();
        let roots = vec![root.clone()];
        assert_eq!(
            verify_clean_claim(&f, &roots, &owner_worker(), &sha),
            Ok(())
        );
        let err = verify_clean_claim(&f, &roots, &foreign_worker(), &sha).unwrap_err();
        assert!(err.contains("traversable"), "{err}");

        // Par le cache : rien d'écrit pour ce worker.
        let store = verdict_store();
        let cache = CleanCache::default();
        let key = format!("{sha}:Unknown:0:0:1:2");
        let mut r = clean_report(&sha);
        r.path = f.to_string_lossy().into_owned();
        cache.offer(key.clone(), &r, true);
        let claim = cache.claim(&r, Some(&roots)).unwrap();
        cache.verify(claim, &foreign_worker(), &store);
        assert!(cached(&store, &key).is_none());
    }

    /// AN-9 : un lien planté dans un composant du chemin (même vers un dossier des racines) fait
    /// refuser la vérification : la descente `openat(O_NOFOLLOW)` ne le suit jamais.
    #[test]
    fn clean_claim_refused_through_a_planted_link() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        let real = root.join("vrai");
        std::fs::create_dir_all(&real).unwrap();
        let f = real.join("doc.txt");
        std::fs::write(&f, b"doc").unwrap();
        let outside = d.path().join("ailleurs");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("doc.txt"), b"doc").unwrap();
        std::os::unix::fs::symlink(&real, root.join("lien")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dehors")).unwrap();
        let sha = pb_engine::sha256_file(&f).unwrap();
        let roots = vec![root.clone()];
        let w = owner_worker();
        assert_eq!(verify_clean_claim(&f, &roots, &w, &sha), Ok(()));
        for via in ["lien", "dehors"] {
            let p = root.join(via).join("doc.txt");
            assert!(verify_clean_claim(&p, &roots, &w, &sha).is_err(), "{via}");
        }
        // Le fichier final en lien : refusé aussi.
        let l = real.join("lien.txt");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(verify_clean_claim(&l, &roots, &w, &sha).is_err());
    }

    /// AN-9 : après un arrêt anormal du worker, ses `Clean` non acquis sont purgés et plus rien
    /// n'est écrit ; ceux d'une requête terminée normalement restent.
    #[test]
    fn worker_crash_purges_its_unsettled_clean_verdicts() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        let b = d.path().join("b.txt");
        std::fs::write(&a, b"premier").unwrap();
        std::fs::write(&b, b"second").unwrap();
        let (sa, sb) = (
            pb_engine::sha256_file(&a).unwrap(),
            pb_engine::sha256_file(&b).unwrap(),
        );
        let roots = vec![d.path().to_path_buf()];
        let store = verdict_store();
        let cache = CleanCache::default();
        let (ka, kb) = (
            format!("{sa}:Unknown:0:0:1:2"),
            format!("{sb}:Unknown:0:0:1:2"),
        );

        let mut r = clean_report(&sa);
        r.path = a.to_string_lossy().into_owned();
        worker_puts(&cache, &store, &ka, r, Some(&roots));
        cache.settle(); // requête terminée normalement
        let mut r = clean_report(&sb);
        r.path = b.to_string_lossy().into_owned();
        worker_puts(&cache, &store, &kb, r.clone(), Some(&roots));
        assert!(cached(&store, &kb).is_some());

        assert_eq!(cache.purge(&store), 1);
        assert!(cached(&store, &ka).is_some(), "requête acquise : gardée");
        assert!(
            cached(&store, &kb).is_none(),
            "écrite avant le plantage : purgée"
        );
        // Une vérification encore en file après la purge n'écrit plus rien.
        worker_puts(&cache, &store, &kb, r, Some(&roots));
        assert!(cached(&store, &kb).is_none());
    }

    fn get_or_load<T: Clone>(
        slot: &IdleSlot<T>,
        idle: Duration,
        load: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        slot.get_or_load_at(Instant::now(), idle, crate::clamd::RETRY_AFTER, load)
    }

    /// `inproc_error` vit dans le statut global : les tests du slot qui le posent ou l'effacent
    /// ne doivent pas tourner en parallèle.
    static STATUS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn inproc_engine_unloads_when_idle() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let mut loads = 0;
        let v = get_or_load(&slot, idle, || {
            loads += 1;
            Ok(Arc::new(7))
        });
        assert_eq!(v.as_deref(), Some(&7));
        drop(v);
        // Still in use: kept.
        assert!(!slot.reap_at(Instant::now()));
        assert_eq!(slot.peek().as_deref(), Some(&7));
        // Idle for long enough: unloaded.
        assert!(slot.reap_at(Instant::now() + idle + Duration::from_secs(1)));
        assert!(slot.peek().is_none());
        // Reloaded on demand.
        let v = get_or_load(&slot, idle, || {
            loads += 1;
            Ok(Arc::new(8))
        });
        assert_eq!(v.as_deref(), Some(&8));
        assert_eq!(loads, 2);
    }

    #[test]
    fn inproc_slot_kept_while_a_clone_is_alive() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let held = get_or_load(&slot, idle, || Ok(Arc::new(1))).unwrap();
        let late = Instant::now() + idle + Duration::from_secs(1);
        assert!(!slot.reap_at(late));
        assert!(slot.peek().is_some());
        drop(held);
        // The long analysis counted as a use: a full idle period must pass again.
        assert!(!slot.reap_at(late));
        assert!(slot.reap_at(late + idle + Duration::from_secs(1)));
    }

    /// Échec de chargement : statut posé, pas de nouvel essai pendant `RETRY_AFTER`, puis essai,
    /// succès et statut effacé.
    #[test]
    fn inproc_load_failure_sets_status_and_waits_before_retrying() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let retry = crate::clamd::RETRY_AFTER;
        let t0 = Instant::now();
        let mut loads = 0;
        let v = slot.get_or_load_at(t0, idle, retry, || {
            loads += 1;
            Err("règles illisibles".into())
        });
        assert!(v.is_none());
        assert!(isolation_status()
            .inproc_error
            .is_some_and(|e| e.contains("règles illisibles")));
        // Pendant le délai : aucun essai (le chargement serait relancé pour chaque fichier root).
        let v = slot.get_or_load_at(t0 + retry - Duration::from_secs(1), idle, retry, || {
            loads += 1;
            Ok(Arc::new(1))
        });
        assert!(v.is_none());
        assert_eq!(loads, 1);
        assert!(isolation_status().inproc_error.is_some());
        // Délai écoulé : nouvel essai, réussi, statut effacé.
        let v = slot.get_or_load_at(t0 + retry, idle, retry, || {
            loads += 1;
            Ok(Arc::new(2))
        });
        assert_eq!(v.as_deref(), Some(&2));
        assert_eq!(loads, 2);
        assert!(isolation_status().inproc_error.is_none());
        // Le message de statut général (refus Seatbelt, repli…) n'est pas touché par ce chemin.
    }

    #[test]
    fn inproc_fallback_known_hash_is_malicious_with_sha256() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("payload");
        std::fs::write(&f, b"x").unwrap();
        let mut asked = None;
        let r = hash_report(&f, INPROC_UNAVAILABLE, |h| {
            asked = Some(h.to_string());
            Some(Detection {
                engine: DetectionEngine::HashDb,
                name: "Test.Known".into(),
                severity: Severity::High,
                confidence: 1.0,
                details: None,
            })
        });
        let sha = pb_engine::sha256_file(&f).unwrap();
        assert_eq!(asked.as_deref(), Some(sha.as_str()));
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(r.detections.len(), 1);
    }

    /// Empreinte inconnue : « non analysé » visible (erreur, sha256), ni menace ni alerte Quarantaine.
    #[tokio::test]
    async fn inproc_fallback_unknown_hash_is_not_a_threat_nor_silent() {
        use crate::actions::{process_report, ReportContext};
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("sudoers");
        std::fs::write(&f, b"root ALL=(ALL) ALL\n").unwrap();
        let r = hash_report(&f, INPROC_UNAVAILABLE, |_| None);
        assert!(r.detections.is_empty());
        assert!(r.sha256.is_some());
        let err = r.error.clone().unwrap();
        assert!(err.contains("non analysé"), "{err}");
        // Visible dans le rapport de job : jobs.rs garde tout rapport non Clean ou avec erreur.
        assert!(r.verdict != Verdict::Clean || r.error.is_some());

        let ctx = Arc::new(crate::ctx::Ctx::new(
            Paths::with_root(d.path()),
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        for rc in [
            ReportContext::realtime(),
            ReportContext {
                origin: ScanOrigin::FullScan,
                job_id: Some("j".into()),
                exec: None,
            },
        ] {
            let v = process_report(&ctx, r.clone(), &rc, &f).await;
            assert_eq!(v, Verdict::Clean, "pas de menace comptée");
        }
        let alerts = ctx.store.run(|s| s.list_alerts(100, true)).await.unwrap();
        assert!(alerts.is_empty(), "aucune alerte (ni bouton Quarantaine)");

        // Dossier root non parcouru : erreur seulement.
        let r = hash_report(d.path(), INPROC_UNAVAILABLE, |_| None);
        assert!(r.sha256.is_none() && r.detections.is_empty());
        assert!(r.error.is_some_and(|e| e.contains("non analysé")));
    }

    /// AN-3 : un fichier creux au-delà de la limite n'est pas lu : rapide, sans empreinte, en erreur.
    #[test]
    fn fallback_hash_is_bounded_for_huge_files() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("huge.bin");
        let file = std::fs::File::create(&f).unwrap();
        let mut size = 1u64 << 50;
        while file.set_len(size).is_err() {
            size >>= 1;
            assert!(size > pb_engine::FULL_HASH_LIMIT, "sparse refusé");
        }
        drop(file);
        let mut asked = false;
        let start = Instant::now();
        let r = hash_report(&f, INPROC_UNAVAILABLE, |_| {
            asked = true;
            None
        });
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert!(!asked, "empreinte jamais comparée");
        assert!(r.sha256.is_none() && r.detections.is_empty());
        assert_eq!(r.size, size);
        let err = r.error.unwrap();
        assert!(err.contains("empreinte partielle, non analysé"), "{err}");
        // Lien symbolique : jamais suivi.
        let l = d.path().join("lnk");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(bounded_sha256(&l, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn work_dir_must_be_the_workers_own() {
        let base = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        assert!(work_dir_ok(&base.join("parabellum-scan-501-0123abcd"), 501));
        // Another user's, another place, a crafted name, nothing after the prefix.
        assert!(!work_dir_ok(&base.join("parabellum-scan-0-0123abcd"), 501));
        assert!(!work_dir_ok(
            Path::new("/Users/q/Library/parabellum-scan-501-ab"),
            501
        ));
        assert!(!work_dir_ok(&base.join("parabellum-scan-501-../x"), 501));
        assert!(!work_dir_ok(&base.join("parabellum-scan-501-"), 501));
        assert!(!work_dir_ok(Path::new("/"), 501));
    }

    #[test]
    fn attach_only_what_is_being_scanned() {
        let roots = vec![PathBuf::from("/Users/q/Downloads/a.dmg")];
        let mnt = Path::new("/private/tmp/parabellum-scan-501-ab/mnt");
        assert!(attach_allowed(
            Path::new("/Users/q/Downloads/a.dmg"),
            &roots,
            mnt
        ));
        assert!(attach_allowed(&mnt.join("img-1/inner.dmg"), &roots, mnt));
        assert!(!attach_allowed(
            Path::new("/Users/q/Documents/Secret.dmg"),
            &roots,
            mnt
        ));
        assert!(!attach_allowed(
            Path::new("/Users/q/Downloads/a.dmg"),
            &[],
            mnt
        ));
    }

    /// Copy area of a test, with bounds that can be made small.
    fn test_area(base: PathBuf, max_file: u64, max_total: u64, free_margin: u64) -> CopyArea {
        CopyArea::new(
            base,
            CopyLimits {
                max_file,
                max_total,
                free_margin,
                clone: false,
            },
        )
    }

    /// An identity other than root when the tests run as root, the current one otherwise.
    fn test_identity() -> (u32, u32) {
        // SAFETY: geteuid / getuid / getgid have no preconditions.
        unsafe {
            if libc::geteuid() == 0 {
                (65534, 65534)
            } else {
                (libc::getuid(), libc::getgid())
            }
        }
    }

    /// Makes `p` readable (and traversable) by everyone, for the identity of [`test_identity`].
    fn open_up(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn attach_uses_a_private_copy() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        open_up(d.path(), 0o755);
        let root = d.path().join("Downloads");
        std::fs::create_dir(&root).unwrap();
        open_up(&root, 0o755);
        let image = root.join("a.dmg");
        std::fs::write(&image, b"koly image bytes").unwrap();
        open_up(&image, 0o644);
        let mnt = d.path().join("work/mnt");
        let base = d.path().join("state/attach");
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        let area = CopyArea::new(base.clone(), COPY_LIMITS);
        let (uid, gid) = test_identity();
        let copy = private_copy(
            &image,
            std::slice::from_ref(&root),
            &mnt,
            &area,
            Some((uid, gid)),
        )
        .unwrap();
        let path = copy.path().to_path_buf();
        let dir = path.parent().unwrap().to_path_buf();
        assert_ne!(path, image);
        assert!(path.starts_with(&base));
        assert_eq!(std::fs::read(&path).unwrap(), b"koly image bytes");
        let meta = |p: &Path| std::fs::symlink_metadata(p).unwrap();
        let mode = |p: &Path| meta(p).permissions().mode() & 0o7777;
        assert_eq!(mode(&path), 0o400);
        assert_eq!((meta(&path).uid(), meta(&path).gid()), (uid, gid));
        assert_eq!(mode(&dir), 0o711);
        assert_eq!(mode(&base), 0o711);
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        assert_eq!(meta(&dir).uid(), me);
        // The original is untouched.
        assert_eq!(std::fs::read(&image).unwrap(), b"koly image bytes");
        copy.remove();
        assert!(!path.exists());
        assert!(!dir.exists());
        assert!(base.exists());
        assert_eq!(area.used(), 0);
    }

    #[test]
    fn copy_source_is_read_with_the_given_identity() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return; // Only root can take another identity.
        }
        let d = tempfile::tempdir().unwrap();
        open_up(d.path(), 0o755);
        let root = d.path().join("scan");
        std::fs::create_dir(&root).unwrap();
        open_up(&root, 0o755);
        let image = root.join("p.dmg");
        std::fs::write(&image, b"z").unwrap();
        open_up(&image, 0o600);
        let mnt = d.path().join("work/mnt");
        let area = CopyArea::new(d.path().join("attach"), COPY_LIMITS);
        let roots = std::slice::from_ref(&root);
        let e = private_copy(&image, roots, &mnt, &area, Some(test_identity())).unwrap_err();
        assert!(e.contains("illisible"), "{e}");
        // Once readable by that identity, the same file is copied.
        open_up(&image, 0o644);
        let c = private_copy(&image, roots, &mnt, &area, Some(test_identity())).unwrap();
        assert_eq!(std::fs::read(c.path()).unwrap(), b"z");
        // The daemon's own identity is left as it was on this thread.
        let e = std::fs::File::create(d.path().join("still-root"));
        assert!(e.is_ok());
    }

    #[test]
    fn attach_copy_refuses_what_is_not_a_bounded_regular_file() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        std::fs::create_dir(&root).unwrap();
        let mnt = d.path().join("work/mnt");
        let base = d.path().join("attach");
        let roots = std::slice::from_ref(&root);
        let big = test_area(base.clone(), 1 << 20, 1 << 20, 0);
        // A folder.
        std::fs::create_dir(root.join("b.dmg")).unwrap();
        assert!(private_copy(&root.join("b.dmg"), roots, &mnt, &big, None).is_err());
        // A FIFO (opened without blocking, then refused).
        let fifo = root.join("c.dmg");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(private_copy(&fifo, roots, &mnt, &big, None).is_err());
        // Outside the roots.
        let other = d.path().join("elsewhere.dmg");
        std::fs::write(&other, b"x").unwrap();
        assert!(private_copy(&other, roots, &mnt, &big, None).is_err());
        // Size limit: at the limit it is copied, one byte more is refused and nothing is left.
        let img = root.join("d.dmg");
        std::fs::write(&img, vec![7u8; 64]).unwrap();
        let ok =
            private_copy(&img, roots, &mnt, &test_area(base.clone(), 64, 64, 0), None).unwrap();
        assert_eq!(std::fs::read(ok.path()).unwrap().len(), 64);
        ok.remove();
        let e =
            private_copy(&img, roots, &mnt, &test_area(base.clone(), 63, 64, 0), None).unwrap_err();
        assert!(e.contains("trop grande"), "{e}");
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        // A file inside the mount root is allowed too.
        std::fs::create_dir_all(mnt.join("img-1")).unwrap();
        std::fs::write(mnt.join("img-1/inner.dmg"), b"y").unwrap();
        let inner = private_copy(&mnt.join("img-1/inner.dmg"), &[], &mnt, &big, None).unwrap();
        assert_eq!(std::fs::read(inner.path()).unwrap(), b"y");
        // Dropping the copy removes it as well.
        drop(inner);
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        assert_eq!(big.used(), 0);
    }

    #[test]
    fn copies_held_at_once_are_bounded() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        std::fs::create_dir(&root).unwrap();
        let mnt = d.path().join("work/mnt");
        let roots = std::slice::from_ref(&root);
        let (a, b) = (root.join("a.dmg"), root.join("b.dmg"));
        std::fs::write(&a, vec![1u8; 60]).unwrap();
        std::fs::write(&b, vec![2u8; 60]).unwrap();
        let area = test_area(d.path().join("attach"), 100, 100, 0);
        let first = private_copy(&a, roots, &mnt, &area, None).unwrap();
        assert_eq!(area.used(), 60);
        let e = private_copy(&b, roots, &mnt, &area, None).unwrap_err();
        assert!(e.contains("trop de copies"), "{e}");
        assert_eq!(area.used(), 60);
        // Once the first one is gone, the second fits.
        drop(first);
        assert_eq!(area.used(), 0);
        let second = private_copy(&b, roots, &mnt, &area, None).unwrap();
        assert_eq!(std::fs::read(second.path()).unwrap(), vec![2u8; 60]);
        drop(second);
        // Not enough room left on the volume after the copy: refused, nothing reserved.
        let tight = test_area(d.path().join("attach"), 100, 100, u64::MAX / 2);
        let e = private_copy(&a, roots, &mnt, &tight, None).unwrap_err();
        assert!(e.contains("espace libre"), "{e}");
        assert_eq!(tight.used(), 0);
        assert_eq!(
            std::fs::read_dir(d.path().join("attach")).unwrap().count(),
            0
        );
    }

    #[test]
    fn concurrent_copies_share_the_free_space() {
        let lim = CopyLimits {
            max_file: 1000,
            max_total: 1000,
            free_margin: 10,
            clone: false,
        };
        let mut b = CopyBudget::default();
        // Two copies of 60 bytes started at once, 120 bytes free: the second one would not fit.
        reserve_copy(&mut b, &lim, 60, 120).unwrap();
        let e = reserve_copy(&mut b, &lim, 60, 120).unwrap_err();
        assert!(e.contains("espace libre"), "{e}");
        assert_eq!((b.held, b.pending), (60, 60));
        // Once the first one is written, the volume shows it and the second one is judged on that.
        let m = Mutex::new(b);
        drop(PendingWrite {
            budget: &m,
            len: 60,
        });
        let mut b = m.into_inner().unwrap();
        assert_eq!((b.held, b.pending), (60, 0));
        reserve_copy(&mut b, &lim, 60, 70).unwrap();
        assert_eq!((b.held, b.pending), (120, 60));
        // The total held stays bounded whatever the free space.
        let small = CopyLimits {
            max_total: 150,
            ..lim
        };
        let e = reserve_copy(&mut b, &small, 60, u64::MAX).unwrap_err();
        assert!(e.contains("trop de copies"), "{e}");
    }

    #[test]
    fn attached_images_per_worker_are_bounded() {
        assert!(attach_slots_ok(0, 1).is_ok());
        assert!(attach_slots_ok(MAX_ATTACHED - 1, 1).is_ok());
        assert!(attach_slots_ok(MAX_ATTACHED - 2, 2).is_ok());
        let e = attach_slots_ok(MAX_ATTACHED, 1).unwrap_err();
        assert!(e.contains("trop d'images"), "{e}");
        assert!(attach_slots_ok(MAX_ATTACHED - 1, 2).is_err());
        assert!(attach_slots_ok(usize::MAX, 1).is_err());
    }

    #[test]
    fn stale_attach_copies_are_purged() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("attach");
        std::fs::create_dir_all(base.join("0123abcd")).unwrap();
        std::fs::write(base.join("0123abcd/image.dmg"), b"x").unwrap();
        purge_private_copies(&base);
        assert!(base.exists());
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
    }

    #[test]
    fn attach_refuses_non_normal_paths() {
        let mnt = Path::new("/private/tmp/parabellum-scan-501-ab/mnt");
        let roots = vec![PathBuf::from("/Users/q/Downloads")];
        assert!(!attach_allowed(&mnt.join("../x.dmg"), &roots, mnt));
        // Un dossier voisin dont le nom prolonge celui de la racine n'est pas dans la racine.
        assert!(!attach_allowed(
            Path::new("/Users/q/Downloads!/x.dmg"),
            &roots,
            mnt
        ));
        assert!(!attach_allowed(&mnt.join("img-1/../../x.dmg"), &roots, mnt));
        assert!(!attach_allowed(
            Path::new("/Users/q/Downloads/../x.dmg"),
            &roots,
            mnt
        ));
    }

    #[test]
    fn worker_scores_must_be_finite_and_bounded() {
        let report = |score: &str, confidence: &str| {
            let r = ScanReport {
                detections: vec![Detection {
                    engine: DetectionEngine::Yara,
                    name: "r".into(),
                    severity: Severity::Low,
                    confidence: 0.25,
                    details: None,
                }],
                score: 0.75,
                ..Default::default()
            };
            let r = serde_json::to_string(&r)
                .unwrap()
                .replace("0.75", score)
                .replace("0.25", confidence);
            [
                format!(r#"{{"t":"report","id":1,"report":{r}}}"#),
                format!(r#"{{"t":"cache_put","key":"k","report":{r}}}"#),
            ]
        };
        for line in report("1.0", "0.0") {
            assert!(parse_message(line.as_bytes()).is_ok(), "{line}");
        }
        for (s, c) in [
            ("1e39", "0.5"),
            ("-0.5", "0.5"),
            ("1.5", "0.5"),
            ("0.5", "1e39"),
        ] {
            for line in report(s, c) {
                assert!(parse_message(line.as_bytes()).is_err(), "{line}");
            }
        }
        let hash = r#"{"t":"hash","id":1,"detection":{"engine":"yara","name":"r","severity":"low","confidence":1e39}}"#;
        assert!(parse_message(hash.as_bytes()).is_err());
    }

    #[test]
    fn report_paths_must_belong_to_the_request() {
        let roots = vec![PathBuf::from("/Users/q/Downloads")];
        assert!(path_allowed("/Users/q/Downloads/a.dmg", &roots));
        assert!(path_allowed("/Users/q/Downloads/a.dmg!/x/evil", &roots));
        assert!(path_allowed("/Users/q/Downloads", &roots));
        assert!(!path_allowed("/etc/sudoers", &roots));
        assert!(!path_allowed(
            "/Users/q/Downloads/../../../etc/sudoers",
            &roots
        ));
        assert!(!path_allowed("/Users/q/DownloadsX/a", &roots));
        assert!(!path_allowed("relative/a", &roots));
        assert!(!path_allowed("/etc/sudoers!//Users/q/Downloads/a", &roots));
    }

    #[test]
    fn permission_errors() {
        assert!(is_permission_error(
            "cannot read: Permission denied (os error 13)"
        ));
        assert!(is_permission_error(
            "cannot access: Operation not permitted (os error 1)"
        ));
        assert!(!is_permission_error("zip: invalid archive"));
    }

    #[test]
    fn worker_config_has_no_secrets() {
        let mut cfg = Config::default();
        cfg.privacy.virustotal_api_key = Some("secret-vt".into());
        let w = worker_config(&cfg);
        let json = serde_json::to_string(&w).unwrap();
        assert!(!json.contains("secret-vt"));
        assert_eq!(w.scan, cfg.scan);
    }

    // --- Audit AN-2 : refus du worker vérifiés avant toute analyse en root ---

    fn node(kind: NodeKind, uid: u32, gid: u32, mode: u32) -> Node {
        Node {
            kind,
            uid,
            gid,
            mode,
            nlink: 1,
        }
    }

    /// Worker de l'utilisateur console (uid 501, groupe `staff`).
    fn user_worker() -> WorkerCred {
        WorkerCred {
            uid: 501,
            gids: vec![20],
        }
    }

    /// `/`, `/private`, `/private/var` : root, 0755, verrouillés.
    fn locked_chain() -> Vec<Node> {
        vec![
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 0, 0, 0o755),
        ]
    }

    /// `/`, `/private`, `/private/tmp` (root, collant, modifiable par tous).
    fn tmp_chain() -> Vec<Node> {
        vec![
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 0, 0, 0o1777),
        ]
    }

    #[test]
    fn false_refusal_is_not_scanned_as_root() {
        // Fichier root lisible par tous, chaîne verrouillée par root, annoncé « Permission denied » :
        // faux refus.
        let file = node(NodeKind::File, 0, 0, 0o644);
        let chain = locked_chain();
        let check = classify_refusal(&file, Some(&chain), &user_worker(), true);
        assert_eq!(check, RefusalCheck::FalseRefusal);
        assert_ne!(check, RefusalCheck::Verified);
        // Pas d'analyse root : empreinte seule, erreur explicite.
        assert!(check.hash_only());
        assert_eq!(
            check.note(),
            "refus du worker non vérifié : non analysé en root"
        );
        // Lisible par le groupe du worker seulement : même verdict.
        let group = node(NodeKind::File, 0, 20, 0o640);
        assert_eq!(
            classify_refusal(&group, Some(&chain), &user_worker(), true),
            RefusalCheck::FalseRefusal
        );
        // `EPERM` (TCC, SIP) sur un fichier aux bits ouverts : pas d'analyse root, pas de signalement.
        assert_eq!(
            classify_refusal(&file, Some(&chain), &user_worker(), false),
            RefusalCheck::Unverifiable
        );
        // Un dossier de l'utilisateur dans la chaîne (lien physique vers un fichier root 0644, ou
        // `chmod 000` puis `755` sur ce dossier) : refus fabricable, jamais conclu en faux refus, le
        // worker n'est pas arrêté.
        let mut user_chain = locked_chain();
        user_chain.push(node(NodeKind::Dir, 501, 20, 0o755));
        let check = classify_refusal(&file, Some(&user_chain), &user_worker(), true);
        assert_eq!(check, RefusalCheck::UnsafeParent);
        // Ni analyse root ni empreinte (lien physique vers un fichier root illisible).
        assert!(!check.hash_only());
        assert_eq!(
            check.note(),
            "refus du worker sur un fichier root : parent modifiable (ou illisible), non analysé"
        );
        // Le worker est signalé.
        let before = isolation_status().suspect_refusals;
        note_suspect_refusal(Path::new("/private/tmp/x"));
        assert!(isolation_status().suspect_refusals > before);

        // Sur le disque, en root : `/tmp` (1777) n'est jamais verrouillé, aucun faux refus n'y est
        // conclu. Sous `/root` (0700, verrouillé, non traversable par le worker) : refus réel accepté,
        // sauf avec un second lien physique.
        // SAFETY: geteuid n'a pas de précondition.
        if unsafe { libc::geteuid() } == 0 {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir_in("/tmp").unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let roots = [dir.path().to_path_buf()];
            let f = dir.path().join("lisible");
            std::fs::write(&f, b"x").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
            let k = check_refusal(&f, &roots, &user_worker(), true);
            assert_eq!(k.check, RefusalCheck::UnsafeParent);
            if std::fs::symlink_metadata("/root").is_ok_and(|m| Node::of(&m).locked_dir()) {
                let dir = tempfile::tempdir_in("/root").unwrap();
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                let roots = [dir.path().to_path_buf()];
                let f = dir.path().join("illisible");
                std::fs::write(&f, b"x").unwrap();
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
                let k = check_refusal(&f, &roots, &user_worker(), true);
                assert_eq!(k.check, RefusalCheck::Verified);
                assert_eq!(k.canon, std::fs::canonicalize(&f).unwrap());
                let m = std::fs::symlink_metadata(&f).unwrap();
                assert_eq!(k.pin(), (m.dev(), m.ino(), 0));
                std::fs::hard_link(&f, dir.path().join("second")).unwrap();
                let k = check_refusal(&f, &roots, &user_worker(), true);
                assert_eq!(k.check, RefusalCheck::HardLinked);
            }
        }
    }

    #[test]
    fn sticky_world_writable_dir_is_never_locked() {
        // `/private/tmp` (1777) : fichier 000 créé par l'utilisateur (refus réel), remplacé par
        // `rename` par un lien physique vers un fichier root 0644 ou 0600. Ni faux refus (le vrai
        // worker serait tué) ni analyse root d'un fichier choisi par l'utilisateur.
        for mode in [0o644, 0o600] {
            let file = node(NodeKind::File, 0, 0, mode);
            let check = classify_refusal(&file, Some(&tmp_chain()), &user_worker(), true);
            assert_ne!(check, RefusalCheck::FalseRefusal);
            assert_ne!(check, RefusalCheck::Verified);
            assert_eq!(check, RefusalCheck::UnsafeParent);
            assert!(!check.hash_only());
        }
        assert!(!node(NodeKind::Dir, 0, 0, 0o1777).locked_dir());
        assert!(!node(NodeKind::Dir, 0, 0, 0o1775).locked_dir());
        assert!(node(NodeKind::Dir, 0, 0, 0o1755).locked_dir());
    }

    #[test]
    fn hard_linked_root_file_is_neither_verified_nor_false_refusal() {
        for mode in [0o644, 0o600] {
            let mut file = node(NodeKind::File, 0, 0, mode);
            file.nlink = 2;
            let check = classify_refusal(&file, Some(&locked_chain()), &user_worker(), true);
            assert_eq!(check, RefusalCheck::HardLinked);
            assert!(check.hash_only());
        }
    }

    #[test]
    fn fallback_hash_gives_up_after_its_budget() {
        // Lecture lente mais sans fin : le budget est vérifié entre deux lectures.
        struct Slow;
        impl std::io::Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(20));
                Ok(buf.len().min(16))
            }
        }
        let start = Instant::now();
        let err = hash_reader(Slow, Duration::from_millis(100)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("hachage trop long"), "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            hash_reader(&b"abc"[..], Duration::from_secs(5)).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Une FIFO (ouverture bloquante sans `O_NONBLOCK`) : rendue tout de suite, jamais lue.
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: chaîne C valide terminée par NUL.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let start = Instant::now();
        let fb = fallback_hash(&fifo, Duration::from_millis(500), None);
        assert!(fb.sha.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn user_mounted_volumes_are_not_trusted() {
        // Image disque attachée par l'utilisateur (`hdiutil attach`, sans root) : `f_owner` = 501.
        assert!(!mac_volume_trusted(MNT_LOCAL, 501, b"apfs"));
        // Propriétaires ignorés : non fiable même monté par root.
        assert!(!mac_volume_trusted(
            MNT_LOCAL | MNT_IGNORE_OWNERSHIP,
            0,
            b"hfs"
        ));
        // Volume système / données : root + `MNT_LOCAL`.
        assert!(mac_volume_trusted(MNT_LOCAL, 0, b"apfs"));
        // macFUSE, même local et monté par root.
        assert!(!mac_volume_trusted(MNT_LOCAL, 0, b"macfuse"));
        assert!(!mac_volume_trusted(MNT_LOCAL, 0, b"osxfuse"));
        // Non local (SMB, NFS).
        assert!(!mac_volume_trusted(0, 0, b"smbfs"));
    }

    #[test]
    fn bounded_fs_calls_give_up_and_are_capped() {
        // Appel qui bloque sans fin (open / lstat / read sur FUSE ou SMB) : l'appelant rend la main
        // au budget, le fil abandonné garde sa place jusqu'à sa vraie fin, et au-delà du plafond
        // rien n'est lancé.
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let block = || {
            let (release, rx) = std::sync::mpsc::channel::<()>();
            let start = Instant::now();
            let r = run_bounded(&SLOTS, 2, Duration::from_millis(50), move || {
                let _ = rx.recv();
            });
            assert_eq!(r, Err(Bounded::TimedOut));
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "{:?}",
                start.elapsed()
            );
            release
        };
        let first = block();
        let second = block();
        assert_eq!(SLOTS.load(Ordering::SeqCst), 2);
        // Plafond atteint : refus immédiat, sans lancer la fermeture.
        let ran = Arc::new(AtomicBool::new(false));
        let r2 = ran.clone();
        let r = run_bounded(&SLOTS, 2, Duration::from_secs(1), move || {
            r2.store(true, Ordering::SeqCst)
        });
        assert_eq!(r, Err(Bounded::Busy));
        assert!(!ran.load(Ordering::SeqCst));
        // Fin réelle d'un fil : sa place est rendue.
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(5);
        while SLOTS.load(Ordering::SeqCst) > 1 {
            assert!(Instant::now() < deadline, "place jamais rendue");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(run_bounded(&SLOTS, 2, Duration::from_secs(5), || 7), Ok(7));
        drop(second);
        let deadline = Instant::now() + Duration::from_secs(5);
        while SLOTS.load(Ordering::SeqCst) > 0 {
            assert!(Instant::now() < deadline, "place jamais rendue");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Le plafond du repli par empreinte existe et reste petit.
        const { assert!(MAX_HASHING <= 4) };
    }

    #[test]
    fn fallback_hash_refuses_a_changed_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a");
        std::fs::write(&f, b"abc").unwrap();
        let m = std::fs::symlink_metadata(&f).unwrap();
        let ok = (m.dev(), m.ino(), m.uid());
        assert!(fallback_hash(&f, Duration::from_secs(5), Some(ok))
            .sha
            .is_ok());
        let other = (m.dev(), m.ino() + 1, m.uid());
        let err = fallback_hash(&f, Duration::from_secs(5), Some(other))
            .sha
            .unwrap_err();
        assert!(
            err.to_string().contains("changé depuis la vérification"),
            "{err}"
        );
        let r = hash_report_pinned(&f, "note", Some(other), |_| None);
        assert!(r.sha256.is_none());
    }

    #[test]
    fn root_file_really_unreadable_is_accepted() {
        let chain = locked_chain();
        let file = node(NodeKind::File, 0, 0, 0o600);
        assert_eq!(
            classify_refusal(&file, Some(&chain), &user_worker(), true),
            RefusalCheck::Verified
        );
        // Lisible par tous mais derrière un dossier que le worker ne traverse pas : refus réel.
        let mut closed = chain.clone();
        closed.push(node(NodeKind::Dir, 0, 0, 0o700));
        let open = node(NodeKind::File, 0, 0, 0o644);
        assert_eq!(
            classify_refusal(&open, Some(&closed), &user_worker(), true),
            RefusalCheck::Verified
        );
        // Groupe root lisible, worker hors du groupe, « autres » sans lecture : refus réel.
        let g = node(NodeKind::File, 0, 80, 0o640);
        assert_eq!(
            classify_refusal(&g, Some(&chain), &user_worker(), true),
            RefusalCheck::Verified
        );
    }

    #[test]
    fn writable_root_file_is_hash_only() {
        // Root, illisible par le worker, mais modifiable par le groupe ou les autres : son contenu
        // ne prouve rien, empreinte seule.
        for mode in [0o620, 0o602, 0o622] {
            let file = node(NodeKind::File, 0, 80, mode);
            let check = classify_refusal(&file, Some(&locked_chain()), &user_worker(), true);
            assert_eq!(check, RefusalCheck::WritableFile, "{mode:o}");
            assert!(check.hash_only());
        }
    }

    #[test]
    fn root_file_under_writable_parent_is_not_scanned_as_root() {
        // `/Applications` : root:admin 0775, pas collant (le groupe peut échanger le fichier).
        let chain = vec![
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 0, 80, 0o775),
        ];
        let file = node(NodeKind::File, 0, 0, 0o600);
        assert_eq!(
            classify_refusal(&file, Some(&chain), &user_worker(), true),
            RefusalCheck::UnsafeParent
        );
        // Dossier du worker dans la chaîne.
        let chain = vec![
            node(NodeKind::Dir, 0, 0, 0o755),
            node(NodeKind::Dir, 501, 20, 0o700),
        ];
        assert_eq!(
            classify_refusal(&file, Some(&chain), &user_worker(), true),
            RefusalCheck::UnsafeParent
        );
        // Chemin illisible : rien n'est vérifiable, ni analyse root ni empreinte.
        assert_eq!(
            classify_refusal(&file, None, &user_worker(), true),
            RefusalCheck::UnsafeParent
        );
        assert!(!RefusalCheck::UnsafeParent.hash_only());
    }

    #[test]
    fn refused_path_outside_the_request_is_not_read() {
        // Un lien dans un dossier du chemin mène hors de la demande : ni analyse root ni empreinte.
        let req = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("secret"), b"x").unwrap();
        let link = req.path().join("lien");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        let roots = [req.path().to_path_buf()];
        let k = check_refusal(&link.join("secret"), &roots, &user_worker(), true);
        assert_eq!(k.check, RefusalCheck::OutsideRoots);
        assert!(!k.check.hash_only());
        // Dans la demande : la vérification continue.
        std::fs::write(req.path().join("f"), b"x").unwrap();
        let k = check_refusal(&req.path().join("f"), &roots, &user_worker(), true);
        assert_ne!(k.check, RefusalCheck::OutsideRoots);
    }

    #[test]
    fn refused_root_dir_is_not_walked() {
        // `{"path":"/private/tmp","error":"Permission denied"}` d'un worker compromis.
        let dir = node(NodeKind::Dir, 0, 0, 0o1777);
        let chain = locked_chain()[..2].to_vec();
        let check = classify_refusal(&dir, Some(&chain), &user_worker(), true);
        assert_eq!(check, RefusalCheck::Dir);
        assert!(!check.hash_only());
        assert_eq!(
            refusal_report(Path::new("/private/tmp"), check)
                .error
                .as_deref(),
            Some("dossier refusé par le worker : non parcouru, non analysé")
        );
        let d = tempfile::tempdir().unwrap();
        let roots = [d.path().to_path_buf()];
        let k = check_refusal(d.path(), &roots, &user_worker(), true);
        // SAFETY: geteuid n'a pas de précondition.
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(k.check, RefusalCheck::Dir);
        } else {
            assert_eq!(
                k.check,
                RefusalCheck::NotRoot {
                    regular_file: false
                }
            );
        }
    }

    #[test]
    fn refused_symlink_is_never_opened() {
        let link = node(NodeKind::Symlink, 0, 0, 0o755);
        assert_eq!(
            classify_refusal(&link, Some(&locked_chain()), &user_worker(), true),
            RefusalCheck::NotRegular
        );
        assert!(!RefusalCheck::NotRegular.hash_only());
        let fifo = node(NodeKind::Other, 0, 0, 0o600);
        assert_eq!(
            classify_refusal(&fifo, Some(&locked_chain()), &user_worker(), true),
            RefusalCheck::NotRegular
        );
        // Sur le disque : lien vers un fichier 0600, jamais suivi.
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("cible");
        std::fs::write(&target, b"x").unwrap();
        let l = d.path().join("lien");
        std::os::unix::fs::symlink(&target, &l).unwrap();
        let roots = [d.path().to_path_buf()];
        let k = check_refusal(&l, &roots, &user_worker(), true);
        assert_eq!(k.check, RefusalCheck::NotRegular);
    }

    #[test]
    fn eacces_only_for_mode_refusals() {
        assert!(is_eacces("cannot read: Permission denied (os error 13)"));
        assert!(!is_eacces(
            "cannot access: Operation not permitted (os error 1)"
        ));
    }
}
