//! `parabellum document convert`: turns a suspicious PDF into a new PDF made only of images, like
//! Dangerzone. Runs as the user, never through the daemon.
//!
//! - [`supervisor`]: trusted parent. Never parses the document; checks everything the worker sends,
//! - [`worker`]: hostile side. The only code that reads the document, inside [`isolation`],
//! - [`pdfout`]: writes the copy from pixels only.
//!
//! Worker → supervisor stream (its stdout), little endian: [`MAGIC`]; [`TAG_ISOLATED`], sent
//! before the first byte of the document is read; [`TAG_HEADER`] + u32 total pages; per page [`TAG_PAGE`] + u8 flags + u32 width + u32 height + width × height × 3 bytes RGB;
//! [`TAG_END`]. Or, between two frames, [`TAG_ERROR`] + u8 [`WorkerError`] and nothing more; which
//! errors are accepted depends on the [`Stage`].

pub mod command;
pub mod geometry;
pub mod isolation;
pub mod pdfout;
#[cfg(target_os = "macos")]
mod render_macos;
pub mod signals;
pub mod supervisor;
#[cfg(test)]
mod testpdf;
pub mod worker;

use std::time::Duration;

/// Only argument of the worker process.
pub const WORKER_ARG: &str = "--document-worker";

/// Max size of the source document.
pub const MAX_SOURCE: u64 = 100_000_000;
/// Max pages converted; the copy is marked truncated beyond.
pub const MAX_PAGES: u32 = 300;
/// Max page count a document may announce.
pub const MAX_TOTAL_PAGES: u32 = 100_000;
/// Max width or height of a page, in pixels.
pub const MAX_SIDE: u32 = 5000;
/// Max pixels of a page.
pub const MAX_PIXELS: u32 = 12_000_000;
/// Max size of the copy.
pub const MAX_OUTPUT: u64 = 500_000_000;
/// Resolution of the images.
pub const DPI: u32 = 200;
/// Max duration of a conversion.
pub const WALL_TIME: Duration = Duration::from_secs(180);
/// Max memory of the worker.
pub const MAX_MEMORY: u64 = 1 << 30;

pub const MAGIC: [u8; 8] = *b"PBDOC1\0\0";
/// The worker is locked down; from here on, assume that the document controls what it says.
pub const TAG_ISOLATED: u8 = b'I';
pub const TAG_HEADER: u8 = b'H';
pub const TAG_PAGE: u8 = b'P';
pub const TAG_END: u8 = b'E';
pub const TAG_ERROR: u8 = b'X';
/// Page flag: annotations or form fields (other than links) were not drawn.
pub const FLAG_ANNOTATIONS: u8 = 1;

/// Why the worker gave up; the only thing it can say besides pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkerError {
    Isolation = 1,
    Unavailable = 2,
    Protected = 3,
    Invalid = 4,
    TooLarge = 5,
    AsRoot = 6,
}

impl WorkerError {
    pub fn from_byte(b: u8) -> Option<Self> {
        [
            Self::Isolation,
            Self::Unavailable,
            Self::Protected,
            Self::Invalid,
            Self::TooLarge,
            Self::AsRoot,
        ]
        .into_iter()
        .find(|e| *e as u8 == b)
    }

    /// Errors that say "not read" are only believed before the document is read, and so on.
    pub fn possible_at(self, stage: Stage) -> bool {
        match self {
            Self::Isolation | Self::Unavailable | Self::AsRoot => stage == Stage::Starting,
            Self::Protected | Self::TooLarge => stage == Stage::Opening,
            Self::Invalid => stage != Stage::Starting,
        }
    }
}

/// Progress of the worker, as seen in its stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Before [`TAG_ISOLATED`]: the document has not been read.
    Starting,
    /// Before [`TAG_HEADER`].
    Opening,
    Pages,
}

/// Failure of a conversion, as shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentError {
    AsRoot,
    NotFound,
    NotRegular,
    TooLarge,
    Unsupported,
    Word,
    Protected,
    Invalid,
    Crashed,
    Timeout,
    Memory,
    /// The memory of the worker could no longer be measured.
    Unwatched,
    Interrupted,
    Isolation,
    Protocol,
    Output,
    Unavailable,
}

impl DocumentError {
    /// Stable code of the `--json` output.
    pub fn code(self) -> &'static str {
        match self {
            Self::AsRoot => "as_root",
            Self::NotFound => "not_found",
            Self::NotRegular => "not_regular",
            Self::TooLarge => "too_large",
            Self::Unsupported | Self::Word => "unsupported",
            Self::Protected => "protected",
            Self::Invalid => "invalid",
            Self::Crashed => "crashed",
            Self::Timeout => "timeout",
            Self::Memory => "memory",
            Self::Unwatched => "unwatched",
            Self::Interrupted => "interrupted",
            Self::Isolation => "isolation",
            Self::Protocol => "protocol",
            Self::Output => "output",
            Self::Unavailable => "unavailable",
        }
    }
}

impl std::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AsRoot => {
                "à lancer sans sudo : un document suspect ne doit jamais être lu avec les droits \
                 administrateur"
            }
            Self::NotFound => "document introuvable ou illisible",
            Self::NotRegular => "ce n'est pas un fichier ordinaire",
            Self::TooLarge => "document trop gros (100 Mo au maximum)",
            Self::Unsupported => "ce fichier n'est pas un PDF : seuls les PDF peuvent être convertis",
            Self::Word => {
                "ce fichier ressemble à un document Word, pas encore pris en charge : demandez un PDF \
                 à l'expéditeur, ou ne l'ouvrez pas"
            }
            Self::Protected => "ce PDF est protégé par un mot de passe : il ne peut pas être converti",
            Self::Invalid => "ce PDF est illisible, abîmé ou vide",
            Self::Crashed => {
                "le document a fait échouer la conversion (arrêt brutal du convertisseur) : ne l'ouvrez pas"
            }
            Self::Timeout => {
                "le document a fait échouer la conversion (temps maximal dépassé) : ne l'ouvrez pas"
            }
            Self::Memory => {
                "le document a fait échouer la conversion (mémoire maximale dépassée) : ne l'ouvrez pas"
            }
            Self::Unwatched => {
                "le convertisseur n'a plus pu être surveillé : conversion arrêtée par prudence, sans copie"
            }
            Self::Interrupted => "conversion interrompue, sans copie",
            Self::Isolation => {
                "le convertisseur n'a pas pu être isolé : le document n'a pas été lu"
            }
            Self::Protocol => {
                "le document a fait échouer la conversion (réponse incohérente du convertisseur) : ne \
                 l'ouvrez pas"
            }
            Self::Output => "impossible d'écrire la copie (droits du dossier ou place disque)",
            Self::Unavailable => "la conversion de documents n'existe que sur macOS",
        })
    }
}

impl std::error::Error for DocumentError {}

impl From<WorkerError> for DocumentError {
    fn from(e: WorkerError) -> Self {
        match e {
            WorkerError::Isolation => Self::Isolation,
            WorkerError::Unavailable => Self::Unavailable,
            WorkerError::Protected => Self::Protected,
            WorkerError::Invalid => Self::Invalid,
            WorkerError::TooLarge => Self::TooLarge,
            WorkerError::AsRoot => Self::AsRoot,
        }
    }
}
