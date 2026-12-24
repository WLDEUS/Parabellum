//! Encrypted file transfer by link (design: `docs/TRANSFER.md`).
//!
//! - [`archive`]: files and folders to a tar stream without any metadata of the Mac, and the strict extractor
//!   for the (hostile) other direction.
//! - [`seal()`] / [`open()`]: that archive inside the age format, one post-quantum key per transfer, plus an
//!   optional password layer.
//! - [`TransferLink`]: the `parabellum://receive#…` link that carries the key.
//! - [`serve()`]: hands the encrypted file over from a throwaway onion service on the sender's Mac.
//! - [`fetch()`]: downloads it, from that service or from an https address.
//! - [`proxy`]: the local SOCKS proxy of the Tor mode for chosen apps (design: `docs/TOR-MODE.md`).
//!
//! Everything runs without privileges. The first three are synchronous and never touch the network; the others
//! are async (tokio) and only ever talk through Tor ([`tor`]): there is no direct connection to fall back to.
#![deny(unsafe_code)]

pub mod archive;
pub mod fetch;
mod http;
pub mod link;
pub mod proxy;
pub mod seal;
pub mod serve;
pub mod tor;

use std::io;

pub use age::secrecy::zeroize::{self, Zeroizing};
pub use age::secrecy::{ExposeSecret, SecretString};
pub use archive::{pack, padme, unpack, Filter, Limits, Manifest, Received};
pub use fetch::{fetch, FetchEvent, Fetched};
pub use link::{Source, TransferKey, TransferLink};
pub use proxy::ProxyStatus;
pub use seal::{open, seal, seal_filtered};
pub use serve::{serve, Outcome, ServeEvent, ServeOptions};
pub use tokio_util::sync::CancellationToken;
pub use tor::{forget_tor_state, TorConfig};

pub type Result<T> = std::result::Result<T, TransferError>;

/// Messages are shown to the user as is (French). They never contain a key, a password or a name chosen by the
/// sender of a received file.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    // --- sending ---
    #[error("rien à envoyer : choisissez au moins un fichier ou un dossier")]
    NothingToSend,
    #[error("« {name} » n'est ni un fichier ni un dossier ordinaire (lien symbolique ou fichier spécial)")]
    UnsupportedSource { name: String },
    #[error("« {name} » ne peut pas être envoyé : {reason}")]
    UnsupportedName { name: String, reason: &'static str },
    #[error("impossible de lire « {name} » : {source}")]
    SourceRead {
        name: String,
        #[source]
        source: io::Error,
    },
    #[error("« {name} » a changé pendant la lecture : réessayez quand il n'est plus modifié")]
    SourceChanged { name: String },
    #[error("le mot de passe est vide")]
    EmptyPassword,

    // --- link ---
    #[error("lien de transfert invalide : {0}")]
    InvalidLink(&'static str),
    #[error("ce lien vient d'une version plus récente de Parabellum : mettez Parabellum à jour")]
    UnsupportedLinkVersion,
    #[error("clé de transfert invalide")]
    InvalidKey,

    // --- receiving ---
    #[error("ce fichier n'est pas un transfert chiffré")]
    NotATransfer,
    #[error("la clé du lien n'ouvre pas ce fichier")]
    WrongKey,
    #[error("ce transfert est protégé par un mot de passe")]
    PasswordRequired,
    #[error("mot de passe incorrect")]
    WrongPassword,
    #[error(
        "un mot de passe a été donné mais ce transfert n'en a pas : vérifiez avec l'expéditeur"
    )]
    PasswordUnexpected,
    #[error(
        "ce transfert demande un calcul de mot de passe anormalement lourd : ouverture refusée"
    )]
    ExcessiveWork,
    #[error("le fichier chiffré est incomplet")]
    Truncated,
    #[error("le fichier chiffré est abîmé ou a été modifié")]
    Corrupted,
    #[error("contenu refusé : {0}")]
    UnsafeContent(&'static str),
    #[error("contenu refusé : deux éléments portent le même nom")]
    NameCollision,

    // --- network ---
    #[error("un autre transfert du même type est déjà en cours")]
    Busy,
    #[error("le dossier de Tor est inutilisable (droits ou contenu)")]
    TorState,
    #[error("connexion à Tor impossible : vérifiez la connexion internet ; Tor est peut-être bloqué sur ce réseau")]
    TorUnreachable,
    #[error("l'adresse du transfert n'a pas pu être ouverte sur le réseau Tor : réessayez")]
    ServiceUnreachable,
    #[error("l'expéditeur est injoignable : son Mac doit être allumé, avec le transfert en cours")]
    OnionUnreachable,
    #[error("le serveur du fichier est injoignable par Tor")]
    HostUnreachable,
    #[error("le serveur refuse de donner le fichier (réponse {status})")]
    HttpStatus { status: u16 },
    #[error("réponse incorrecte du serveur : {0}")]
    BadResponse(&'static str),
    #[error("le fichier a changé sur le serveur pendant le téléchargement")]
    RemoteChanged,
    #[error("la connexion a été coupée")]
    ConnectionLost,
    #[error("plus rien n'arrive : délai dépassé")]
    Timeout,
    #[error("transfert annulé")]
    Cancelled,

    // --- both ---
    #[error("trop d'éléments (maximum {max})")]
    TooManyEntries { max: u64 },
    #[error("contenu trop volumineux (maximum {max} octets)")]
    TooLarge { max: u64 },
    #[error("espace disque insuffisant")]
    DiskFull,
    #[error("erreur de lecture ou d'écriture : {0}")]
    Io(#[source] io::Error),
}

impl TransferError {
    /// Stable identifier for the app: never rename one.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NothingToSend => "nothing_to_send",
            Self::UnsupportedSource { .. } => "unsupported_source",
            Self::UnsupportedName { .. } => "unsupported_name",
            Self::SourceRead { .. } => "source_read",
            Self::SourceChanged { .. } => "source_changed",
            Self::EmptyPassword => "empty_password",
            Self::InvalidLink(_) => "invalid_link",
            Self::UnsupportedLinkVersion => "unsupported_link_version",
            Self::InvalidKey => "invalid_key",
            Self::NotATransfer => "not_a_transfer",
            Self::WrongKey => "wrong_key",
            Self::PasswordRequired => "password_required",
            Self::WrongPassword => "wrong_password",
            Self::PasswordUnexpected => "password_unexpected",
            Self::ExcessiveWork => "excessive_work",
            Self::Truncated => "truncated",
            Self::Corrupted => "corrupted",
            Self::UnsafeContent(_) => "unsafe_content",
            Self::NameCollision => "name_collision",
            Self::Busy => "busy",
            Self::TorState => "tor_state",
            Self::TorUnreachable => "tor_unreachable",
            Self::ServiceUnreachable => "service_unreachable",
            Self::OnionUnreachable => "onion_unreachable",
            Self::HostUnreachable => "host_unreachable",
            Self::HttpStatus { .. } => "http_status",
            Self::BadResponse(_) => "bad_response",
            Self::RemoteChanged => "remote_changed",
            Self::ConnectionLost => "connection_lost",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::TooManyEntries { .. } => "too_many_entries",
            Self::TooLarge { .. } => "too_large",
            Self::DiskFull => "disk_full",
            Self::Io(_) => "io",
        }
    }

    /// An error while reading the encrypted input: age reports a failed authentication as `InvalidData` and a
    /// stream cut on a chunk boundary as `UnexpectedEof`.
    pub(crate) fn from_input(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Self::Truncated,
            io::ErrorKind::InvalidData => Self::Corrupted,
            _ => Self::Io(error),
        }
    }
}

impl From<io::Error> for TransferError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::DiskFull,
            _ => Self::Io(error),
        }
    }
}
