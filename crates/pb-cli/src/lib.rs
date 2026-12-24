//! `parabellum` command-line client (library part, reused by the daemon's end-to-end tests).
//!
//! - [`cli`]: clap definition (French help),
//! - [`client`]: synchronous JSON-lines client over the Unix socket,
//! - [`commands`]: execution + exit codes,
//! - [`format`]: human-readable tables,
//! - [`protect`]: `vpn`, `guard` and `privacy` commands,
//! - [`vault`]: encrypted vault and secure delete (local, as the user),
//! - [`clean`]: Mac cleaning (local, as the user),
//! - [`document`]: suspicious document to image-only PDF (local, as the user, isolated worker).
//! - [`transfer`]: encrypted file transfer over Tor (local, as the user).
//! - [`tor_proxy`]: Tor client of the chosen apps (started by the daemon, unprivileged).

pub mod clean;
pub mod cli;
pub mod client;
pub mod commands;
pub mod document;
pub mod format;
pub mod protect;
pub mod tor_proxy;
pub mod transfer;
pub mod vault;
// Intelligence (domain model + behaviour baseline)
pub mod intel;
// ----- Local network & permissions audit -----
pub mod audit;
// ----- Travel mode -----
pub mod travel;
// ----- Panic button -----
pub mod panic;
// ----- Tor mode -----
pub mod tor;
// ----- Mac identity traces -----
pub mod identity;

pub use cli::Cli;
pub use commands::{run, Output};
