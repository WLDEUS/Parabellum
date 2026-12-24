//! `parabellumd` internals (library so integration tests can run a daemon in-process).
//!
//! Layout:
//! - [`daemon`]: startup / shutdown of every task,
//! - [`ipc`] + [`router`] + [`auth`]: Unix-socket server, per-request peer checks, administrator
//!   approval (Authorization Services), one handler per command,
//! - [`store`]: SQLite (alerts, jobs, findings, history, devices, persistence, lists, stats, update log),
//! - [`jobs`]: scan job manager; [`realtime`]: monitor events → scans; [`actions`]: verdict policy & alerts,
//! - [`persistence`], [`devices`], [`baseline`]: monitor-specific handling,
//! - [`scheduler`]: updates, retro-hunts, osquery, battery; [`status`], [`report`],
//! - [`backends`]: traits the other crates are plugged into ([`adapters`] = production wiring),
//! - [`guard`]: behaviour detection (info-stealers, ransomware decoys / mass encryption) and APFS snapshots,
//! - [`vpn`] / [`privacy`]: glue to pb-vpn (VPN, kill switch, network guard) and pb-privacy (GDPR requests,
//!   breaches, aliases),
//! - [`panic`]: panic button (network cut),
//! - [`tor`]: Tor mode for chosen applications,
//! - [`system`], [`setup`]: platform helpers, directories, logging, config file.

pub mod actions;
pub mod adapters;
pub mod alert_export;
pub mod auth;
pub mod backends;
pub mod baseline;
pub mod bus;
pub mod clamd;
pub mod ctx;
pub mod daemon;
pub mod daily;
pub mod devices;
pub mod fullscan;
pub mod guard;
pub mod ipc;
pub mod iphone;
pub mod jobs;
pub mod mailagent;
pub mod own;
pub mod panic;
pub mod persistence;
pub mod posture;
pub mod privacy;
pub mod procs;
pub mod realtime;
pub mod report;
pub mod router;
pub mod scanworker;
pub mod scheduler;
pub mod setup;
pub mod spyware;
pub mod status;
pub mod store;
pub mod system;
// ----- Travel mode -----
pub mod travel;
// ----- Tor mode -----
pub mod tor;
// ----- Mac identity traces -----
pub mod identity;
pub mod virustotal;
pub mod vpn;
// Intelligence (domain model + behaviour baseline)
pub mod intel;
// ----- Local network & permissions audit -----
pub mod lan;
pub mod permissions;
