//! Panic button (`panic_*` commands): glue to [`pb_vpn::netcut::NetCut`]. Independent of the VPN service, so
//! it also works in safe mode. The cut survives the daemon: only startup recovery (`main.rs`) and an
//! administrator remove it. Meanwhile [`watch_loop`] puts back what another tool would have undone.

use crate::ctx::Ctx;
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::PanicStatus;
use pb_core::paths::Paths;
use pb_vpn::netcut::NetCut;
use pb_vpn::VpnError;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// `Ctx::panic`.
pub type Panic = Arc<NetCut>;

pub fn new(paths: &Paths) -> Panic {
    let sys = Arc::new(pb_vpn::sys::RealSystem::new());
    Arc::new(NetCut::new(sys, &paths.vpn_dir()))
}

pub fn status(ctx: &Ctx) -> PanicStatus {
    ctx.panic.status()
}

pub async fn cut_network(ctx: &Ctx) -> Result<PanicStatus, IpcError> {
    let cut = ctx.panic.clone();
    let r = apply(ctx, async move { cut.cut(pb_core::now_ts()).await }).await;
    match &r {
        Ok(_) => tracing::warn!("network cut by the panic button"),
        Err(e) => tracing::error!(error = %e.message, "panic button: network not cut"),
    }
    r
}

pub async fn restore_network(ctx: &Ctx) -> Result<PanicStatus, IpcError> {
    let cut = ctx.panic.clone();
    let r = apply(ctx, async move { cut.restore().await }).await;
    match &r {
        Ok(_) => tracing::info!("network restored after the panic button"),
        Err(e) => tracing::error!(error = %e.message, "panic button: network not restored"),
    }
    r
}

/// How often the cut in place is checked against pf.
const WATCH_EVERY: Duration = Duration::from_secs(15);

/// Keep the cut in place until the shutdown. Without a cut this only looks for its record.
pub async fn watch_loop(ctx: Arc<Ctx>) {
    let mut stop = ctx.shutdown_rx();
    if ctx.dev_mode {
        let _ = stop.wait_for(|s| *s).await;
        return;
    }
    let mut last_error = None;
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tokio::time::sleep(WATCH_EVERY) => {}
        }
        match ctx.panic.check().await {
            Ok(missing) => {
                last_error = None;
                if let Some(missing) = missing {
                    tracing::warn!(missing, "network cut undone by another tool: repaired");
                }
            }
            Err(e) => {
                let e = e.to_string();
                if last_error.as_ref() != Some(&e) {
                    tracing::error!(error = %e, "network cut not checked or not repaired");
                    last_error = Some(e);
                }
            }
        }
    }
}

/// Run to the end in its own task: a client that disconnects must not stop it halfway.
async fn apply(
    ctx: &Ctx,
    op: impl Future<Output = Result<PanicStatus, VpnError>> + Send + 'static,
) -> Result<PanicStatus, IpcError> {
    if ctx.dev_mode {
        return Err(IpcError::new(
            ErrorCode::Unavailable,
            "coupure du réseau indisponible sur une instance de développement",
        ));
    }
    tokio::spawn(op)
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(crate::vpn::err)
}
