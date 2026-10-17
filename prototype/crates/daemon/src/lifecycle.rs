// SPDX-License-Identifier: LGPL-2.1-or-later
//! logind signal subscription, with a delay inhibitor held until USB is settled.
use crate::{
    State,
    runtime::{Backend, Operation},
};
use egis_driver::Cancellation;
use futures_util::StreamExt;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use zbus::{Connection, Proxy, zvariant::OwnedFd};
async fn inhibit(proxy: &Proxy<'_>) -> zbus::Result<OwnedFd> {
    proxy
        .call(
            "Inhibit",
            &(
                "sleep",
                "Egis Rust",
                "Settle fingerprint USB and discard SDCP session",
                "delay",
            ),
        )
        .await
}
pub async fn watch_logind(
    connection: &Connection,
    state: Arc<Mutex<State>>,
    backend: Backend,
) -> zbus::Result<()> {
    let proxy = Proxy::new(
        connection,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let mut events = proxy.receive_signal("PrepareForSleep").await?;
    let mut owners = proxy.receive_owner_changed().await?;
    let initial: bool = proxy.get_property("PreparingForSleep").await?;
    if initial {
        state.lock().unwrap().suspend();
        backend.suspend_pending();
    }
    let mut inhibitor = Some(inhibit(&proxy).await?);
    if initial {
        backend
            .call(Operation::Suspend, Cancellation::new())
            .await
            .map_err(|e| zbus::Error::Failure(e.to_string()))?;
        inhibitor.take();
    }
    let mut was_sleeping = initial;
    let connection = connection.clone();
    tokio::spawn(async move {
        loop {
            let event = tokio::select! {biased;
                _=owners.next()=>break,
                event=events.next()=>match event {Some(event)=>event,None=>break},
            };
            let Ok((sleeping,)) = event.body().deserialize::<(bool,)>() else {
                break;
            };
            if sleeping == was_sleeping {
                continue;
            }
            was_sleeping = sleeping;
            if sleeping {
                state.lock().unwrap().suspend();
                backend.suspend_pending();
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    backend.call(Operation::Suspend, Cancellation::new()),
                )
                .await;
                // Dropping only after settle (or bounded expiry) allows sleep.
                inhibitor.take();
            } else {
                let Ok(proxy) = Proxy::new(
                    &connection,
                    "org.freedesktop.login1",
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                )
                .await
                else {
                    break;
                };
                inhibitor = inhibit(&proxy).await.ok();
                if inhibitor.is_none() {
                    break;
                }
                let result = backend.call(Operation::Resume, Cancellation::new()).await;
                // A failed reconnect remains fail-closed; a later Claim may retry.
                state.lock().unwrap().resume();
                if result.is_err() {
                    eprintln!(
                        "SDCP resume reconnect failed; authentication unavailable until a successful reconnect"
                    );
                }
            }
        }
        state.lock().unwrap().suspend();
        // Availability requires a live subscription and inhibitor. A heartbeat
        // proves an event loop is alive, not that this watcher survived.
        backend.supervision_failed(
            "logind owner/subscription lost, malformed signal, or re-Inhibit failed",
        );
        backend.suspend_pending();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            backend.call(Operation::Suspend, Cancellation::new()),
        )
        .await;
        drop(inhibitor);
    });
    Ok(())
}
