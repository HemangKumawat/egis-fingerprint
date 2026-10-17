// SPDX-License-Identifier: LGPL-2.1-or-later
// Fprintd API/protocol reference: Joshua Grisham's libfprint !547 and fprintd !232.
// Independent Rust implementation. No libfprint/fprintd code is linked.
pub mod accounts;
pub mod client;
pub mod desktop;
pub mod desktop_session;
pub mod lifecycle;
pub mod lock_watch;
pub mod origin;
mod query_child;
pub mod runtime;
pub mod stock_origin;
pub mod stock_watch;
pub mod terminal;
pub mod trusted_origins;
pub mod watchdog;

use egis_driver::Cancellation;
use egis_store::{Account, Finger};
use futures_util::StreamExt;
use runtime::{Backend, Operation, Output};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};
use zbus::zvariant::OwnedObjectPath;
use zbus::{
    Connection, interface,
    message::Header,
    object_server::{ResponseDispatchNotifier, SignalEmitter},
};

pub const SERVICE: &str = "net.reactivated.Fprint";
pub const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
pub const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
pub const DEVICE_INTERFACE: &str = "net.reactivated.Fprint.Device";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum Error {
    AlreadyInUse(String),
    PermissionDenied(String),
    ClaimDevice(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    NotReady(String),
    Internal(String),
    NoEnrolledPrints(String),
    FingerAlreadyEnrolled(String),
    PrintsNotDeleted(String),
    PrintsNotDeletedFromDevice(String),
    #[zbus(error)]
    Bus(zbus::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub sender: String,
    pub username: String,
    pub account: Option<Account>,
    pub generation: u64,
}

#[derive(Default)]
pub struct State {
    claim: Option<Claim>,
    pending_claim: Option<(String, u64)>,
    generation: u64,
    verifying: bool,
    enrolling: bool,
    deleting: bool,
    settling: bool,
    cancel: Option<Cancellation>,
    completion: Option<tokio::sync::watch::Receiver<bool>>,
    suspended: bool,
    too_hot: bool,
    pending_lists: HashSet<String>,
    // Diagnostic label only, scoped to the current claimed operation generation.
    last_verify_finger: Option<(u64, String)>,
}

impl State {
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }
    fn claim(&mut self, sender: &str, username: &str) -> Result<(), Error> {
        if self.suspended || self.too_hot {
            return Err(Error::NotReady("device asleep or cooling".into()));
        }
        if self.claim.is_some()
            || self.pending_claim.is_some()
            || self.settling
            || self
                .completion
                .as_ref()
                .is_some_and(|completion| !*completion.borrow())
        {
            return Err(Error::AlreadyInUse("device claimed".into()));
        }
        self.generation = self.generation.wrapping_add(1);
        self.claim = Some(Claim {
            sender: sender.into(),
            username: username.into(),
            account: None,
            generation: self.generation,
        });
        Ok(())
    }
    fn reserve_claim(&mut self, sender: &str) -> Result<u64, Error> {
        if self.suspended || self.too_hot {
            return Err(Error::NotReady("device asleep or cooling".into()));
        }
        if self.claim.is_some()
            || self.pending_claim.is_some()
            || self.settling
            || self
                .completion
                .as_ref()
                .is_some_and(|completion| !*completion.borrow())
        {
            return Err(Error::AlreadyInUse(
                "device claimed or claim pending".into(),
            ));
        }
        self.generation = self.generation.wrapping_add(1);
        self.pending_claim = Some((sender.into(), self.generation));
        Ok(self.generation)
    }
    fn cancel_pending_claim(&mut self, sender: &str, token: u64) {
        if self
            .pending_claim
            .as_ref()
            .is_some_and(|(owner, id)| owner == sender && *id == token)
        {
            self.pending_claim = None;
            self.cancel_active();
        }
    }
    fn complete_claim(&mut self, sender: &str, token: u64, username: &str) -> Result<(), Error> {
        if !self
            .pending_claim
            .as_ref()
            .is_some_and(|(owner, id)| owner == sender && *id == token)
        {
            return Err(Error::PermissionDenied(
                "claim caller disconnected or claim invalidated".into(),
            ));
        }
        self.pending_claim = None;
        self.claim(sender, username)
    }
    fn require_owner(&self, sender: &str) -> Result<(), Error> {
        match &self.claim {
            Some(c) if c.sender == sender => Ok(()),
            _ => Err(Error::ClaimDevice("caller does not own this device".into())),
        }
    }
    fn cancel_active(&mut self) {
        self.last_verify_finger = None;
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.verifying = false;
        self.enrolling = false;
        self.deleting = false;
    }
    fn clear(&mut self) {
        self.cancel_active();
        self.claim = None;
        self.pending_claim = None;
        self.verifying = false;
        self.generation = self.generation.wrapping_add(1);
    }
    pub fn owner(&self) -> Option<&Claim> {
        self.claim.as_ref()
    }
    pub fn peer_disconnected(&mut self, sender: &str) {
        if self.claim.as_ref().is_some_and(|c| c.sender == sender)
            || self
                .pending_claim
                .as_ref()
                .is_some_and(|(owner, _)| owner == sender)
        {
            self.clear();
        }
    }
    /// Hardware integration must invalidate every outstanding result at resume.
    pub fn suspend(&mut self) {
        self.cancel_active();
        self.suspended = true;
        self.verifying = false;
        self.generation = self.generation.wrapping_add(1);
    }
    pub fn resume(&mut self) {
        self.suspended = false;
        self.generation = self.generation.wrapping_add(1);
    }
    pub fn set_hot(&mut self, hot: bool) {
        self.too_hot = hot;
        if hot {
            self.cancel_active();
            self.verifying = false;
            self.generation = self.generation.wrapping_add(1);
        }
    }
    pub fn result_is_current(&self, sender: &str, generation: u64) -> bool {
        !self.suspended
            && !self.too_hot
            && self.verifying
            && self.generation == generation
            && self.claim.as_ref().is_some_and(|c| c.sender == sender)
    }
}

/// At most one credential lookup can reserve this device. Its token prevents
/// completion or cancellation from affecting a newer attempt after disconnect.
struct ClaimAttempt {
    state: Arc<Mutex<State>>,
    sender: String,
    token: u64,
}
impl ClaimAttempt {
    fn begin(state: Arc<Mutex<State>>, sender: &str) -> Result<Self, Error> {
        let token = state.lock().unwrap().reserve_claim(sender)?;
        Ok(Self {
            state,
            sender: sender.into(),
            token,
        })
    }
    fn bind_cancel(&self, cancel: Cancellation) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        if state.pending_claim.as_ref() != Some(&(self.sender.clone(), self.token)) {
            return Err(Error::PermissionDenied(
                "claim reservation invalidated".into(),
            ));
        }
        state.cancel = Some(cancel);
        Ok(())
    }
    fn complete_account(self, account: Account) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        state.complete_claim(&self.sender, self.token, &account.name)?;
        state.claim.as_mut().unwrap().account = Some(account);
        Ok(())
    }
    fn complete(self, username: &str) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            state.complete_claim(&self.sender, self.token, username)
        }
    }
}
impl Drop for ClaimAttempt {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.cancel_pending_claim(&self.sender, self.token);
        }
    }
}

struct ListAttempt {
    state: Arc<Mutex<State>>,
    sender: String,
    cancel: Cancellation,
}
impl ListAttempt {
    fn begin(state: Arc<Mutex<State>>, sender: &str) -> Result<Self, Error> {
        let mut locked = state.lock().unwrap();
        if locked.pending_lists.len() >= runtime::QUEUE_CAPACITY
            || !locked.pending_lists.insert(sender.to_owned())
        {
            return Err(Error::AlreadyInUse(
                "inventory request already pending or at capacity".into(),
            ));
        }
        drop(locked);
        Ok(Self {
            state,
            sender: sender.into(),
            cancel: Cancellation::new(),
        })
    }
}
impl Drop for ListAttempt {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Ok(mut state) = self.state.lock() {
            state.pending_lists.remove(&self.sender);
        }
    }
}

#[derive(Clone)]
pub struct Device {
    pub state: Arc<Mutex<State>>,
    accounts: Arc<HashMap<u32, String>>,
    backend: Option<Backend>,
    system: bool,
}

impl Device {
    pub fn new(accounts: HashMap<u32, String>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            accounts: Arc::new(accounts),
            backend: None,
            system: false,
        }
    }
    async fn claim_with_credentials<F>(
        &self,
        sender: &str,
        username: &str,
        credentials: F,
    ) -> Result<(), Error>
    where
        F: std::future::Future<Output = Result<u32, Error>>,
    {
        // Register before the first await so the disconnect watcher can cancel
        // a Claim whose bus credential reply is still in flight.
        let attempt = ClaimAttempt::begin(self.state.clone(), sender)?;
        let uid = credentials.await?;
        let own = self
            .accounts
            .get(&uid)
            .ok_or_else(|| Error::PermissionDenied("unknown local account".into()))?;
        if !username.is_empty() && username != own {
            return Err(Error::PermissionDenied(
                "cross-user Claim requires unimplemented system policy".into(),
            ));
        }
        attempt.complete(own)
    }
    async fn caller(
        &self,
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<(String, u32), Error> {
        let sender = header
            .sender()
            .ok_or_else(|| Error::PermissionDenied("missing sender".into()))?;
        let bus = zbus::fdo::DBusProxy::new(connection).await?;
        let uid = bus
            .get_connection_unix_user(sender.clone().into())
            .await
            .map_err(|_| Error::PermissionDenied("unresolved sender credentials".into()))?;
        Ok((sender.to_string(), uid))
    }
}

mod device;

pub fn valid_finger(value: &str) -> bool {
    matches!(
        value,
        "any"
            | "left-thumb"
            | "left-index-finger"
            | "left-middle-finger"
            | "left-ring-finger"
            | "left-little-finger"
            | "right-thumb"
            | "right-index-finger"
            | "right-middle-finger"
            | "right-ring-finger"
            | "right-little-finger"
    )
}

pub struct Manager;
#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![OwnedObjectPath::try_from(DEVICE_PATH).unwrap()]
    }
    fn get_default_device(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(DEVICE_PATH).unwrap()
    }
}

/// Private session mode never creates or opens a USB backend.
pub async fn serve_session(device: Device) -> zbus::Result<Connection> {
    serve(device, false).await
}

pub async fn serve_system(device: Device) -> zbus::Result<Connection> {
    serve(device, true).await
}
async fn serve(device: Device, system: bool) -> zbus::Result<Connection> {
    let watcher_device = device.clone();
    let state = device.state.clone();
    let backend = device.backend.clone();
    let builder = if system {
        zbus::connection::Builder::address(client::SYSTEM_BUS_ADDRESS)?
    } else {
        zbus::connection::Builder::session()?
    };
    let connection = builder
        .serve_at(MANAGER_PATH, Manager)?
        .serve_at(DEVICE_PATH, device)?
        .build()
        .await?;
    let watcher_connection = connection.clone();
    let monitor_state = state.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok(bus) = zbus::fdo::DBusProxy::new(&watcher_connection).await else {
            let _ = ready_tx.send(false);
            monitor_state.lock().unwrap().clear();
            return;
        };
        let Ok(mut changes) = bus.receive_name_owner_changed().await else {
            let _ = ready_tx.send(false);
            monitor_state.lock().unwrap().clear();
            return;
        };
        let _ = ready_tx.send(true);
        while let Some(change) = changes.next().await {
            let Ok(args) = change.args() else {
                monitor_state.lock().unwrap().clear();
                break;
            };
            if args.new_owner().is_none() {
                let settle = {
                    let mut state = monitor_state.lock().unwrap();
                    let lost = state
                        .claim
                        .as_ref()
                        .is_some_and(|claim| claim.sender == args.name().as_str())
                        || state
                            .pending_claim
                            .as_ref()
                            .is_some_and(|(sender, _)| sender == args.name().as_str());
                    if lost {
                        state.settling = true;
                    }
                    state.peer_disconnected(args.name().as_str());
                    lost
                };
                if settle {
                    let settling_device = watcher_device.clone();
                    tokio::spawn(async move {
                        let _ = settling_device.settle().await;
                    });
                }
            }
        }
        // Without the owner monitor this process cannot safely grant another claim.
        monitor_state.lock().unwrap().suspend();
        if let Some(backend) = watcher_device.backend.as_ref() {
            backend.supervision_failed("D-Bus owner monitor ended");
            backend.suspend_pending();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                backend.call(
                    runtime::Operation::Suspend,
                    egis_driver::Cancellation::new(),
                ),
            )
            .await;
        }
    });
    if ready_rx.await != Ok(true) {
        return Err(zbus::Error::Failure("claim monitor unavailable".into()));
    }
    if system {
        lifecycle::watch_logind(&connection, state.clone(), backend.expect("system backend"))
            .await?;
    }
    // Do not advertise Claim until disconnect monitoring is subscribed.
    connection.request_name(SERVICE).await?;
    Ok(connection)
}

pub fn local_accounts() -> std::io::Result<HashMap<u32, String>> {
    let text = std::fs::read_to_string("/etc/passwd")?;
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut parts = line.split(':');
            let name = parts.next()?;
            parts.next()?;
            Some((parts.next()?.parse().ok()?, name.to_owned()))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_reservations_are_bounded_and_cancelled_on_drop() {
        let state = Arc::new(Mutex::new(State::default()));
        let first = ListAttempt::begin(state.clone(), ":1.1").unwrap();
        let cancel = first.cancel.clone();
        assert!(matches!(
            ListAttempt::begin(state.clone(), ":1.1"),
            Err(Error::AlreadyInUse(_))
        ));
        let mut rest = Vec::new();
        for number in 2..=runtime::QUEUE_CAPACITY {
            rest.push(ListAttempt::begin(state.clone(), &format!(":1.{number}")).unwrap());
        }
        assert!(ListAttempt::begin(state.clone(), ":1.100").is_err());
        drop(first);
        assert!(cancel.is_cancelled());
        let replacement = ListAttempt::begin(state.clone(), ":1.1").unwrap();
        drop(replacement);
        drop(rest);
        assert!(state.lock().unwrap().pending_lists.is_empty());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn settling_is_cleared_on_barrier_error_and_future_cancellation() {
        let (backend, requests) = Backend::channel();
        let device = Device::with_backend(HashMap::new(), backend);
        drop(requests);
        device.state.lock().unwrap().settling = true;
        assert!(device.settle().await.is_err());
        assert!(!device.state.lock().unwrap().settling);
        device.state.lock().unwrap().claim(":1.1", "user").unwrap();

        let (finished, completion) = tokio::sync::watch::channel(false);
        {
            let mut state = device.state.lock().unwrap();
            state.settling = true;
            state.completion = Some(completion);
        }
        let mut settling = Box::pin(device.settle());
        assert!(futures_util::poll!(settling.as_mut()).is_pending());
        assert!(device.state.lock().unwrap().settling);
        drop(settling);
        assert!(!device.state.lock().unwrap().settling);
        drop(finished);
    }
    #[test]
    fn claim_ownership_and_generations() {
        let mut s = State::default();
        s.claim(":1.1", "user").unwrap();
        assert!(s.claim(":1.2", "user").is_err());
        assert!(s.require_owner(":1.2").is_err());
        s.verifying = true;
        let generation = s.generation;
        assert!(s.result_is_current(":1.1", generation));
        s.suspend();
        assert!(!s.result_is_current(":1.1", generation));
        s.resume();
        assert!(!s.result_is_current(":1.1", generation));
        s.peer_disconnected(":1.2");
        assert!(s.owner().is_some());
        s.peer_disconnected(":1.1");
        assert!(s.owner().is_none());
    }
    #[test]
    fn heat_invalidates_pending_match() {
        let mut s = State::default();
        s.claim(":1.1", "user").unwrap();
        s.verifying = true;
        let generation = s.generation;
        s.set_hot(true);
        s.set_hot(false);
        assert!(!s.result_is_current(":1.1", generation));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn disconnect_during_claim_lookup_prevents_late_commit() {
        let device = Device::new(HashMap::from([(1000, "user".into())]));
        let (reply, credentials) = tokio::sync::oneshot::channel();
        let mut attempt = Box::pin(
            device.claim_with_credentials(":1.1", "user", async { credentials.await.unwrap() }),
        );
        assert!(futures_util::poll!(attempt.as_mut()).is_pending());
        assert!(device.state.lock().unwrap().pending_claim.is_some());
        device.state.lock().unwrap().peer_disconnected(":1.1");
        // A credential response queued before disconnect may still return a UID.
        reply.send(Ok(1000)).unwrap();
        assert!(matches!(attempt.await, Err(Error::PermissionDenied(_))));
        {
            let state = device.state.lock().unwrap();
            assert!(state.owner().is_none());
            assert!(state.pending_claim.is_none());
        }
        device
            .claim_with_credentials(":1.2", "user", std::future::ready(Ok(1000)))
            .await
            .unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn failed_or_cancelled_claim_lookup_releases_bounded_reservation() {
        let device = Device::new(HashMap::from([(1000, "user".into())]));
        let mut pending =
            Box::pin(device.claim_with_credentials(":1.1", "user", std::future::pending()));
        assert!(futures_util::poll!(pending.as_mut()).is_pending());
        assert!(matches!(
            device
                .claim_with_credentials(":1.2", "user", std::future::ready(Ok(1000)))
                .await,
            Err(Error::AlreadyInUse(_))
        ));
        drop(pending);
        assert!(device.state.lock().unwrap().pending_claim.is_none());
        assert!(
            device
                .claim_with_credentials(
                    ":1.2",
                    "user",
                    std::future::ready(Err(Error::PermissionDenied("lookup failed".into())))
                )
                .await
                .is_err()
        );
        assert!(device.state.lock().unwrap().pending_claim.is_none());
        device
            .claim_with_credentials(":1.3", "user", std::future::ready(Ok(1000)))
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod unit_hardening {
    #[test]
    fn daemon_unit_bounds_privilege_without_losing_existing_guards() {
        let unit = include_str!("../../../../packaging/files/fprintd.service");
        for line in [
            "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_PTRACE CAP_DAC_OVERRIDE",
            "RestrictNamespaces=true",
            "LockPersonality=true",
            "RestrictSUIDSGID=true",
            "ProtectHostname=true",
            "NoNewPrivileges=true",
            "ProtectHome=tmpfs",
            "ProtectSystem=strict",
            "DevicePolicy=closed",
            "LimitCORE=0",
        ] {
            assert!(unit.lines().any(|value| value == line), "{line}");
        }
        assert!(
            !unit
                .lines()
                .any(|value| value.starts_with("AmbientCapabilities="))
        );
    }
}
