// SPDX-License-Identifier: LGPL-2.1-or-later
//! Request-lifetime logind revocation, without repeating origin classification.
use egis_driver::Cancellation;
use futures_util::StreamExt;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};
use zbus::{Connection, Message, zvariant::OwnedValue};

const LOGIN: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("local request monitor refused: {reason}"))
}

#[derive(Clone)]
struct Scope {
    session: String,
    seat: String,
    // Inventory-guarded routes retain their initial remote-session dependency.
    // Terminal and lock authentication have no such blanket dependency.
    inventory: bool,
    // Only sessions independently proved to originate on root-capable hosts.
    // A removed path is consumed; additions require a fresh authenticated check.
    trusted_sessions: HashSet<String>,
    trusted_inventory: Option<crate::trusted_origins::Inventory>,
}

enum Checkpoint {
    Bind(Scope, tokio::sync::oneshot::Sender<()>),
    Fence(tokio::sync::oneshot::Sender<()>),
}

fn sensitive_session(key: &str) -> bool {
    matches!(
        key,
        "Active"
            | "Remote"
            | "RemoteHost"
            | "Seat"
            | "Type"
            | "User"
            | "LockedHint"
            | "TTY"
            | "Name"
            | "Leader"
            | "Class"
            | "State"
    )
}

/// The only unscoped state is the global sleep preparation state. Owner loss
/// is handled by the independent bus-owner subscription below.
fn global_revokes(message: &Message) -> bool {
    let header = message.header();
    if header.path().map(|v| v.as_str()) != Some(MANAGER_PATH) {
        return false;
    }
    match (
        header.interface().map(|v| v.as_str()),
        header.member().map(|v| v.as_str()),
    ) {
        (Some("org.freedesktop.login1.Manager"), Some("PrepareForSleep")) => {
            !matches!(message.body().deserialize::<bool>(), Ok(false))
        }
        (Some("org.freedesktop.DBus.Properties"), Some("PropertiesChanged")) => {
            let Ok((interface, changed, invalidated)) =
                message
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
            else {
                return true;
            };
            interface == "org.freedesktop.login1.Manager"
                && (invalidated.iter().any(|v| v == "PreparingForSleep")
                    || changed
                        .get("PreparingForSleep")
                        .is_some_and(|v| bool::try_from(v).ok() != Some(false)))
        }
        _ => false,
    }
}

fn revokes(message: &Message, scope: &mut Scope) -> bool {
    if global_revokes(message) {
        return true;
    }
    let header = message.header();
    let path = header.path().map(|v| v.as_str());
    match (
        header.interface().map(|v| v.as_str()),
        header.member().map(|v| v.as_str()),
    ) {
        (
            Some("org.freedesktop.login1.Manager"),
            Some(member @ ("SessionNew" | "SessionRemoved")),
        ) if path == Some(MANAGER_PATH) => {
            match message
                .body()
                .deserialize::<(String, zbus::zvariant::OwnedObjectPath)>()
            {
                Ok((_, session)) => {
                    if session.as_str() == scope.session {
                        true
                    } else if !scope.inventory {
                        false
                    } else {
                        !(member == "SessionRemoved"
                            && scope.trusted_sessions.remove(session.as_str()))
                    }
                }
                Err(_) => true,
            }
        }
        (Some("org.freedesktop.login1.Manager"), Some("SeatNew" | "SeatRemoved"))
            if path == Some(MANAGER_PATH) =>
        {
            match message
                .body()
                .deserialize::<(String, zbus::zvariant::OwnedObjectPath)>()
            {
                Ok((_, seat)) => seat.as_str() == scope.seat,
                Err(_) => true,
            }
        }
        (Some("org.freedesktop.login1.Session"), Some("Lock" | "Unlock")) => {
            path == Some(scope.session.as_str())
        }
        (Some("org.freedesktop.DBus.Properties"), Some("PropertiesChanged"))
            if path == Some(scope.session.as_str())
                || path == Some(scope.seat.as_str())
                || (scope.inventory
                    && path.is_some_and(|v| v.starts_with("/org/freedesktop/login1/session/"))) =>
        {
            let Ok((interface, changed, invalidated)) =
                message
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
            else {
                return true;
            };
            changed.keys().chain(invalidated.iter()).any(|key| {
                (path == Some(scope.session.as_str())
                    && interface == "org.freedesktop.login1.Session"
                    && sensitive_session(key))
                    || (scope.inventory
                        && interface == "org.freedesktop.login1.Session"
                        && matches!(key.as_str(), "Remote" | "RemoteHost" | "User"))
                    || (path == Some(scope.seat.as_str())
                        && interface == "org.freedesktop.login1.Seat"
                        && key == "ActiveSession")
            })
        }
        _ => false,
    }
}

/// Authenticate the exact newly added object before scanning the inventory.
/// If it disappears, its transient locality is unknown and must revoke. Only
/// a classified scope can perform this bounded re-evaluation, including replay
/// of additions buffered before its initial binding is acknowledged.
async fn accept_added(message: &Message, scope: &mut Scope) -> zbus::Result<bool> {
    let header = message.header();
    if header.path().map(|v| v.as_str()) != Some(MANAGER_PATH)
        || header.interface().map(|v| v.as_str()) != Some("org.freedesktop.login1.Manager")
        || header.member().map(|v| v.as_str()) != Some("SessionNew")
    {
        return Ok(false);
    }
    let Some(inventory) = &scope.trusted_inventory else {
        return Ok(false);
    };
    let (_, path): (String, zbus::zvariant::OwnedObjectPath) = message.body().deserialize()?;
    if path.as_str() == scope.session {
        return Ok(false);
    }
    let trusted = inventory.revalidate_added(path.as_str()).await?;
    // Retain already-proven paths until their queued removal is consumed. A
    // live scan can omit a trusted session removed while the RPC was pending.
    scope.trusted_sessions.extend(trusted);
    if scope.trusted_sessions.len() > 256 {
        return Err(refused("trusted inventory exceeds bound"));
    }
    Ok(true)
}

pub struct StockWatch {
    task: tokio::task::JoinHandle<()>,
    checkpoints: tokio::sync::mpsc::Sender<Checkpoint>,
    connection: Connection,
    pub owner: String,
    cancel: Cancellation,
}

impl StockWatch {
    /// Subscribe before classifying a request, so transient session changes
    /// cannot disappear between classification and starting the monitor.
    pub async fn start(
        connection: &Connection,
        expected_logind_uid: u32,
        cancel: Cancellation,
    ) -> zbus::Result<Self> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let bus = zbus::fdo::DBusProxy::new(connection).await?;
            let owner = bus.get_name_owner(LOGIN.try_into()?).await?;
            if bus.get_connection_unix_user(owner.clone().into()).await? != expected_logind_uid {
                return Err(refused("untrusted logind owner"));
            }
            let rule = zbus::MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender(owner.as_str())?
                .path_namespace(MANAGER_PATH)?
                .build();
            let mut changes = zbus::MessageStream::for_match_rule(rule, connection, Some(64)).await?;
            let rule = zbus::MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender("org.freedesktop.DBus")?
                .interface("org.freedesktop.DBus")?
                .member("NameOwnerChanged")?
                .add_arg(LOGIN)?
                .build();
            let mut owners = zbus::MessageStream::for_match_rule(rule, connection, Some(8)).await?;
            if bus.get_name_owner(LOGIN.try_into()?).await? != owner {
                return Err(refused("logind changed while subscribing"));
            }
            let (checkpoints, mut pending) =
                tokio::sync::mpsc::channel::<Checkpoint>(1);
            let guard_cancel = cancel.clone();
            let guard_owner = owner.to_string();
            Ok(Self {
                task: tokio::spawn(async move {
                    let mut scope = None;
                    let mut unbound = VecDeque::new();
                    let mut queued = VecDeque::new();
                    let mut binding_ack: Option<tokio::sync::oneshot::Sender<()>> = None;
                    loop {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            change = owners.next() => {
                                let valid = change.and_then(Result::ok)
                                    .and_then(|message| message.body().deserialize::<(String, String, String)>().ok())
                                    .is_some_and(|(name, _, new)| name == LOGIN && new == owner.as_str());
                                if !valid { cancel.cancel(); return; }
                            }
                            change = async {
                                match queued.pop_front() {
                                    Some(message) => Some(Ok(message)),
                                    None => changes.next().await,
                                }
                            } => {
                                let Some(Ok(message)) = change else { cancel.cancel(); return; };
                                if global_revokes(&message) {
                                    cancel.cancel(); return;
                                }
                                if let Some(scope) = scope.as_mut() {
                                    let accepted = {
                                        let check = tokio::time::timeout(Duration::from_millis(250), accept_added(&message, scope));
                                        tokio::pin!(check);
                                        loop {
                                        tokio::select! {
                                            biased;
                                            _ = cancel.cancelled() => return,
                                            change = owners.next() => {
                                                let valid = change.and_then(Result::ok)
                                                    .and_then(|message| message.body().deserialize::<(String, String, String)>().ok())
                                                    .is_some_and(|(name, _, new)| name == LOGIN && new == owner.as_str());
                                                if !valid { cancel.cancel(); return; }
                                            }
                                            change = changes.next() => {
                                                let Some(Ok(message)) = change else { cancel.cancel(); return; };
                                                if global_revokes(&message) || queued.len() == 64 {
                                                    cancel.cancel(); return;
                                                }
                                                // Keep authenticated transients while querying the exact added
                                                // object; sleep and owner loss remain immediately cancellable.
                                                queued.push_back(message);
                                            }
                                            accepted = &mut check => break accepted,
                                        }
                                        }
                                    };
                                    match accepted {
                                        Ok(Ok(true)) => {},
                                        Ok(Ok(false)) if !revokes(&message, scope) => {},
                                        _ => { cancel.cancel(); return; }
                                    }
                                }
                                if scope.is_none() {
                                    // Bound memory while classification chooses its exact objects.
                                    // Replay prevents a transient relevant change being forgotten.
                                    if unbound.len() == 64 { cancel.cancel(); return; }
                                    unbound.push_back(message);
                                }
                            }
                            checkpoint = pending.recv() => {
                                let Some(checkpoint) = checkpoint else { cancel.cancel(); return; };
                                // Ready revocations above win over binding and result fences.
                                match checkpoint {
                                    Checkpoint::Bind(bound, ack) => {
                                        if scope.is_some() {
                                            cancel.cancel(); return;
                                        }
                                        scope = Some(bound);
                                        std::mem::swap(&mut queued, &mut unbound);
                                        binding_ack = Some(ack);
                                    }
                                    Checkpoint::Fence(ack) if scope.is_some() && binding_ack.is_none() => {
                                        if !cancel.is_cancelled() { let _ = ack.send(()); }
                                    }
                                    Checkpoint::Fence(_) => { cancel.cancel(); return; }
                                }
                            }
                            // The same bounded validator handles buffered and live additions.
                            // Ready owner/sleep/session changes above drain before bind succeeds.
                            _ = async {}, if binding_ack.is_some() && queued.is_empty() => {
                                if !cancel.is_cancelled() {
                                    let _ = binding_ack.take().unwrap().send(());
                                }
                            }
                        }
                    }
                }),
                checkpoints,
                connection: connection.clone(),
                owner: guard_owner,
                cancel: guard_cancel,
            })
        })
        .await
        .map_err(|_| refused("setup timed out"))
        .and_then(|result| result)
    }

    /// Bind the objects actually used by classification, retaining all signals
    /// since subscription. Other sessions and seat membership do not revoke an
    /// terminal or lock request. Inventory-guarded routes retain that guard.
    pub async fn bind_scope(&self, session: &str, seat: &str, inventory: bool) -> zbus::Result<()> {
        self.bind_scope_with_trusted(session, seat, inventory, Vec::new())
            .await
    }

    /// Existing trusted remote removals and harmless state changes cannot
    /// poison a local request. Without an authenticated inventory checker,
    /// new sessions revoke; identity changes always revoke.
    /// The caller independently validates policy/node identity before binding
    /// and at final delivery; this monitor never grants origin trust itself.
    pub async fn bind_scope_with_trusted(
        &self,
        session: &str,
        seat: &str,
        inventory: bool,
        trusted_sessions: Vec<String>,
    ) -> zbus::Result<()> {
        self.bind_proven_scope(session, seat, inventory, trusted_sessions, None)
            .await
    }

    pub async fn bind_inventory_scope(
        &self,
        session: &str,
        seat: &str,
        inventory: crate::trusted_origins::Inventory,
        trusted_sessions: Vec<String>,
    ) -> zbus::Result<()> {
        self.bind_proven_scope(session, seat, true, trusted_sessions, Some(inventory))
            .await
    }

    async fn bind_proven_scope(
        &self,
        session: &str,
        seat: &str,
        inventory: bool,
        trusted_sessions: Vec<String>,
        trusted_inventory: Option<crate::trusted_origins::Inventory>,
    ) -> zbus::Result<()> {
        if trusted_sessions.len() > 256
            || (!inventory && !trusted_sessions.is_empty())
            || trusted_sessions.iter().any(|path| {
                path == session
                    || path
                        .strip_prefix("/org/freedesktop/login1/session/")
                        .is_none_or(|segment| {
                            segment.is_empty()
                                || segment.len() > 128
                                || !segment
                                    .bytes()
                                    .all(|v| v.is_ascii_alphanumeric() || v == b'_')
                        })
            })
        {
            self.cancel.cancel();
            return Err(refused("invalid trusted inventory scope"));
        }
        self.fence(Some(Scope {
            session: session.into(),
            seat: seat.into(),
            inventory,
            trusted_sessions: trusted_sessions.into_iter().collect(),
            trusted_inventory,
        }))
        .await
    }

    /// Fence logind's authenticated connection and drain queued revocations.
    /// No process, compositor or session classification occurs here.
    pub async fn checkpoint(&self) -> zbus::Result<()> {
        self.fence(None).await
    }

    async fn fence(&self, scope: Option<Scope>) -> zbus::Result<()> {
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            if self.cancel.is_cancelled() {
                return Err(refused("request revoked"));
            }
            let peer = zbus::Proxy::new(
                &self.connection,
                self.owner.as_str(),
                MANAGER_PATH,
                "org.freedesktop.DBus.Peer",
            )
            .await?;
            peer.call::<_, _, ()>("Ping", &()).await?;
            let (ack, received) = tokio::sync::oneshot::channel();
            self.checkpoints
                .send(match scope {
                    Some(scope) => Checkpoint::Bind(scope, ack),
                    None => Checkpoint::Fence(ack),
                })
                .await
                .map_err(|_| refused("monitor stopped"))?;
            received.await.map_err(|_| refused("request revoked"))?;
            if self.cancel.is_cancelled() {
                return Err(refused("request revoked"));
            }
            Ok(())
        })
        .await
        .map_err(|_| refused("checkpoint timed out"))
        .and_then(|result| result);
        if result.is_err() {
            self.cancel.cancel();
        }
        result
    }
}

impl Drop for StockWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SESSION: &str = "/org/freedesktop/login1/session/c1";
    const REMOTE: &str = "/org/freedesktop/login1/session/r1";
    const SEAT: &str = "/org/freedesktop/login1/seat/seat0";
    const LOGIN_MANAGER: &str = "org.freedesktop.login1.Manager";
    fn scope() -> Scope {
        Scope {
            session: SESSION.into(),
            seat: SEAT.into(),
            inventory: false,
            trusted_sessions: HashSet::new(),
            trusted_inventory: None,
        }
    }
    fn signal<T: serde::Serialize + zbus::zvariant::DynamicType>(
        path: &str,
        interface: &str,
        member: &str,
        body: &T,
    ) -> Message {
        Message::signal(path, interface, member)
            .unwrap()
            .build(body)
            .unwrap()
    }
    fn topology(member: &str, path: &str) -> Message {
        signal(
            MANAGER_PATH,
            LOGIN_MANAGER,
            member,
            &(
                "fixture",
                zbus::zvariant::OwnedObjectPath::try_from(path).unwrap(),
            ),
        )
    }
    fn property(path: &str, interface: &str, key: &str, invalidated: bool) -> Message {
        let (changed, invalidated) = if invalidated {
            (HashMap::new(), vec![key.to_owned()])
        } else {
            (
                HashMap::from([(key.to_owned(), OwnedValue::from(true))]),
                vec![],
            )
        };
        signal(
            path,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(interface, changed, invalidated),
        )
    }
    #[test]
    fn sleep_start_and_malformed_sleep_revoke_resume_does_not() {
        for value in [true, false] {
            assert_eq!(
                revokes(
                    &signal(MANAGER_PATH, LOGIN_MANAGER, "PrepareForSleep", &value),
                    &mut scope()
                ),
                value
            );
        }
        assert!(revokes(
            &signal(MANAGER_PATH, LOGIN_MANAGER, "PrepareForSleep", &"bad"),
            &mut scope()
        ));
        assert!(!revokes(
            &signal(MANAGER_PATH, LOGIN_MANAGER, "PrepareForShutdown", &true),
            &mut scope()
        ));
    }
    #[test]
    fn only_bound_topology_and_lock_changes_revoke() {
        for member in ["SessionNew", "SessionRemoved"] {
            assert!(revokes(&topology(member, SESSION), &mut scope()));
            assert!(!revokes(&topology(member, REMOTE), &mut scope()));
            let mut enrollment = scope();
            enrollment.inventory = true;
            assert!(revokes(&topology(member, REMOTE), &mut enrollment));
        }
        for member in ["SeatNew", "SeatRemoved"] {
            assert!(revokes(&topology(member, SEAT), &mut scope()));
            assert!(!revokes(
                &topology(member, "/org/freedesktop/login1/seat/seat1"),
                &mut scope()
            ));
        }
        for member in ["UserNew", "UserRemoved"] {
            assert!(!revokes(
                &topology(member, "/org/freedesktop/login1/user/_0"),
                &mut scope()
            ));
        }
        for member in ["Lock", "Unlock"] {
            assert!(revokes(
                &signal(SESSION, "org.freedesktop.login1.Session", member, &()),
                &mut scope()
            ));
            assert!(!revokes(
                &signal(REMOTE, "org.freedesktop.login1.Session", member, &()),
                &mut scope()
            ));
        }
    }
    #[test]
    fn bound_sensitive_changed_and_invalidated_properties_revoke() {
        for invalidated in [true, false] {
            for key in [
                "Active",
                "Remote",
                "Seat",
                "Type",
                "User",
                "LockedHint",
                "TTY",
                "Name",
                "Leader",
                "Class",
                "State",
            ] {
                assert!(revokes(
                    &property(SESSION, "org.freedesktop.login1.Session", key, invalidated),
                    &mut scope()
                ));
                assert!(!revokes(
                    &property(REMOTE, "org.freedesktop.login1.Session", key, invalidated),
                    &mut scope()
                ));
            }
            assert!(revokes(
                &property(
                    SEAT,
                    "org.freedesktop.login1.Seat",
                    "ActiveSession",
                    invalidated
                ),
                &mut scope()
            ));
            assert!(revokes(
                &property(
                    MANAGER_PATH,
                    LOGIN_MANAGER,
                    "PreparingForSleep",
                    invalidated
                ),
                &mut scope()
            ));
        }
    }
    #[test]
    fn enrollment_inventory_tracks_remote_status_of_existing_sessions() {
        let mut enrollment = scope();
        enrollment.inventory = true;
        for key in ["Remote", "RemoteHost", "User"] {
            for invalidated in [true, false] {
                assert!(revokes(
                    &property(REMOTE, "org.freedesktop.login1.Session", key, invalidated),
                    &mut enrollment
                ));
            }
        }
        assert!(!revokes(
            &property(
                REMOTE,
                "org.freedesktop.login1.Session",
                "IdleSinceHint",
                false
            ),
            &mut enrollment
        ));
    }
    #[test]
    fn trusted_removal_is_consumed_and_new_sessions_never_widen_trust() {
        let mut inventory = scope();
        inventory.inventory = true;
        inventory.trusted_sessions.insert(REMOTE.into());
        assert!(!revokes(
            &topology("SessionRemoved", REMOTE),
            &mut inventory
        ));
        assert!(inventory.trusted_sessions.is_empty());
        assert!(revokes(&topology("SessionRemoved", REMOTE), &mut inventory));
        inventory.trusted_sessions.insert(REMOTE.into());
        assert!(revokes(&topology("SessionNew", REMOTE), &mut inventory));
        assert!(revokes(
            &topology("SessionRemoved", SESSION),
            &mut inventory
        ));
    }
    #[test]
    fn trusted_remote_identity_changes_revoke_but_state_changes_do_not() {
        let mut inventory = scope();
        inventory.inventory = true;
        inventory.trusted_sessions.insert(REMOTE.into());
        for invalidated in [true, false] {
            for key in ["Remote", "RemoteHost", "User"] {
                assert!(revokes(
                    &property(REMOTE, "org.freedesktop.login1.Session", key, invalidated),
                    &mut inventory,
                ));
            }
            for key in ["Active", "State", "IdleSinceHint", "LockedHint"] {
                assert!(!revokes(
                    &property(REMOTE, "org.freedesktop.login1.Session", key, invalidated),
                    &mut inventory,
                ));
            }
        }
    }
    #[test]
    fn unrelated_membership_and_harmless_properties_do_not_cancel() {
        for invalidated in [true, false] {
            assert!(!revokes(
                &property(SEAT, "org.freedesktop.login1.Seat", "Sessions", invalidated),
                &mut scope()
            ));
            assert!(!revokes(
                &property(
                    "/org/freedesktop/login1/user/_0",
                    "org.freedesktop.login1.User",
                    "Sessions",
                    invalidated
                ),
                &mut scope()
            ));
            assert!(!revokes(
                &property(
                    SESSION,
                    "org.freedesktop.login1.Session",
                    "IdleSinceHint",
                    invalidated
                ),
                &mut scope()
            ));
        }
        assert!(revokes(
            &signal(
                SESSION,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &false
            ),
            &mut scope()
        ));
        assert!(!revokes(
            &signal(
                REMOTE,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &false
            ),
            &mut scope()
        ));
    }
}
