// SPDX-License-Identifier: LGPL-2.1-or-later
//! Real private-bus transition tests; no system bus, PAM or sensor access.
use egis_daemon::origin;
use egis_driver::Cancellation;
use egis_store::Account;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zbus::{
    Connection, interface,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const MANAGER: &str = "/org/freedesktop/login1";
const SESSION: &str = "/org/freedesktop/login1/session/c1";
const USER: &str = "/org/freedesktop/login1/user/_0";
const SEAT: &str = "/org/freedesktop/login1/seat/seat0";
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";
fn path(value: &str) -> OwnedObjectPath {
    value.try_into().unwrap()
}

#[derive(Default)]
struct RecheckGate {
    hold: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
struct Manager(Account, Arc<RecheckGate>);
#[interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    #[zbus(name = "GetSessionByPID")]
    async fn get_session_by_pid(&self, _pid: u32) -> OwnedObjectPath {
        if self.1.hold.swap(false, Ordering::SeqCst) {
            self.1.entered.notify_one();
            self.1.release.notified().await;
        }
        path(SESSION)
    }
    fn list_users(&self) -> Vec<(u32, String, OwnedObjectPath)> {
        vec![(self.0.uid, self.0.name.clone(), path(USER))]
    }
    fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        vec![(
            "c1".into(),
            self.0.uid,
            self.0.name.clone(),
            "seat0".into(),
            path(SESSION),
        )]
    }
}
struct Session(Account);
#[interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> &str {
        "wayland"
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        false
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        false
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn seat(&self) -> (String, OwnedObjectPath) {
        ("seat0".into(), path(SEAT))
    }
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (self.0.uid, path(USER))
    }
}

struct Fixture {
    server: Connection,
    client: Connection,
    binding: origin::OriginBinding,
    gate: Arc<RecheckGate>,
}
impl Fixture {
    async fn new() -> Self {
        assert_eq!(std::env::var("EGIS_PRIVATE_TEST_BUS").as_deref(), Ok("1"));
        assert!(
            std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .unwrap()
                .contains("unix:")
        );
        let client = Connection::session().await.unwrap();
        let bus = zbus::fdo::DBusProxy::new(&client).await.unwrap();
        let uid = bus
            .get_connection_unix_user(client.unique_name().unwrap().clone().into())
            .await
            .unwrap();
        assert_ne!(uid, 0, "this test must not use root");
        let username = egis_daemon::local_accounts().unwrap()[&uid].clone();
        let account = Account::new(uid, username).unwrap();
        let gate = Arc::new(RecheckGate::default());
        let server = zbus::connection::Builder::session()
            .unwrap()
            .name("org.freedesktop.login1")
            .unwrap()
            .serve_at(MANAGER, Manager(account.clone(), gate.clone()))
            .unwrap()
            .serve_at(SESSION, Session(account.clone()))
            .unwrap()
            .build()
            .await
            .unwrap();
        let pid = std::process::id();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let start = stat
            .rsplit_once(") ")
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        let binding = origin::bind_polkit(
            &client,
            pid,
            start,
            "org.freedesktop.policykit.exec",
            &account,
            uid,
        )
        .await
        .unwrap();
        Self {
            server,
            client,
            binding,
            gate,
        }
    }
    async fn watch(&self) -> (origin::OriginWatch, Cancellation) {
        let cancel = Cancellation::new();
        let watch = origin::watch(&self.client, &self.binding, cancel.clone())
            .await
            .unwrap();
        (watch, cancel)
    }
    async fn changed(&self, path: &str, interface: &str, key: &str, value: bool) {
        self.server
            .emit_signal(
                None::<&str>,
                path,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(
                    interface,
                    HashMap::from([(key, OwnedValue::from(value))]),
                    Vec::<String>::new(),
                ),
            )
            .await
            .unwrap();
    }
    async fn close(self) {
        self.server.close().await.unwrap();
        self.client.close().await.unwrap();
    }
}
async fn cancelled(cancel: &Cancellation) {
    tokio::time::timeout(Duration::from_secs(1), cancel.cancelled())
        .await
        .expect("transition must latch cancellation");
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn active_loss_restoration_cannot_revive_original_request() {
    let fixture = Fixture::new().await;
    let (_watch, cancel) = fixture.watch().await;
    // Reads already report Active=true throughout. Only the queued transition
    // records that the request lost its local foreground authority.
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", false)
        .await;
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", true)
        .await;
    origin::recheck(&fixture.client, &fixture.binding)
        .await
        .unwrap();
    cancelled(&cancel).await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn checkpoint_waits_for_busy_watcher_and_rejects_queued_loss_and_restoration() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch().await;
    watch.checkpoint().await.unwrap();
    // Pause the watcher in a harmless IdleHint-triggered property recheck. It
    // cannot process subsequent queued transitions until the explicit release.
    fixture.gate.hold.store(true, Ordering::SeqCst);
    fixture
        .changed(SESSION, SESSION_INTERFACE, "IdleHint", true)
        .await;
    tokio::time::timeout(Duration::from_secs(1), fixture.gate.entered.notified())
        .await
        .unwrap();
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", false)
        .await;
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", true)
        .await;
    origin::recheck(&fixture.client, &fixture.binding)
        .await
        .unwrap();
    assert!(
        !cancel.is_cancelled(),
        "watcher is deliberately paused before the loss"
    );
    let accepted = {
        let checkpoint = watch.checkpoint();
        tokio::pin!(checkpoint);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut checkpoint)
                .await
                .is_err(),
            "a busy watcher must never prematurely acknowledge final-good reads"
        );
        fixture.gate.release.notify_one();
        checkpoint.await.is_ok() && !cancel.is_cancelled()
    };
    assert!(
        !accepted,
        "queued loss/restoration must prevent acceptance of a matching touch"
    );
    assert!(cancel.is_cancelled());
    drop(watch);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn checkpoint_accepts_current_authority_and_refuses_owner_loss() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch().await;
    watch.checkpoint().await.unwrap();
    assert!(!cancel.is_cancelled());
    fixture
        .server
        .release_name("org.freedesktop.login1")
        .await
        .unwrap();
    assert!(watch.checkpoint().await.is_err());
    assert!(cancel.is_cancelled());
    drop(watch);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn locality_property_changes_and_invalidations_latch() {
    let fixture = Fixture::new().await;
    for key in [
        "Remote",
        "Seat",
        "Type",
        "User",
        "LockedHint",
        "TTY",
        "Name",
    ] {
        let (watch, cancel) = fixture.watch().await;
        // Deliberately use final-good reads; the transition itself is decisive.
        fixture.changed(SESSION, SESSION_INTERFACE, key, true).await;
        cancelled(&cancel).await;
        drop(watch);
        let (watch, cancel) = fixture.watch().await;
        fixture
            .server
            .emit_signal(
                None::<&str>,
                SESSION,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(
                    SESSION_INTERFACE,
                    HashMap::<String, OwnedValue>::new(),
                    vec![key],
                ),
            )
            .await
            .unwrap();
        cancelled(&cancel).await;
        drop(watch);
    }
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn seat_loss_restoration_and_session_topology_latch() {
    let fixture = Fixture::new().await;
    for key in ["ActiveSession", "Sessions"] {
        let (watch, cancel) = fixture.watch().await;
        fixture
            .changed(SEAT, "org.freedesktop.login1.Seat", key, false)
            .await;
        fixture
            .changed(SEAT, "org.freedesktop.login1.Seat", key, true)
            .await;
        cancelled(&cancel).await;
        drop(watch);
    }
    for member in [
        "SessionNew",
        "SessionRemoved",
        "UserNew",
        "UserRemoved",
        "SeatNew",
        "SeatRemoved",
    ] {
        let (watch, cancel) = fixture.watch().await;
        fixture
            .server
            .emit_signal(
                None::<&str>,
                MANAGER,
                "org.freedesktop.login1.Manager",
                member,
                &("transient", path("/org/freedesktop/login1/session/c2")),
            )
            .await
            .unwrap();
        origin::recheck(&fixture.client, &fixture.binding)
            .await
            .unwrap();
        cancelled(&cancel).await;
        drop(watch);
    }
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn forged_transition_and_idle_hint_do_not_revoke_authority() {
    let fixture = Fixture::new().await;
    let (_watch, cancel) = fixture.watch().await;
    let attacker = Connection::session().await.unwrap();
    attacker
        .emit_signal(
            None::<&str>,
            SESSION,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(
                SESSION_INTERFACE,
                HashMap::from([("Active", OwnedValue::from(false))]),
                Vec::<String>::new(),
            ),
        )
        .await
        .unwrap();
    fixture
        .changed(SESSION, SESSION_INTERFACE, "IdleHint", true)
        .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), cancel.cancelled())
            .await
            .is_err()
    );
    origin::recheck(&fixture.client, &fixture.binding)
        .await
        .unwrap();
    // End with a genuine authority event to verify the subscription is live.
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", false)
        .await;
    cancelled(&cancel).await;
    attacker.close().await.unwrap();
    fixture.close().await;
}
