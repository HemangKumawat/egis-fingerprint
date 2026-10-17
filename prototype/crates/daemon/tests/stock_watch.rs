// SPDX-License-Identifier: LGPL-2.1-or-later
//! Private-bus tests of the production request-lifetime monitor. No host bus.
use egis_daemon::stock_watch::StockWatch;
use egis_driver::Cancellation;
use std::{collections::HashMap, time::Duration};
use zbus::{
    Connection, interface,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "/org/freedesktop/login1";
const SESSION: &str = "/org/freedesktop/login1/session/c1";
const REMOTE: &str = "/org/freedesktop/login1/session/r1";
const SEAT: &str = "/org/freedesktop/login1/seat/seat0";
const OTHER_SEAT: &str = "/org/freedesktop/login1/seat/seat1";
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";
const SEAT_INTERFACE: &str = "org.freedesktop.login1.Seat";
struct Manager;
#[interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    fn fixture(&self) -> bool {
        true
    }
}
struct Fixture {
    server: Connection,
    client: Connection,
}
impl Fixture {
    async fn new() -> Self {
        assert_eq!(std::env::var("EGIS_PRIVATE_TEST_BUS").as_deref(), Ok("1"));
        assert_ne!(unsafe { libc::getuid() }, 0, "never run with host root");
        let server = zbus::connection::Builder::session()
            .unwrap()
            .name(LOGIN)
            .unwrap()
            .serve_at(MANAGER, Manager)
            .unwrap()
            .build()
            .await
            .unwrap();
        Self {
            server,
            client: Connection::session().await.unwrap(),
        }
    }
    async fn watch(&self, bind: bool) -> (StockWatch, Cancellation) {
        let cancel = Cancellation::new();
        let watch = StockWatch::start(&self.client, unsafe { libc::getuid() }, cancel.clone())
            .await
            .unwrap();
        if bind {
            watch.bind_scope(SESSION, SEAT, false).await.unwrap();
        }
        (watch, cancel)
    }
    async fn topology(&self, member: &str, path: &str) {
        self.server
            .emit_signal(
                None::<&str>,
                MANAGER,
                MANAGER_INTERFACE,
                member,
                &("fixture", OwnedObjectPath::try_from(path).unwrap()),
            )
            .await
            .unwrap();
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
        .expect("bound transition must latch cancellation");
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn unrelated_ssh_lifecycle_properties_and_seat_membership_keep_local_wait_alive() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch(true).await;
    for member in ["SessionNew", "SessionRemoved"] {
        fixture.topology(member, REMOTE).await;
    }
    for key in ["Active", "Remote", "LockedHint", "State"] {
        fixture.changed(REMOTE, SESSION_INTERFACE, key, true).await;
    }
    for member in ["Lock", "Unlock"] {
        fixture
            .server
            .emit_signal(None::<&str>, REMOTE, SESSION_INTERFACE, member, &())
            .await
            .unwrap();
    }
    for member in ["SeatNew", "SeatRemoved"] {
        fixture.topology(member, OTHER_SEAT).await;
    }
    fixture
        .changed(OTHER_SEAT, SEAT_INTERFACE, "ActiveSession", true)
        .await;
    fixture
        .changed(SEAT, SEAT_INTERFACE, "Sessions", true)
        .await;
    fixture
        .changed(
            "/org/freedesktop/login1/user/_1000",
            "org.freedesktop.login1.User",
            "Sessions",
            true,
        )
        .await;
    watch.checkpoint().await.unwrap();
    assert!(
        !cancel.is_cancelled(),
        "unrelated SSH must not terminate a pending local touch"
    );
    drop(watch);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn bound_session_security_properties_and_removal_cancel() {
    let fixture = Fixture::new().await;
    for key in ["Active", "Remote", "LockedHint", "Seat", "Type", "User"] {
        let (watch, cancel) = fixture.watch(true).await;
        fixture
            .changed(SESSION, SESSION_INTERFACE, key, false)
            .await;
        cancelled(&cancel).await;
        assert!(watch.checkpoint().await.is_err(), "{key}");
    }
    for member in ["SessionNew", "SessionRemoved"] {
        let (watch, cancel) = fixture.watch(true).await;
        fixture.topology(member, SESSION).await;
        cancelled(&cancel).await;
        assert!(watch.checkpoint().await.is_err(), "{member}");
    }
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn bound_lock_and_seat_active_changes_cancel() {
    let fixture = Fixture::new().await;
    for member in ["Lock", "Unlock"] {
        let (_watch, cancel) = fixture.watch(true).await;
        fixture
            .server
            .emit_signal(None::<&str>, SESSION, SESSION_INTERFACE, member, &())
            .await
            .unwrap();
        cancelled(&cancel).await;
    }
    let (_watch, cancel) = fixture.watch(true).await;
    fixture
        .changed(SEAT, SEAT_INTERFACE, "ActiveSession", false)
        .await;
    cancelled(&cancel).await;
    for member in ["SeatNew", "SeatRemoved"] {
        let (_watch, cancel) = fixture.watch(true).await;
        fixture.topology(member, SEAT).await;
        cancelled(&cancel).await;
    }
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn prebind_replays_transient_bound_change_and_ignores_unrelated_change() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch(false).await;
    fixture.topology("SessionNew", REMOTE).await;
    fixture
        .changed(REMOTE, SESSION_INTERFACE, "Active", false)
        .await;
    watch.bind_scope(SESSION, SEAT, false).await.unwrap();
    watch.checkpoint().await.unwrap();
    assert!(!cancel.is_cancelled());
    drop(watch);
    let (watch, cancel) = fixture.watch(false).await;
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", false)
        .await;
    fixture
        .changed(SESSION, SESSION_INTERFACE, "Active", true)
        .await;
    assert!(watch.bind_scope(SESSION, SEAT, false).await.is_err());
    assert!(
        cancel.is_cancelled(),
        "restoring a value cannot erase an earlier authority loss"
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn sleep_still_cancels_before_and_after_binding_but_resume_does_not() {
    let fixture = Fixture::new().await;
    for bind in [false, true] {
        let (watch, cancel) = fixture.watch(bind).await;
        fixture
            .server
            .emit_signal(
                None::<&str>,
                MANAGER,
                MANAGER_INTERFACE,
                "PrepareForSleep",
                &false,
            )
            .await
            .unwrap();
        if !bind {
            watch.bind_scope(SESSION, SEAT, false).await.unwrap();
        }
        watch.checkpoint().await.unwrap();
        assert!(!cancel.is_cancelled());
        fixture
            .server
            .emit_signal(
                None::<&str>,
                MANAGER,
                MANAGER_INTERFACE,
                "PrepareForSleep",
                &true,
            )
            .await
            .unwrap();
        cancelled(&cancel).await;
        assert!(watch.checkpoint().await.is_err());
    }
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn owner_loss_and_explicit_cancellation_still_revoke() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch(true).await;
    fixture.server.release_name(LOGIN).await.unwrap();
    cancelled(&cancel).await;
    assert!(watch.checkpoint().await.is_err());
    drop(watch);
    fixture.server.request_name(LOGIN).await.unwrap();
    let (watch, cancel) = fixture.watch(true).await;
    cancel.cancel();
    assert!(watch.checkpoint().await.is_err());
    fixture.close().await;
}

#[tokio::test]
#[ignore = "private dbus-run-session required"]
async fn enrollment_inventory_dependency_and_one_time_binding_are_preserved() {
    let fixture = Fixture::new().await;
    let (watch, cancel) = fixture.watch(false).await;
    watch.bind_scope(SESSION, SEAT, true).await.unwrap();
    fixture.topology("SessionNew", REMOTE).await;
    cancelled(&cancel).await;
    drop(watch);
    let (watch, cancel) = fixture.watch(false).await;
    watch.bind_scope(SESSION, SEAT, true).await.unwrap();
    fixture
        .changed(REMOTE, SESSION_INTERFACE, "Remote", true)
        .await;
    cancelled(&cancel).await;
    drop(watch);
    let (watch, cancel) = fixture.watch(true).await;
    assert!(watch.bind_scope(REMOTE, SEAT, false).await.is_err());
    assert!(
        cancel.is_cancelled(),
        "an existing request cannot be rebound to another session"
    );
    fixture.close().await;
}
