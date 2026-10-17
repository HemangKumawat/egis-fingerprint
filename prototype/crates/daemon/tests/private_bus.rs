// SPDX-License-Identifier: LGPL-2.1-or-later
// Independent API contract tests; Joshua Grisham/fprintd XML used as reference.
use egis_daemon::client::{
    Outcome, session_is_remote, verify, verify_with_cancel, verify_with_prompt_and_cancel,
};
use egis_daemon::{DEVICE_INTERFACE, DEVICE_PATH, Device, MANAGER_PATH, SERVICE};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use zbus::{Connection, Proxy, interface, object_server::SignalEmitter};

fn private_bus_only() {
    assert_eq!(
        std::env::var("EGIS_PRIVATE_TEST_BUS").as_deref(),
        Ok("1"),
        "run under the documented private dbus-run-session command"
    );
    assert!(
        std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .unwrap()
            .contains("unix:")
    );
}
async fn uid(connection: &Connection) -> u32 {
    zbus::fdo::DBusProxy::new(connection)
        .await
        .unwrap()
        .get_connection_unix_user(connection.unique_name().unwrap().clone().into())
        .await
        .unwrap()
}
async fn device_proxy(connection: &Connection) -> Proxy<'_> {
    Proxy::new(connection, SERVICE, DEVICE_PATH, DEVICE_INTERFACE)
        .await
        .unwrap()
}
fn error_name(error: zbus::Error, expected: &str) {
    match error {
        zbus::Error::MethodError(name, _, _) => assert_eq!(name.as_str(), expected),
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn offline_contract_ownership_inventory_and_disconnect() {
    private_bus_only();
    let first = Connection::session().await.unwrap();
    let uid = uid(&first).await;
    let device = Device::new(HashMap::from([(uid, "owner".into())]));
    let state = device.state.clone();
    let server = egis_daemon::serve_session(device).await.unwrap();
    let second = Connection::session().await.unwrap();
    let p = device_proxy(&first).await;
    let foreign = device_proxy(&second).await;
    let manager = Proxy::new(
        &first,
        SERVICE,
        MANAGER_PATH,
        "net.reactivated.Fprint.Manager",
    )
    .await
    .unwrap();
    let paths: Vec<zbus::zvariant::OwnedObjectPath> =
        manager.call("GetDevices", &()).await.unwrap();
    assert_eq!(paths[0].as_str(), DEVICE_PATH);
    let selected: zbus::zvariant::OwnedObjectPath =
        manager.call("GetDefaultDevice", &()).await.unwrap();
    assert_eq!(selected.as_str(), DEVICE_PATH);
    assert_eq!(
        p.get_property::<String>("scan-type").await.unwrap(),
        "press"
    );
    assert!(
        p.get_property::<String>("name")
            .await
            .unwrap()
            .contains("offline")
    );
    assert_eq!(
        p.get_property::<i32>("num-enroll-stages").await.unwrap(),
        -1
    );
    assert!(!p.get_property::<bool>("finger-present").await.unwrap());
    assert!(!p.get_property::<bool>("finger-needed").await.unwrap());
    error_name(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    error_name(
        p.call_method("Claim", &"someone-else").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    p.call_method("Claim", &"owner").await.unwrap();
    error_name(
        foreign.call_method("Claim", &"owner").await.unwrap_err(),
        "net.reactivated.Fprint.Error.AlreadyInUse",
    );
    error_name(
        foreign.call_method("Release", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    error_name(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    error_name(
        p.call_method("VerifyStart", &"bad-finger")
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.InvalidFingername",
    );
    error_name(
        p.call_method("VerifyStop", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.NoActionInProgress",
    );
    error_name(
        p.call_method("ListEnrolledFingers", &"owner")
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    p.call_method("Release", &()).await.unwrap();
    assert_eq!(
        verify(&first, "owner", uid, Duration::from_secs(1)).await,
        Outcome::Unavailable
    );
    assert!(state.lock().unwrap().owner().is_none());
    assert_eq!(
        verify(&first, "owner", uid.wrapping_add(1), Duration::from_secs(1)).await,
        Outcome::Unavailable
    );
    assert_eq!(
        verify_with_cancel(
            &first,
            "owner",
            uid,
            Duration::from_secs(1),
            std::future::ready(())
        )
        .await,
        Outcome::Cancelled
    );
    p.call_method("Claim", &"").await.unwrap();
    assert_eq!(state.lock().unwrap().owner().unwrap().username, "owner");
    drop(p);
    drop(manager);
    first.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while state.lock().unwrap().owner().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    foreign.call_method("Claim", &"owner").await.unwrap();
    foreign.call_method("Release", &()).await.unwrap();
    drop(foreign);
    second.close().await.unwrap();
    server.close().await.unwrap();
}

#[derive(Clone, Copy)]
enum Behavior {
    Match,
    NonfinalMatch,
    StaleMatch,
    Quiet,
    OwnerGone,
    NoEnrolled,
    HungClaim,
    HungStart,
}
struct Oracle {
    behavior: Behavior,
    releases: Arc<AtomicUsize>,
}
#[interface(name = "net.reactivated.Fprint.Device")]
impl Oracle {
    async fn claim(&self, _username: &str) {
        if matches!(self.behavior, Behavior::HungClaim) {
            std::future::pending::<()>().await;
        }
    }
    fn list_enrolled_fingers(&self, _username: &str) -> Vec<String> {
        if matches!(self.behavior, Behavior::NoEnrolled) {
            vec![]
        } else {
            vec!["right-index-finger".into()]
        }
    }
    fn release(&self) {
        self.releases.fetch_add(1, Ordering::SeqCst);
    }
    fn verify_stop(&self) {}
    async fn verify_start(
        &self,
        _finger_name: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        if matches!(self.behavior, Behavior::HungStart) {
            std::future::pending::<()>().await;
        }
        if matches!(self.behavior, Behavior::StaleMatch) {
            Self::verify_status(&emitter, "verify-match", true)
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        }
        let emitter = emitter.to_owned();
        let behavior = self.behavior;
        tokio::spawn(async move {
            // Test scheduling only: ensure these signals follow the successful Start reply.
            tokio::time::sleep(Duration::from_millis(10)).await;
            match behavior {
                Behavior::Match => {
                    let _ = Self::verify_status(&emitter, "verify-match", true).await;
                }
                Behavior::NonfinalMatch => {
                    let _ = Self::verify_status(&emitter, "verify-match", false).await;
                }
                Behavior::OwnerGone => {
                    let _ = emitter.connection().clone().close().await;
                }
                _ => {}
            }
        });
        Ok(())
    }
    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        status: &str,
        done: bool,
    ) -> zbus::Result<()>;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn unenrolled_user_returns_without_prompt_or_claim_cleanup() {
    private_bus_only();
    let (server, releases) = oracle(Behavior::NoEnrolled).await;
    let client = Connection::session().await.unwrap();
    let prompts = AtomicUsize::new(0);
    let outcome = verify_with_prompt_and_cancel(
        &client,
        "owner",
        uid(&server).await,
        Duration::from_secs(20),
        || {
            prompts.fetch_add(1, Ordering::SeqCst);
            true
        },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome, Outcome::Unavailable);
    assert_eq!(prompts.load(Ordering::SeqCst), 0);
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    client.close().await.unwrap();
    server.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn startup_stalls_have_three_second_deadline_instead_of_finger_timeout() {
    private_bus_only();
    for behavior in [Behavior::HungClaim, Behavior::HungStart] {
        let (server, _) = oracle(behavior).await;
        let client = Connection::session().await.unwrap();
        let start = std::time::Instant::now();
        assert_eq!(
            verify(
                &client,
                "owner",
                uid(&server).await,
                Duration::from_secs(20)
            )
            .await,
            Outcome::Unavailable
        );
        assert!(start.elapsed() < Duration::from_millis(3500));
        assert!(start.elapsed() >= Duration::from_millis(2800));
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}

#[derive(Clone)]
struct LoginConfig {
    remote: bool,
    active: Arc<std::sync::atomic::AtomicBool>,
    seat: String,
    uid: u32,
    no_session: bool,
    concurrent_remote: bool,
    change_session: bool,
    calls: Arc<AtomicUsize>,
}
impl Default for LoginConfig {
    fn default() -> Self {
        Self {
            remote: false,
            active: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            seat: "seat0".into(),
            uid: 1000,
            no_session: false,
            concurrent_remote: false,
            change_session: false,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.login1")]
enum LoginError {
    NoSessionForPID(String),
}
struct LoginManager(LoginConfig);
#[interface(name = "org.freedesktop.login1.Manager")]
impl LoginManager {
    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, _pid: u32) -> Result<zbus::zvariant::OwnedObjectPath, LoginError> {
        if self.0.no_session {
            return Err(LoginError::NoSessionForPID("unclassified process".into()));
        }
        let calls = self.0.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if self.0.change_session && calls != 0 {
            "/org/freedesktop/login1/session/other"
        } else {
            "/org/freedesktop/login1/session/test"
        }
        .try_into()
        .unwrap())
    }
    fn list_users(&self) -> Vec<(u32, String, zbus::zvariant::OwnedObjectPath)> {
        vec![(
            1000,
            "owner".into(),
            "/org/freedesktop/login1/user/test".try_into().unwrap(),
        )]
    }
    fn list_sessions(&self) -> Vec<(String, u32, String, String, zbus::zvariant::OwnedObjectPath)> {
        let mut sessions = vec![(
            "test".into(),
            self.0.uid,
            "owner".into(),
            self.0.seat.clone(),
            "/org/freedesktop/login1/session/test".try_into().unwrap(),
        )];
        if self.0.concurrent_remote {
            sessions.push((
                "remote".into(),
                1000,
                "owner".into(),
                "".into(),
                "/org/freedesktop/login1/session/remote".try_into().unwrap(),
            ));
        }
        sessions
    }
}
struct LoginSession(LoginConfig);
#[interface(name = "org.freedesktop.login1.Session")]
impl LoginSession {
    #[zbus(property)]
    fn remote(&self) -> bool {
        self.0.remote
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        self.0.active.load(Ordering::SeqCst)
    }
    #[zbus(property)]
    fn r#type(&self) -> &str {
        "tty"
    }
    #[zbus(property, name = "TTY")]
    fn tty(&self) -> &str {
        "tty1"
    }
    #[zbus(property)]
    fn seat(&self) -> (String, zbus::zvariant::OwnedObjectPath) {
        (
            self.0.seat.clone(),
            format!("/org/freedesktop/login1/seat/{}", self.0.seat)
                .try_into()
                .unwrap(),
        )
    }
    #[zbus(property)]
    fn user(&self) -> (u32, zbus::zvariant::OwnedObjectPath) {
        (
            self.0.uid,
            "/org/freedesktop/login1/user/test".try_into().unwrap(),
        )
    }
}
async fn logind(config: LoginConfig) -> Connection {
    zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at("/org/freedesktop/login1", LoginManager(config.clone()))
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1/session/test",
            LoginSession(config.clone()),
        )
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1/session/remote",
            LoginSession(LoginConfig {
                remote: true,
                ..config
            }),
        )
        .unwrap()
        .build()
        .await
        .unwrap()
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn logind_remote_session_is_checked_and_owner_uid_is_pinned() {
    private_bus_only();
    for remote in [true, false] {
        let server = logind(LoginConfig {
            remote,
            ..LoginConfig::default()
        })
        .await;
        let client = Connection::session().await.unwrap();
        let owner_uid = uid(&server).await;
        let result = session_is_remote(&client, std::process::id(), "owner", owner_uid).await;
        // This ordinary private-bus process has no native VT; even a mocked
        // local seat cannot turn a PTY/sessionless process into a local request.
        assert!(result.is_err());
        assert!(
            session_is_remote(
                &client,
                std::process::id(),
                "owner",
                owner_uid.wrapping_add(1)
            )
            .await
            .is_err()
        );
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn requester_origin_refuses_remote_detached_helper_foreign_and_changed_routes() {
    private_bus_only();
    let cases = [
        (
            "SSH sudo",
            LoginConfig {
                remote: true,
                ..LoginConfig::default()
            },
        ),
        (
            "SSH tmux desktop attach",
            LoginConfig {
                concurrent_remote: true,
                ..LoginConfig::default()
            },
        ),
        (
            "SSH detached systemd-run user",
            LoginConfig {
                no_session: true,
                ..LoginConfig::default()
            },
        ),
        (
            "polkit helper lacks subject",
            LoginConfig {
                no_session: true,
                ..LoginConfig::default()
            },
        ),
        (
            "uwsm kitty no requester session",
            LoginConfig {
                no_session: true,
                ..LoginConfig::default()
            },
        ),
        (
            "uwsm lock no requester session",
            LoginConfig {
                no_session: true,
                ..LoginConfig::default()
            },
        ),
        (
            "foreign user",
            LoginConfig {
                uid: 1001,
                ..LoginConfig::default()
            },
        ),
        (
            "inactive local caller",
            LoginConfig {
                active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ..LoginConfig::default()
            },
        ),
        (
            "wrong local seat",
            LoginConfig {
                seat: "seat1".into(),
                ..LoginConfig::default()
            },
        ),
        (
            "changing session",
            LoginConfig {
                change_session: true,
                ..LoginConfig::default()
            },
        ),
    ];
    for (route, config) in cases {
        let server = logind(config).await;
        let client = Connection::session().await.unwrap();
        let account = egis_store::Account::new(1000, "owner").unwrap();
        assert!(
            egis_daemon::origin::bind(&client, std::process::id(), &account, uid(&server).await)
                .await
                .is_err(),
            "{route}"
        );
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn origin_recheck_and_events_revoke_inactive_and_replaced_logind() {
    private_bus_only();
    if std::env::var("EGIS_VT_TEST_CHILD").as_deref() != Ok("1") {
        // Synthetic read-only kernel-property fixture, in an unprivileged
        // user/PID/mount namespace. Production has no environment bypass.
        let status = std::process::Command::new("/usr/bin/bwrap")
            .args([
                "--unshare-user",
                "--uid",
                "0",
                "--gid",
                "0",
                "--cap-add",
                "CAP_SYS_ADMIN",
                "--unshare-pid",
                "--unshare-net",
                "--ro-bind",
                "/",
                "/",
                "--bind",
                "/tmp",
                "/tmp",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--new-session",
                "--die-with-parent",
                "/usr/bin/dbus-run-session",
                "--",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "origin_recheck_and_events_revoke_inactive_and_replaced_logind",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("EGIS_VT_TEST_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success(), "synthetic native-VT fixture failed");
        return;
    }
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let mapping = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    let mapping: Vec<u32> = mapping
        .split_whitespace()
        .map(|value| value.parse().unwrap())
        .collect();
    assert_eq!(mapping.len(), 3);
    assert_eq!(mapping[0], 0);
    assert_ne!(mapping[1], 0, "never run this fixture as host root");
    assert_eq!(mapping[2], 1);
    let pid = std::process::id();
    let stat_path = format!("/proc/{pid}/stat");
    let stat = std::fs::read_to_string(&stat_path).unwrap();
    let (prefix, fields) = stat.rsplit_once(") ").unwrap();
    let mut fields: Vec<_> = fields.split_whitespace().map(String::from).collect();
    fields[4] = "1025".into(); // synthetic tty1 kernel device major 4/minor 1
    fields[5] = fields[2].clone(); // same synthetic foreground group
    let source = format!("/tmp/egis-vt-kernel-property-fixture-{pid}");
    std::fs::write(&source, format!("{prefix}) {}\n", fields.join(" "))).unwrap();
    assert!(
        std::process::Command::new("/usr/bin/mount")
            .args(["--bind", &source, &stat_path])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("/usr/bin/mount")
            .args(["-o", "remount,bind,ro", &stat_path])
            .status()
            .unwrap()
            .success()
    );
    let config = LoginConfig::default();
    let active = config.active.clone();
    let server = logind(config).await;
    let client = Connection::session().await.unwrap();
    let account = egis_store::Account::new(1000, "owner").unwrap();
    let binding =
        egis_daemon::origin::bind(&client, std::process::id(), &account, uid(&server).await)
            .await
            .unwrap();
    egis_daemon::origin::recheck(&client, &binding)
        .await
        .unwrap();
    let cancel = egis_driver::Cancellation::new();
    let watch = egis_daemon::origin::watch(&client, &binding, cancel.clone())
        .await
        .unwrap();
    active.store(false, Ordering::SeqCst);
    let changes = std::collections::HashMap::from([("Active", zbus::zvariant::Value::from(false))]);
    server
        .emit_signal(
            None::<&str>,
            "/org/freedesktop/login1/session/test",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(
                "org.freedesktop.login1.Session",
                changes,
                Vec::<String>::new(),
            ),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), cancel.cancelled())
        .await
        .unwrap();
    assert!(
        egis_daemon::origin::recheck(&client, &binding)
            .await
            .is_err()
    );
    drop(watch);
    active.store(true, Ordering::SeqCst);
    let binding =
        egis_daemon::origin::bind(&client, std::process::id(), &account, uid(&server).await)
            .await
            .unwrap();
    let cancel = egis_driver::Cancellation::new();
    let watch = egis_daemon::origin::watch(&client, &binding, cancel.clone())
        .await
        .unwrap();
    server.release_name("org.freedesktop.login1").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), cancel.cancelled())
        .await
        .unwrap();
    server.close().await.unwrap();
    let replacement = logind(LoginConfig::default()).await;
    assert!(
        egis_daemon::origin::recheck(&client, &binding)
            .await
            .is_err()
    );
    drop(watch);
    client.close().await.unwrap();
    replacement.close().await.unwrap();
}

async fn oracle(behavior: Behavior) -> (Connection, Arc<AtomicUsize>) {
    let releases = Arc::new(AtomicUsize::new(0));
    let server = zbus::connection::Builder::session()
        .unwrap()
        .name(SERVICE)
        .unwrap()
        .serve_at(
            DEVICE_PATH,
            Oracle {
                behavior,
                releases: releases.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    (server, releases)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn consumer_exact_final_match_stale_nonfinal_and_owner_loss() {
    private_bus_only();
    for (behavior, expected) in [
        (Behavior::Match, Outcome::Match),
        (Behavior::NonfinalMatch, Outcome::Rejected),
        (Behavior::StaleMatch, Outcome::Timeout),
        (Behavior::OwnerGone, Outcome::Unavailable),
    ] {
        let (server, releases) = oracle(behavior).await;
        let client = Connection::session().await.unwrap();
        let owner_uid = uid(&server).await;
        assert_eq!(
            verify(&client, "owner", owner_uid, Duration::from_millis(100)).await,
            expected
        );
        if !matches!(behavior, Behavior::OwnerGone) {
            assert_eq!(releases.load(Ordering::SeqCst), 1);
        }
        client.close().await.unwrap();
        let _ = server.close().await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn consumer_timeout_cancellation_and_foreign_signal() {
    private_bus_only();
    let (server, releases) = oracle(Behavior::Quiet).await;
    let client = Connection::session().await.unwrap();
    let owner_uid = uid(&server).await;
    let foreign = Connection::session().await.unwrap();
    let spoof = async {
        tokio::time::sleep(Duration::from_millis(15)).await;
        foreign
            .emit_signal(
                None::<&str>,
                DEVICE_PATH,
                DEVICE_INTERFACE,
                "VerifyStatus",
                &("verify-match", true),
            )
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(
        verify(&client, "owner", owner_uid, Duration::from_millis(60)),
        spoof
    );
    assert_eq!(result, Outcome::Timeout);
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    // Cancel after this attempt has actually armed. A 20ms sleep raced startup
    // under compiler load and could cancel before Claim, legitimately requiring
    // no Release. This barrier checks cleanup of an established claim instead.
    let (armed, was_armed) = tokio::sync::oneshot::channel();
    let cancellation = async { was_armed.await.unwrap() };
    assert_eq!(
        verify_with_prompt_and_cancel(
            &client,
            "owner",
            owner_uid,
            Duration::from_secs(1),
            || {
                armed.send(()).unwrap();
                true
            },
            cancellation
        )
        .await,
        Outcome::Cancelled
    );
    assert_eq!(releases.load(Ordering::SeqCst), 2);
    foreign.close().await.unwrap();
    client.close().await.unwrap();
    server.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn service_replacement_never_receives_old_cleanup() {
    private_bus_only();
    let (original, old_releases) = oracle(Behavior::Quiet).await;
    let client = Connection::session().await.unwrap();
    let owner_uid = uid(&original).await;
    let replacement = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        original.release_name(SERVICE).await.unwrap();
        oracle(Behavior::Quiet).await
    };
    let (outcome, (new_server, new_releases)) = tokio::join!(
        verify(&client, "owner", owner_uid, Duration::from_secs(1)),
        replacement
    );
    assert_eq!(outcome, Outcome::Unavailable);
    assert_eq!(old_releases.load(Ordering::SeqCst), 1);
    assert_eq!(new_releases.load(Ordering::SeqCst), 0);
    client.close().await.unwrap();
    original.close().await.unwrap();
    new_server.close().await.unwrap();
}
