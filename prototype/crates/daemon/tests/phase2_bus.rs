// SPDX-License-Identifier: LGPL-2.1-or-later
// Independent consumer tests. Joshua Grisham/fprintd API XML is the reference.
// Buses, prints and device completions are synthetic; system-mode policy tests
// resolve the current account and root through production NSS without mutation.
use egis_daemon::client::{Outcome, verify};
use egis_daemon::runtime::{Backend, Operation, Output, Request};
use egis_daemon::{DEVICE_INTERFACE, DEVICE_PATH, Device, SERVICE};
use egis_driver::EnrollProgress;
use egis_store::{Account, DeviceIdentity, Finger, InventorySnapshot, Store};
use futures_util::StreamExt;
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;
use zbus::{Connection, Proxy, interface, object_server::SignalEmitter};

fn private_bus_only() {
    assert_eq!(std::env::var("EGIS_PRIVATE_TEST_BUS").as_deref(), Ok("1"));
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
async fn proxy(connection: &Connection) -> Proxy<'_> {
    Proxy::new(connection, SERVICE, DEVICE_PATH, DEVICE_INTERFACE)
        .await
        .unwrap()
}
fn check_error(error: zbus::Error, expected: &str) {
    match error {
        zbus::Error::MethodError(name, _, _) => assert_eq!(name.as_str(), expected),
        error => panic!("unexpected error: {error}"),
    }
}
fn device_identity() -> DeviceIdentity {
    let mut device_key = [2; 65];
    device_key[0] = 4;
    DeviceIdentity {
        device_key,
        firmware_hash: [3; 32],
    }
}
fn snapshot(ids: &[[u8; 32]]) -> InventorySnapshot {
    InventorySnapshot::new(ids.to_vec()).unwrap()
}
struct Model {
    store: Store,
    ids: Vec<[u8; 32]>,
    next_id: u8,
}
impl Model {
    fn new(account: &Account) -> Self {
        let mut model = Self {
            store: Store::memory(),
            ids: vec![[91; 32]],
            next_id: 1,
        };
        model.enroll(account, Finger::RightThumb).unwrap();
        model
    }
    fn enroll(&mut self, account: &Account, finger: Finger) -> Result<(), egis_daemon::Error> {
        let before = snapshot(&self.ids);
        let plan = self
            .store
            .prepare_enroll(account, finger, &device_identity(), &before)
            .map_err(|e| egis_daemon::Error::FingerAlreadyEnrolled(e.to_string()))?;
        let id = [self.next_id; 32];
        self.next_id += 1;
        self.ids.push(id);
        self.store
            .commit_enroll(plan, id, &snapshot(&self.ids))
            .map_err(|e| egis_daemon::Error::Internal(e.to_string()))
    }
    fn delete(
        &mut self,
        account: &Account,
        selected: Option<Finger>,
    ) -> Result<(), egis_daemon::Error> {
        let fingers = selected.map(|finger| vec![finger]).unwrap_or_else(|| {
            self.store
                .list_fingers(account, &device_identity())
                .unwrap()
        });
        for finger in fingers {
            let plan = self
                .store
                .prepare_delete(account, finger, &device_identity(), &snapshot(&self.ids))
                .map_err(|e| egis_daemon::Error::NoEnrolledPrints(e.to_string()))?;
            self.ids.retain(|id| *id != plan.id());
            self.store
                .commit_delete(plan, &snapshot(&self.ids))
                .map_err(|e| egis_daemon::Error::PrintsNotDeleted(e.to_string()))?;
        }
        Ok(())
    }
}

struct Harness {
    server: Connection,
    client: Connection,
    state: Arc<Mutex<egis_daemon::State>>,
    model: Arc<Mutex<Model>>,
    deferred: Arc<Mutex<bool>>,
    defer_suspend: Arc<Mutex<bool>>,
    verify_requests: mpsc::UnboundedReceiver<Request>,
    suspend_requests: mpsc::UnboundedReceiver<Request>,
    lifecycle_events: mpsc::UnboundedReceiver<bool>,
    backend: Backend,
    operations: Arc<Mutex<Vec<&'static str>>>,
    worker: tokio::task::JoinHandle<()>,
    uid: u32,
    username: String,
}
impl Harness {
    async fn new() -> Self {
        Self::new_for(false).await
    }
    async fn new_for(system: bool) -> Self {
        private_bus_only();
        let client = Connection::session().await.unwrap();
        let uid = uid(&client).await;
        let username = if system {
            egis_daemon::local_accounts().unwrap()[&uid].clone()
        } else {
            "owner".to_owned()
        };
        let account = Account::new(uid, &username).unwrap();
        let model = Arc::new(Mutex::new(Model::new(&account)));
        let deferred = Arc::new(Mutex::new(false));
        let defer_suspend = Arc::new(Mutex::new(false));
        let (backend, mut requests) = Backend::channel();
        let (verify_tx, verify_requests) = mpsc::unbounded_channel();
        let (suspend_tx, suspend_requests) = mpsc::unbounded_channel();
        let (lifecycle_tx, lifecycle_events) = mpsc::unbounded_channel();
        let actor_model = model.clone();
        let actor_deferred = deferred.clone();
        let actor_defer_suspend = defer_suspend.clone();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let actor_operations = operations.clone();
        let worker = tokio::spawn(async move {
            while let Some(request) = requests.recv().await {
                actor_operations
                    .lock()
                    .unwrap()
                    .push(match &request.operation {
                        Operation::Verify(_, _) => "verify",
                        Operation::Enroll(_, _, _, _) => "enroll",
                        _ => "other",
                    });
                if matches!(
                    request.operation,
                    Operation::Verify(_, _)
                        | Operation::Enroll(_, _, _, _)
                        | Operation::List(_)
                        | Operation::Inventory
                        | Operation::ClearForeign(_)
                        | Operation::Selftest
                ) && *actor_deferred.lock().unwrap()
                {
                    verify_tx.send(request).unwrap();
                    continue;
                }
                if matches!(request.operation, Operation::Suspend)
                    && *actor_defer_suspend.lock().unwrap()
                {
                    let _ = lifecycle_tx.send(true);
                    suspend_tx.send(request).unwrap();
                    continue;
                }
                let result = match request.operation {
                    Operation::Ensure | Operation::Barrier => Ok(Output::Ready),
                    Operation::Suspend => {
                        let _ = lifecycle_tx.send(true);
                        Ok(Output::Ready)
                    }
                    Operation::Resume => {
                        let _ = lifecycle_tx.send(false);
                        Ok(Output::Ready)
                    }
                    Operation::Policy => Ok(Output::Policy("fresh".into(), "test policy".into())),
                    Operation::Inspect => Err(egis_daemon::Error::NotReady(
                        "synthetic device has no physical attestation".into(),
                    )),
                    Operation::Inventory => Ok(Output::Inventory(
                        vec![
                            (1, "01".into(), "ours".into()),
                            (2, "91".into(), "foreign".into()),
                        ],
                        true,
                    )),
                    Operation::ClearForeign(count) => {
                        if count == 1 {
                            Ok(Output::Cleared(vec!["91".into()]))
                        } else {
                            Err(egis_daemon::Error::PrintsNotDeleted(
                                "confirmation count mismatch".into(),
                            ))
                        }
                    }
                    Operation::Selftest => Err(egis_daemon::Error::NotReady(
                        "synthetic no-touch result".into(),
                    )),
                    Operation::List(account) => actor_model
                        .lock()
                        .unwrap()
                        .store
                        .list_fingers(&account, &device_identity())
                        .map(|fingers| {
                            Output::Fingers(
                                fingers.into_iter().map(|f| f.as_str().to_owned()).collect(),
                            )
                        })
                        .map_err(|e| egis_daemon::Error::Internal(e.to_string())),
                    Operation::Verify(account, finger) => {
                        let model = actor_model.lock().unwrap();
                        let enrolled = model
                            .store
                            .enrollments(&account, &device_identity())
                            .unwrap();
                        if enrolled.iter().any(|e| {
                            (finger == "any" || e.finger.as_str() == finger)
                                && model.ids.contains(&e.id)
                        }) {
                            Ok(Output::Verified(true))
                        } else {
                            Err(egis_daemon::Error::NoEnrolledPrints(
                                "synthetic account has no selected print".into(),
                            ))
                        }
                    }
                    Operation::Enroll(account, finger, progress, authorize) => {
                        // The real Driver exercises stages and cryptographic confirmation
                        // separately; here the consumer receives the same typed completions.
                        for event in [
                            EnrollProgress::SensorStatus(0x6493),
                            EnrollProgress::WholeFinger,
                            EnrollProgress::SensorStatus(0x6491),
                            EnrollProgress::CenterFinger,
                            EnrollProgress::SensorStatus(0x64a0),
                            EnrollProgress::CleanSensor,
                            EnrollProgress::Retry,
                        ] {
                            let _ = progress.send(event);
                        }
                        for stage in 1..=10 {
                            let _ = progress.send(EnrollProgress::Stage(stage, 10));
                        }
                        match authorize.await {
                            Ok(()) => actor_model
                                .lock()
                                .unwrap()
                                .enroll(&account, finger)
                                .map(|()| Output::Enrolled),
                            Err(error) => Err(error),
                        }
                    }
                    Operation::Delete(account, finger) => actor_model
                        .lock()
                        .unwrap()
                        .delete(&account, finger)
                        .map(|()| Output::Deleted),
                };
                let _ = request.reply.send(result);
            }
        });
        let device = if system {
            Device::system(backend.clone())
        } else {
            Device::with_backend(HashMap::from([(uid, username.clone())]), backend.clone())
        };
        let state = device.state.clone();
        let server = egis_daemon::serve_session(device).await.unwrap();
        Self {
            server,
            client,
            state,
            model,
            deferred,
            defer_suspend,
            verify_requests,
            suspend_requests,
            lifecycle_events,
            backend,
            operations,
            worker,
            uid,
            username,
        }
    }
    async fn next_verify(&mut self) -> Request {
        tokio::time::timeout(Duration::from_secs(2), self.verify_requests.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn close(self) {
        self.client.close().await.unwrap();
        self.server.close().await.unwrap();
        self.worker.abort();
        let _ = self.worker.await;
    }
}

#[derive(Clone, Debug)]
struct PolicyCall {
    sender: String,
    action: String,
    flags: u32,
}
struct FakePolicyKit {
    allowed: Arc<Mutex<HashSet<String>>>,
    calls: Arc<Mutex<Vec<PolicyCall>>>,
}
#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakePolicyKit {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, zbus::zvariant::OwnedValue>),
        action_id: &str,
        details: HashMap<String, String>,
        flags: u32,
        cancellation_id: &str,
    ) -> (bool, bool, HashMap<String, String>) {
        assert_eq!(subject.0, "system-bus-name");
        assert_eq!(subject.1.len(), 1);
        assert!(details.is_empty());
        assert!(cancellation_id.is_empty());
        let (name, value) = subject.1.into_iter().next().unwrap();
        assert_eq!(name, "name");
        let sender = String::try_from(value).unwrap();
        self.calls.lock().unwrap().push(PolicyCall {
            sender,
            action: action_id.to_owned(),
            flags,
        });
        (
            self.allowed.lock().unwrap().contains(action_id),
            false,
            HashMap::new(),
        )
    }
}
async fn policy_authority(
    allowed: Arc<Mutex<HashSet<String>>>,
    calls: Arc<Mutex<Vec<PolicyCall>>>,
) -> Connection {
    zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.PolicyKit1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/PolicyKit1/Authority",
            FakePolicyKit { allowed, calls },
        )
        .unwrap()
        .build()
        .await
        .unwrap()
}
fn action(name: &str) -> String {
    format!("net.reactivated.fprint.device.{name}")
}

const ORIGIN_SESSION: &str = "/org/freedesktop/login1/session/c1";
const REMOTE_SESSION: &str = "/org/freedesktop/login1/session/c2";
const ORIGIN_USER: &str = "/org/freedesktop/login1/user/_0";
type OriginSessions = Vec<(String, u32, String, String, zbus::zvariant::OwnedObjectPath)>;
fn object_path(value: &str) -> zbus::zvariant::OwnedObjectPath {
    value.try_into().unwrap()
}
struct OriginConfiguration {
    account: Account,
    no_pid_session: bool,
    remote: bool,
    other_remote: bool,
    active: bool,
    kind: String,
    locked: bool,
    seat: String,
    pids: Vec<u32>,
}
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.login1")]
enum OriginError {
    NoSessionForPID(String),
}
struct OriginManager(Arc<Mutex<OriginConfiguration>>);
#[interface(name = "org.freedesktop.login1.Manager")]
impl OriginManager {
    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: u32) -> Result<zbus::zvariant::OwnedObjectPath, OriginError> {
        let mut configuration = self.0.lock().unwrap();
        configuration.pids.push(pid);
        if configuration.no_pid_session {
            Err(OriginError::NoSessionForPID("no direct PID session".into()))
        } else {
            Ok(object_path(ORIGIN_SESSION))
        }
    }
    fn list_users(&self) -> Vec<(u32, String, zbus::zvariant::OwnedObjectPath)> {
        let account = &self.0.lock().unwrap().account;
        vec![(account.uid, account.name.clone(), object_path(ORIGIN_USER))]
    }
    fn list_sessions(&self) -> OriginSessions {
        let configuration = self.0.lock().unwrap();
        let account = &configuration.account;
        let mut sessions = vec![(
            "c1".into(),
            account.uid,
            account.name.clone(),
            configuration.seat.clone(),
            object_path(ORIGIN_SESSION),
        )];
        if configuration.other_remote {
            sessions.push((
                "c2".into(),
                account.uid,
                account.name.clone(),
                "".into(),
                object_path(REMOTE_SESSION),
            ));
        }
        sessions
    }
    #[zbus(signal)]
    async fn session_new(
        emitter: &SignalEmitter<'_>,
        id: &str,
        path: zbus::zvariant::OwnedObjectPath,
    ) -> zbus::Result<()>;
}
struct OriginSession {
    configuration: Arc<Mutex<OriginConfiguration>>,
    other: bool,
}
#[interface(name = "org.freedesktop.login1.Session")]
impl OriginSession {
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> String {
        self.configuration.lock().unwrap().kind.clone()
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.configuration.lock().unwrap().locked
    }
    #[zbus(property, name = "TTY")]
    fn tty(&self) -> &str {
        "tty1"
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        self.other || self.configuration.lock().unwrap().remote
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        !self.other && self.configuration.lock().unwrap().active
    }
    #[zbus(property)]
    fn seat(&self) -> (String, zbus::zvariant::OwnedObjectPath) {
        let seat = self.configuration.lock().unwrap().seat.clone();
        (
            seat.clone(),
            object_path(&format!("/org/freedesktop/login1/seat/{seat}")),
        )
    }
    #[zbus(property)]
    fn user(&self) -> (u32, zbus::zvariant::OwnedObjectPath) {
        (
            self.configuration.lock().unwrap().account.uid,
            object_path(ORIGIN_USER),
        )
    }
}
struct OriginFixture {
    connection: Connection,
    configuration: Arc<Mutex<OriginConfiguration>>,
}
impl OriginFixture {
    async fn new(account: Account) -> Self {
        let configuration = Arc::new(Mutex::new(OriginConfiguration {
            account,
            no_pid_session: false,
            remote: false,
            other_remote: false,
            active: true,
            kind: "tty".into(),
            locked: false,
            seat: "seat0".into(),
            pids: Vec::new(),
        }));
        let connection = zbus::connection::Builder::session()
            .unwrap()
            .name("org.freedesktop.login1")
            .unwrap()
            .serve_at(
                "/org/freedesktop/login1",
                OriginManager(configuration.clone()),
            )
            .unwrap()
            .serve_at(
                ORIGIN_SESSION,
                OriginSession {
                    configuration: configuration.clone(),
                    other: false,
                },
            )
            .unwrap()
            .serve_at(
                REMOTE_SESSION,
                OriginSession {
                    configuration: configuration.clone(),
                    other: true,
                },
            )
            .unwrap()
            .build()
            .await
            .unwrap();
        Self {
            connection,
            configuration,
        }
    }
    async fn announce_remote(&self) {
        let emitter = SignalEmitter::new(&self.connection, "/org/freedesktop/login1").unwrap();
        OriginManager::session_new(&emitter, "c2", object_path(REMOTE_SESSION))
            .await
            .unwrap();
    }
}

// Test-only kernel-visible fixture, not a production origin override. The
// real bus still supplies this PID; only this isolated namespace's read-only
// /proc/PID/stat is replaced to model an active foreground Linux VT.
struct SyntheticConsole {
    stat: std::path::PathBuf,
    fixture: std::path::PathBuf,
}
impl SyntheticConsole {
    fn new() -> Self {
        private_bus_only();
        assert!(!std::path::Path::new("/dev/bus/usb").exists());
        let map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
        let ids: Vec<u32> = map
            .split_whitespace()
            .map(|word| word.parse().unwrap())
            .collect();
        assert_eq!(ids[0], 0);
        assert_ne!(
            ids[1], 0,
            "must be unprivileged namespace root, never host root"
        );
        let pid = std::process::id();
        let stat = std::path::PathBuf::from(format!("/proc/{pid}/stat"));
        let original = std::fs::read_to_string(&stat).unwrap();
        let (prefix, rest) = original.rsplit_once(") ").unwrap();
        let mut fields: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
        // Preserve the real PPID, executable and start time. A process group
        // outside this nested PID namespace may be reported as zero; this
        // explicit synthetic group is the caller's own PID.
        fields[2] = pid.to_string();
        fields[4] = "1025".into(); // Linux device number: tty1 (major4, minor1).
        fields[5] = pid.to_string();
        let fixture = std::path::PathBuf::from(format!("/tmp/egis-synthetic-vt-{pid}.stat"));
        std::fs::write(&fixture, format!("{prefix}) {}\n", fields.join(" "))).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/mount")
                .args(["--bind"])
                .arg(&fixture)
                .arg(&stat)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("/usr/bin/mount")
                .args(["-o", "remount,bind,ro"])
                .arg(&stat)
                .status()
                .unwrap()
                .success()
        );
        Self { stat, fixture }
    }
}
impl Drop for SyntheticConsole {
    fn drop(&mut self) {
        assert!(
            std::process::Command::new("/usr/bin/umount")
                .arg(&self.stat)
                .status()
                .unwrap()
                .success()
        );
        std::fs::remove_file(&self.fixture).unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private bus, non-root kernel credentials required"]
async fn production_nonroot_verification_and_untrusted_origin_enrollment_refuse_before_arm() {
    let authority = policy_authority(
        Arc::new(Mutex::new(HashSet::from([
            action("verify"),
            action("enroll"),
        ]))),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;
    let h = Harness::new_for(true).await;
    assert_ne!(h.uid, 0);
    let origin = OriginFixture::new(Account::new(h.uid, &h.username).unwrap()).await;
    let p = proxy(&h.client).await;
    p.call_method("Claim", &h.username).await.unwrap();
    check_error(
        p.call_method("GetRequestEligibility", &h.username)
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    check_error(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    // Native GUI policy runs once after the method reply; untrusted logind
    // must produce failure without ever invoking the sensor operation.
    let mut enrollments = p.receive_signal("EnrollStatus").await.unwrap();
    p.call_method("EnrollStart", &"left-index-finger")
        .await
        .unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), enrollments.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("enroll-failed".into(), true)
    );
    p.call_method("EnrollStop", &()).await.unwrap();
    let mut tests = p.receive_signal("VerifyStatus").await.unwrap();
    p.call_method("TestVerifyStart", &()).await.unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), tests.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-disconnected".into(), true)
    );
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        ""
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    assert!(
        !h.operations
            .lock()
            .unwrap()
            .iter()
            .any(|kind| matches!(*kind, "verify" | "enroll"))
    );
    assert!(h.verify_requests.is_empty());
    p.call_method("Release", &()).await.unwrap();
    drop(p);
    h.close().await;
    origin.connection.close().await.unwrap();
    authority.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private bus inside unprivileged UID0 namespace required"]
async fn production_root_origin_gate_single_arm_and_signal_revocation() {
    let mut h = Harness::new_for(true).await;
    assert_eq!(h.uid, 0, "run only in the synthetic UID0 namespace");
    let _console = SyntheticConsole::new();
    let origin = OriginFixture::new(Account::new(h.uid, &h.username).unwrap()).await;
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    let before = h.operations.lock().unwrap().len();
    let eligibility: String = p.call("GetRequestEligibility", &h.username).await.unwrap();
    assert!(eligibility.contains("local foreground virtual console"));
    assert_eq!(
        h.operations.lock().unwrap().len(),
        before,
        "eligibility must not call the device actor"
    );
    let mut statuses = p.receive_signal("VerifyStatus").await.unwrap();
    p.call_method("Claim", &h.username).await.unwrap();
    p.call_method("VerifyStart", &"any").await.unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), statuses.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-match".into(), true)
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    assert!(
        origin
            .configuration
            .lock()
            .unwrap()
            .pids
            .iter()
            .all(|pid| *pid == std::process::id()),
        "daemon must use the kernel bus PID, never a request argument"
    );
    assert!(!origin.configuration.lock().unwrap().pids.is_empty());

    // An authenticated logind failure never falls back to another user's Display.
    origin.configuration.lock().unwrap().no_pid_session = true;
    let before = h.operations.lock().unwrap().len();
    for (method, finger) in [("VerifyStart", "any"), ("EnrollStart", "left-index-finger")] {
        check_error(
            p.call_method(method, &finger).await.unwrap_err(),
            "net.reactivated.Fprint.Error.PermissionDenied",
        );
    }
    assert_eq!(h.operations.lock().unwrap().len(), before);
    origin.configuration.lock().unwrap().no_pid_session = false;
    origin.configuration.lock().unwrap().other_remote = true;
    check_error(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    assert_eq!(h.operations.lock().unwrap().len(), before);
    origin.configuration.lock().unwrap().other_remote = false;

    *h.deferred.lock().unwrap() = true;
    p.call_method("VerifyStart", &"any").await.unwrap();
    let mut pending = h.next_verify().await;
    for (method, finger) in [("VerifyStart", "any"), ("EnrollStart", "left-index-finger")] {
        check_error(
            p.call_method(method, &finger).await.unwrap_err(),
            "net.reactivated.Fprint.Error.AlreadyInUse",
        );
    }
    assert!(
        h.verify_requests.is_empty(),
        "a refused second arm must never be queued"
    );
    origin.configuration.lock().unwrap().other_remote = true;
    origin.announce_remote().await;
    tokio::time::timeout(Duration::from_secs(3), pending.reply.closed())
        .await
        .unwrap();
    assert!(
        pending.cancel.is_cancelled(),
        "SessionNew must revoke an already armed request without polling"
    );
    // A recovered local session cannot revive an already revoked approval.
    origin.configuration.lock().unwrap().other_remote = false;
    assert!(pending.reply.send(Ok(Output::Verified(true))).is_err());
    let message = tokio::time::timeout(Duration::from_secs(3), statuses.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-disconnected".into(), true)
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    p.call_method("Release", &()).await.unwrap();
    drop(statuses);
    drop(p);
    drop(connection);
    h.close().await;
    origin.connection.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private bus inside unprivileged UID0 namespace required"]
async fn production_origin_recheck_withholds_late_match_and_enrollment_completion() {
    let mut h = Harness::new_for(true).await;
    assert_eq!(h.uid, 0, "run only in the synthetic UID0 namespace");
    let _console = SyntheticConsole::new();
    let origin = OriginFixture::new(Account::new(h.uid, &h.username).unwrap()).await;
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    p.call_method("Claim", &h.username).await.unwrap();
    let mut statuses = p.receive_signal("VerifyStatus").await.unwrap();
    *h.deferred.lock().unwrap() = true;
    p.call_method("VerifyStart", &"any").await.unwrap();
    let pending = h.next_verify().await;
    // Deliberately emit no property signal: the final uncached recheck must also
    // reject a genuine driver result whose original local request is no longer eligible.
    origin.configuration.lock().unwrap().active = false;
    pending.reply.send(Ok(Output::Verified(true))).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), statuses.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-disconnected".into(), true)
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    origin.configuration.lock().unwrap().active = true;
    let mut enrollments = p.receive_signal("EnrollStatus").await.unwrap();
    p.call_method("EnrollStart", &"left-index-finger")
        .await
        .unwrap();
    let pending = h.next_verify().await;
    assert!(matches!(pending.operation, Operation::Enroll(_, _, _, _)));
    origin.configuration.lock().unwrap().active = false;
    pending.reply.send(Ok(Output::Enrolled)).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), enrollments.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message.body().deserialize::<(String, bool)>().unwrap(),
        ("enroll-failed".into(), true)
    );
    p.call_method("EnrollStop", &()).await.unwrap();
    // This test withholds success; it does not claim to reverse a completed
    // on-chip enrollment mutation after an origin change.
    assert_eq!(h.model.lock().unwrap().ids, [[91; 32], [1; 32]]);
    p.call_method("Release", &()).await.unwrap();
    drop(enrollments);
    drop(statuses);
    drop(p);
    drop(connection);
    h.close().await;
    origin.connection.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn production_polkit_denial_does_not_claim_or_mutate_and_diagnostics_require_root() {
    let allowed = Arc::new(Mutex::new(HashSet::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let authority = policy_authority(allowed, calls.clone()).await;
    let h = Harness::new_for(true).await;
    assert_ne!(h.uid, 0, "this conformance fixture must run without root");
    let p = proxy(&h.client).await;
    check_error(
        p.call_method("Claim", &h.username).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    assert!(h.state.lock().unwrap().owner().is_none());
    assert_eq!(h.model.lock().unwrap().ids, [[91; 32], [1; 32]]);
    let calls = calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].action, action("verify"));
    assert_eq!(calls[1].action, action("enroll"));
    for call in calls {
        assert_eq!(call.sender, h.client.unique_name().unwrap().as_str());
        assert_eq!(call.flags, 1);
    }
    check_error(
        p.call_method("GetAttestation", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    for method in ["GetInventory", "Selftest"] {
        check_error(
            p.call_method(method, &()).await.unwrap_err(),
            "net.reactivated.Fprint.Error.PermissionDenied",
        );
    }
    check_error(
        p.call_method("ClearForeign", &1u32).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    drop(p);
    h.close().await;
    authority.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "isolated private bus required; root branch uses usernamespace UID 0"]
async fn maintenance_methods_root_authorization_busy_and_disconnect_cancellation() {
    let mut h = Harness::new_for(true).await;
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    if h.uid != 0 {
        for method in ["GetInventory", "Selftest"] {
            check_error(
                p.call_method(method, &()).await.unwrap_err(),
                "net.reactivated.Fprint.Error.PermissionDenied",
            );
        }
        check_error(
            p.call_method("ClearForeign", &1u32).await.unwrap_err(),
            "net.reactivated.Fprint.Error.PermissionDenied",
        );
        drop(p);
        drop(connection);
        h.close().await;
        return;
    }
    let (rows, safe): (Vec<(u32, String, String)>, bool) =
        p.call("GetInventory", &()).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert!(safe);
    let deleted: Vec<String> = p.call("ClearForeign", &1u32).await.unwrap();
    assert_eq!(deleted, vec!["91"]);
    check_error(
        p.call_method("ClearForeign", &11u32).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PrintsNotDeleted",
    );
    // The synthetic actor's error proves root reached the production route.
    check_error(
        p.call_method("Selftest", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    p.call_method("Claim", &h.username).await.unwrap();
    for method in ["GetInventory", "Selftest"] {
        check_error(
            p.call_method(method, &()).await.unwrap_err(),
            "net.reactivated.Fprint.Error.AlreadyInUse",
        );
    }
    check_error(
        p.call_method("ClearForeign", &1u32).await.unwrap_err(),
        "net.reactivated.Fprint.Error.AlreadyInUse",
    );
    p.call_method("Release", &()).await.unwrap();
    *h.deferred.lock().unwrap() = true;
    let list_client = Connection::session().await.unwrap();
    let task_connection = list_client.clone();
    let username = h.username.clone();
    let listing = tokio::spawn(async move {
        let q = proxy(&task_connection).await;
        q.call_method("ListEnrolledFingers", &username).await
    });
    let list_request = h.next_verify().await;
    assert!(matches!(list_request.operation, Operation::List(_)));
    check_error(
        p.call_method("ClearForeign", &1u32).await.unwrap_err(),
        "net.reactivated.Fprint.Error.AlreadyInUse",
    );
    list_request
        .reply
        .send(Ok(Output::Fingers(vec![])))
        .unwrap();
    listing.await.unwrap().unwrap();
    list_client.close().await.unwrap();
    let maintenance_client = Connection::session().await.unwrap();
    let task_connection = maintenance_client.clone();
    let operation = tokio::spawn(async move {
        let q = proxy(&task_connection).await;
        q.call_method("GetInventory", &()).await
    });
    let mut pending = h.next_verify().await;
    assert!(matches!(pending.operation, Operation::Inventory));
    check_error(
        p.call_method("ClearForeign", &1u32).await.unwrap_err(),
        "net.reactivated.Fprint.Error.AlreadyInUse",
    );
    maintenance_client.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), pending.reply.closed())
        .await
        .unwrap();
    assert!(pending.cancel.is_cancelled());
    assert!(
        pending
            .reply
            .send(Ok(Output::Inventory(vec![], true)))
            .is_err()
    );
    assert!(operation.await.unwrap().is_err());
    drop(p);
    drop(connection);
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn production_nss_cross_account_requires_setusername_and_keeps_full_identity() {
    let allowed = Arc::new(Mutex::new(HashSet::from([
        action("verify"),
        action("enroll"),
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let authority = policy_authority(allowed.clone(), calls.clone()).await;
    let h = Harness::new_for(true).await;
    assert_ne!(h.uid, 0, "this conformance fixture must run without root");
    let p = proxy(&h.client).await;
    check_error(
        p.call_method("Claim", &"root").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    assert!(h.state.lock().unwrap().owner().is_none());
    allowed.lock().unwrap().insert(action("setusername"));
    p.call_method("Claim", &"root").await.unwrap();
    {
        let state = h.state.lock().unwrap();
        let claim = state.owner().unwrap();
        assert_eq!(claim.username, "root");
        assert_eq!(claim.account, Some(Account::new(0, "root").unwrap()));
    }
    let fingers: Vec<String> = p.call("ListEnrolledFingers", &"root").await.unwrap();
    assert!(fingers.is_empty());
    // Authorization to select another account never grants an unprivileged
    // client authority to arm a verification request directly.
    check_error(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    check_error(
        p.call_method("TestVerifyStart", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    check_error(
        p.call_method("GetLastVerifyFinger", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    assert!(!h.operations.lock().unwrap().contains(&"verify"));
    p.call_method("Release", &()).await.unwrap();
    p.call_method("Claim", &h.username).await.unwrap();
    let fingers: Vec<String> = p.call("ListEnrolledFingers", &h.username).await.unwrap();
    assert_eq!(fingers, ["right-thumb"]);
    p.call_method("Release", &()).await.unwrap();
    assert_eq!(h.model.lock().unwrap().ids, [[91; 32], [1; 32]]);
    for call in calls.lock().unwrap().iter() {
        assert_eq!(call.sender, h.client.unique_name().unwrap().as_str());
        assert_eq!(call.flags, 1);
        assert!([action("setusername"), action("verify"), action("enroll")].contains(&call.action));
    }
    drop(p);
    h.close().await;
    authority.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn production_device_final_match_follows_start_reply() {
    let h = Harness::new().await;
    // The unmodified Rust PAM client validates that the final success signal
    // has a bus sequence later than the successful VerifyStart reply. The
    // production notifier, rather than a sleep in this test, provides ordering.
    assert_eq!(
        verify(&h.client, "owner", h.uid, Duration::from_secs(2)).await,
        Outcome::Match
    );
    assert!(h.state.lock().unwrap().owner().is_none());
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn enrollment_signals_inventory_and_selected_delete_preserve_foreign_ids() {
    let h = Harness::new().await;
    let p = proxy(&h.client).await;
    p.call_method("Claim", &"owner").await.unwrap();
    let mut statuses = p.receive_signal("EnrollStatus").await.unwrap();
    p.call_method("EnrollStart", &"left-index-finger")
        .await
        .unwrap();
    let mut stages = 0;
    let mut hints = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(message) = statuses.next().await {
            let (status, done): (String, bool) = message.body().deserialize().unwrap();
            if status == "enroll-stage-passed" {
                stages += 1;
                assert!(!done);
            } else if !done {
                hints.push(status.clone());
                assert_eq!(stages, 0, "hints must precede successful capture stages");
            }
            if done {
                assert_eq!(status, "enroll-completed");
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(stages, 10);
    assert_eq!(
        hints,
        [
            "enroll-place-whole-finger",
            "enroll-finger-not-centered",
            "enroll-clean-sensor",
            "enroll-retry-scan",
        ]
    );
    p.call_method("EnrollStop", &()).await.unwrap();
    let fingers: Vec<String> = p.call("ListEnrolledFingers", &"owner").await.unwrap();
    assert!(fingers.contains(&"right-thumb".to_owned()));
    assert!(fingers.contains(&"left-index-finger".to_owned()));
    p.call_method("DeleteEnrolledFinger", &"left-index-finger")
        .await
        .unwrap();
    let fingers: Vec<String> = p.call("ListEnrolledFingers", &"owner").await.unwrap();
    assert_eq!(fingers, vec!["right-thumb"]);
    p.call_method("DeleteEnrolledFingers", &"owner")
        .await
        .unwrap();
    assert_eq!(h.model.lock().unwrap().ids, vec![[91; 32]]);
    p.call_method("Release", &()).await.unwrap();
    drop(statuses);
    drop(p);
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn ownership_cross_account_and_invalid_fingers_are_denied() {
    let h = Harness::new().await;
    let other = Connection::session().await.unwrap();
    let p = proxy(&h.client).await;
    let q = proxy(&other).await;
    check_error(
        p.call_method("Claim", &"someone-else").await.unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    p.call_method("Claim", &"owner").await.unwrap();
    check_error(
        q.call_method("DeleteEnrolledFinger", &"right-thumb")
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    check_error(
        p.call_method("EnrollStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.InvalidFingername",
    );
    check_error(
        p.call_method("DeleteEnrolledFinger", &"not-a-finger")
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.InvalidFingername",
    );
    check_error(
        p.call_method("ListEnrolledFingers", &"someone-else")
            .await
            .unwrap_err(),
        "net.reactivated.Fprint.Error.PermissionDenied",
    );
    p.call_method("Release", &()).await.unwrap();
    drop(q);
    drop(p);
    other.close().await.unwrap();
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn stop_cancels_once_and_late_match_cannot_complete_new_generation() {
    let mut h = Harness::new().await;
    *h.deferred.lock().unwrap() = true;
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    let mut statuses = p.receive_signal("VerifyStatus").await.unwrap();
    p.call_method("Claim", &"owner").await.unwrap();
    p.call_method("VerifyStart", &"any").await.unwrap();
    let old = h.next_verify().await;
    let properties = Proxy::new(
        &connection,
        SERVICE,
        DEVICE_PATH,
        "org.freedesktop.DBus.Properties",
    )
    .await
    .unwrap();
    let needed: zbus::zvariant::OwnedValue = properties
        .call("Get", &(DEVICE_INTERFACE, "finger-needed"))
        .await
        .unwrap();
    assert!(bool::try_from(needed).unwrap());
    p.call_method("VerifyStop", &()).await.unwrap();
    let needed: zbus::zvariant::OwnedValue = properties
        .call("Get", &(DEVICE_INTERFACE, "finger-needed"))
        .await
        .unwrap();
    assert!(!bool::try_from(needed).unwrap());
    assert!(old.cancel.is_cancelled());
    check_error(
        p.call_method("VerifyStop", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.NoActionInProgress",
    );
    p.call_method("VerifyStart", &"right-thumb").await.unwrap();
    let current = h.next_verify().await;
    assert!(!current.cancel.is_cancelled());
    // A USB completion queued before cancellation must not finish this attempt.
    assert!(old.reply.send(Ok(Output::Verified(true))).is_err());
    current.reply.send(Ok(Output::Verified(false))).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(2), statuses.next())
        .await
        .unwrap()
        .unwrap();
    let (status, done): (String, bool) = message.body().deserialize().unwrap();
    assert_eq!((status.as_str(), done), ("verify-no-match", true));
    p.call_method("VerifyStop", &()).await.unwrap();
    p.call_method("Release", &()).await.unwrap();
    drop(statuses);
    drop(properties);
    drop(p);
    drop(connection);
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn disconnect_cancels_inflight_and_late_match_is_discarded() {
    let mut h = Harness::new().await;
    *h.deferred.lock().unwrap() = true;
    let other = Connection::session().await.unwrap();
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    p.call_method("Claim", &"owner").await.unwrap();
    p.call_method("VerifyStart", &"any").await.unwrap();
    let old = h.next_verify().await;
    drop(p);
    drop(connection);
    h.client.clone().close().await.unwrap();
    // Test-only bounded scheduling wait: the production watcher is signal-driven.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !old.cancel.is_cancelled() || h.state.lock().unwrap().owner().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let q = proxy(&other).await;
    let mut statuses = q.receive_signal("VerifyStatus").await.unwrap();
    q.call_method("Claim", &"owner").await.unwrap();
    q.call_method("VerifyStart", &"any").await.unwrap();
    let current = h.next_verify().await;
    // The disconnected request receiver has been dropped; it cannot publish
    // an old success. A later caller gets only its own current completion.
    assert!(old.reply.send(Ok(Output::Verified(true))).is_err());
    current.reply.send(Ok(Output::Verified(false))).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(2), statuses.next())
        .await
        .unwrap()
        .unwrap();
    let (status, done): (String, bool) = message.body().deserialize().unwrap();
    assert_eq!((status.as_str(), done), ("verify-no-match", true));
    q.call_method("VerifyStop", &()).await.unwrap();
    q.call_method("Release", &()).await.unwrap();
    drop(statuses);
    drop(q);
    other.close().await.unwrap();
    // The client was explicitly disconnected above; close only owned live pieces.
    h.server.close().await.unwrap();
    h.worker.abort();
    let _ = h.worker.await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn exported_fprintd_contract_has_exact_methods_properties_and_signals() {
    let h = Harness::new().await;
    let p = proxy(&h.client).await;
    let introspection = Proxy::new(
        &h.client,
        SERVICE,
        DEVICE_PATH,
        "org.freedesktop.DBus.Introspectable",
    )
    .await
    .unwrap();
    let xml: String = introspection.call("Introspect", &()).await.unwrap();
    for method in [
        "Claim",
        "Release",
        "VerifyStart",
        "VerifyStop",
        "EnrollStart",
        "EnrollStop",
        "ListEnrolledFingers",
        "DeleteEnrolledFinger",
        "DeleteEnrolledFingers",
        "DeleteEnrolledFingers2",
    ] {
        assert!(
            xml.contains(&format!("name=\"{method}\"")),
            "missing {method}"
        );
    }
    for signal in ["VerifyStatus", "VerifyFingerSelected", "EnrollStatus"] {
        assert!(
            xml.contains(&format!("name=\"{signal}\"")),
            "missing {signal}"
        );
    }
    assert_eq!(
        p.get_property::<String>("scan-type").await.unwrap(),
        "press"
    );
    assert!(
        p.get_property::<String>("name")
            .await
            .unwrap()
            .contains("Rust SDCP")
    );
    assert_eq!(
        p.get_property::<i32>("num-enroll-stages").await.unwrap(),
        10
    );
    assert!(!p.get_property::<bool>("finger-present").await.unwrap());
    assert!(!p.get_property::<bool>("finger-needed").await.unwrap());
    p.call_method("Claim", &"owner").await.unwrap();
    assert_eq!(
        p.get_property::<i32>("num-enroll-stages").await.unwrap(),
        10
    );
    p.call_method("Release", &()).await.unwrap();
    drop(introspection);
    drop(p);
    h.close().await;
}

struct FakeLogind {
    peers: Arc<Mutex<Vec<UnixStream>>>,
    sleeping: bool,
    fail_inhibit: Arc<AtomicBool>,
}
#[interface(name = "org.freedesktop.login1.Manager")]
impl FakeLogind {
    fn inhibit(
        &self,
        what: &str,
        _who: &str,
        _why: &str,
        mode: &str,
    ) -> zbus::fdo::Result<zbus::zvariant::OwnedFd> {
        assert_eq!(what, "sleep");
        assert_eq!(mode, "delay");
        if self.fail_inhibit.load(Ordering::SeqCst) {
            return Err(zbus::fdo::Error::Failed(
                "injected re-Inhibit failure".into(),
            ));
        }
        let (fd, peer) = UnixStream::pair().map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        peer.set_nonblocking(true).unwrap();
        self.peers.lock().unwrap().push(peer);
        Ok(zbus::zvariant::OwnedFd::from(std::os::fd::OwnedFd::from(
            fd,
        )))
    }
    #[zbus(property)]
    fn preparing_for_sleep(&self) -> bool {
        self.sleeping
    }
    #[zbus(signal)]
    async fn prepare_for_sleep(emitter: &SignalEmitter<'_>, sleeping: bool) -> zbus::Result<()>;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn actual_logind_watcher_cancels_and_holds_inhibitor_until_settled_then_resumes() {
    let mut h = Harness::new().await;
    *h.deferred.lock().unwrap() = true;
    *h.defer_suspend.lock().unwrap() = true;
    let peers = Arc::new(Mutex::new(Vec::new()));
    let logind = zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1",
            FakeLogind {
                peers: peers.clone(),
                sleeping: false,
                fail_inhibit: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    egis_daemon::lifecycle::watch_logind(&h.server, h.state.clone(), h.backend.clone())
        .await
        .unwrap();
    assert_eq!(peers.lock().unwrap().len(), 1);
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    let mut statuses = p.receive_signal("VerifyStatus").await.unwrap();
    p.call_method("Claim", &"owner").await.unwrap();
    p.call_method("VerifyStart", &"any").await.unwrap();
    let mut old = h.next_verify().await;
    let emitter = SignalEmitter::new(&logind, "/org/freedesktop/login1").unwrap();
    FakeLogind::prepare_for_sleep(&emitter, true).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), h.lifecycle_events.recv())
            .await
            .unwrap()
            .unwrap()
    );
    let suspend = tokio::time::timeout(Duration::from_secs(2), h.suspend_requests.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), old.reply.closed())
        .await
        .unwrap();
    assert!(old.cancel.is_cancelled());
    assert!(h.state.lock().unwrap().is_suspended());
    check_error(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    assert!(
        matches!(peers.lock().unwrap()[0].read(&mut [0; 1]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "inhibitor was released before actor settled"
    );
    suspend.reply.send(Ok(Output::Ready)).unwrap();
    // EOF proves that the actual watcher released its transferred FD only after
    // the synthetic actor returned from Suspend. No sleeps enforce this order.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let result = peers.lock().unwrap()[0].read(&mut [0; 1]);
            match result {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await
                }
                other => panic!("unexpected inhibitor socket state: {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert!(old.reply.send(Ok(Output::Verified(true))).is_err());
    FakeLogind::prepare_for_sleep(&emitter, false)
        .await
        .unwrap();
    assert!(
        !tokio::time::timeout(Duration::from_secs(2), h.lifecycle_events.recv())
            .await
            .unwrap()
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.state.lock().unwrap().is_suspended() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(peers.lock().unwrap().len(), 2);
    p.call_method("VerifyStart", &"any").await.unwrap();
    let current = h.next_verify().await;
    current.reply.send(Ok(Output::Verified(false))).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(2), statuses.next())
        .await
        .unwrap()
        .unwrap();
    let (status, done): (String, bool) = message.body().deserialize().unwrap();
    assert_eq!((status.as_str(), done), ("verify-no-match", true));
    p.call_method("VerifyStop", &()).await.unwrap();
    p.call_method("Release", &()).await.unwrap();
    drop(statuses);
    drop(p);
    drop(connection);
    drop(emitter);
    logind.close().await.unwrap();
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn logind_owner_loss_revokes_device_availability_and_pending_results() {
    let mut h = Harness::new().await;
    *h.deferred.lock().unwrap() = true;
    let logind = zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1",
            FakeLogind {
                peers: Arc::new(Mutex::new(Vec::new())),
                sleeping: false,
                fail_inhibit: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    egis_daemon::lifecycle::watch_logind(&h.server, h.state.clone(), h.backend.clone())
        .await
        .unwrap();
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    p.call_method("Claim", &"owner").await.unwrap();
    p.call_method("VerifyStart", &"any").await.unwrap();
    let mut old = h.next_verify().await;
    logind.release_name("org.freedesktop.login1").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), h.backend.failed())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), h.lifecycle_events.recv())
            .await
            .unwrap()
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(2), old.reply.closed())
        .await
        .unwrap();
    assert!(h.state.lock().unwrap().is_suspended());
    assert!(old.cancel.is_cancelled());
    assert!(old.reply.send(Ok(Output::Verified(true))).is_err());
    check_error(
        p.call_method("VerifyStart", &"any").await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    p.call_method("Release", &()).await.unwrap();
    drop(p);
    drop(connection);
    logind.close().await.unwrap();
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn starting_during_sleep_denies_claim_before_device_arming() {
    let h = Harness::new().await;
    let logind = zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1",
            FakeLogind {
                peers: Arc::new(Mutex::new(Vec::new())),
                sleeping: true,
                fail_inhibit: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    egis_daemon::lifecycle::watch_logind(&h.server, h.state.clone(), h.backend.clone())
        .await
        .unwrap();
    assert!(h.state.lock().unwrap().is_suspended());
    let p = proxy(&h.client).await;
    check_error(
        p.call_method("Claim", &"owner").await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    assert!(h.state.lock().unwrap().owner().is_none());
    drop(p);
    logind.close().await.unwrap();
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn failed_resume_inhibit_requests_service_restart_and_stays_unavailable() {
    let mut h = Harness::new().await;
    let fail_inhibit = Arc::new(AtomicBool::new(false));
    let logind = zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1",
            FakeLogind {
                peers: Arc::new(Mutex::new(Vec::new())),
                sleeping: false,
                fail_inhibit: fail_inhibit.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    egis_daemon::lifecycle::watch_logind(&h.server, h.state.clone(), h.backend.clone())
        .await
        .unwrap();
    let emitter = SignalEmitter::new(&logind, "/org/freedesktop/login1").unwrap();
    FakeLogind::prepare_for_sleep(&emitter, true).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), h.lifecycle_events.recv())
            .await
            .unwrap()
            .unwrap()
    );
    fail_inhibit.store(true, Ordering::SeqCst);
    FakeLogind::prepare_for_sleep(&emitter, false)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), h.backend.failed())
        .await
        .unwrap();
    assert!(h.state.lock().unwrap().is_suspended());
    let p = proxy(&h.client).await;
    check_error(
        p.call_method("Claim", &"owner").await.unwrap_err(),
        "net.reactivated.Fprint.Error.NotReady",
    );
    drop(p);
    drop(emitter);
    logind.close().await.unwrap();
    h.close().await;
}

// Same origin code as the root daemon, with the private authority's UID stated
// explicitly. No sensor backend or inherited desktop is involved.
#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn bound_polkit_subject_rules_and_lock_sleep_revocation() {
    use egis_daemon::origin;
    let h = Harness::new().await;
    let account = Account::new(h.uid, &h.username).unwrap();
    let fixture = OriginFixture::new(account.clone()).await;
    fixture.configuration.lock().unwrap().kind = "wayland".into();
    let text = std::fs::read_to_string(format!("/proc/{}/stat", std::process::id())).unwrap();
    let start = text
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let pid = std::process::id();
    for action in [
        "org.freedesktop.policykit.exec",
        "com.1password.1Password.unlock",
    ] {
        let binding = origin::bind_polkit(&h.client, pid, start, action, &account, h.uid)
            .await
            .unwrap();
        origin::recheck(&h.client, &binding).await.unwrap();
        assert!(
            origin::bind_polkit(&h.client, pid, start + 1, action, &account, h.uid)
                .await
                .is_err()
        );
        assert!(
            origin::bind_polkit(&h.client, 0, start, action, &account, h.uid)
                .await
                .is_err()
        );
        for route in [
            "SSH sudo",
            "remote pkexec",
            "SSH tmux attachment",
            "SSH user-service",
            "locked desktop",
            "inactive session",
        ] {
            {
                let mut c = fixture.configuration.lock().unwrap();
                match route {
                    "SSH sudo" | "remote pkexec" => c.remote = true,
                    "SSH tmux attachment" => c.other_remote = true,
                    "SSH user-service" => c.no_pid_session = true,
                    "locked desktop" => c.locked = true,
                    _ => c.active = false,
                }
            }
            assert!(
                origin::recheck(&h.client, &binding).await.is_err(),
                "{route}"
            );
            {
                let mut c = fixture.configuration.lock().unwrap();
                c.remote = false;
                c.other_remote = false;
                c.no_pid_session = false;
                c.locked = false;
                c.active = true;
            }
        }
        let cancel = egis_driver::Cancellation::new();
        let _watch = origin::watch(&h.client, &binding, cancel.clone())
            .await
            .unwrap();
        // Current state stays restored/unlocked: signal evidence of a transition
        // alone must latch cancellation and cannot be erased by a reread.
        fixture
            .connection
            .emit_signal(
                None::<&str>,
                ORIGIN_SESSION,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(
                    "org.freedesktop.login1.Session",
                    HashMap::from([("LockedHint", zbus::zvariant::Value::from(true))]),
                    Vec::<String>::new(),
                ),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), cancel.cancelled())
            .await
            .unwrap();
        assert!(cancel.is_cancelled());
    }
    let binding = origin::bind_polkit(
        &h.client,
        pid,
        start,
        "org.freedesktop.policykit.exec",
        &account,
        h.uid,
    )
    .await
    .unwrap();
    let cancel = egis_driver::Cancellation::new();
    let _watch = origin::watch(&h.client, &binding, cancel.clone())
        .await
        .unwrap();
    fixture
        .connection
        .emit_signal(
            None::<&str>,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
            &true,
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), cancel.cancelled())
        .await
        .unwrap();
    fixture.connection.close().await.unwrap();
    h.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "private dbus-run-session required"]
async fn own_finger_diagnostic_is_one_attempt_claim_scoped_and_cleared() {
    let mut h = Harness::new().await;
    let connection = h.client.clone();
    let p = proxy(&connection).await;
    let stranger = Connection::session().await.unwrap();
    let q = proxy(&stranger).await;
    check_error(
        p.call_method("TestVerifyStart", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    p.call_method("Claim", &"owner").await.unwrap();
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        ""
    );
    *h.deferred.lock().unwrap() = true;
    let mut statuses = p.receive_signal("VerifyStatus").await.unwrap();
    p.call_method("TestVerifyStart", &()).await.unwrap();
    let request = h.next_verify().await;
    assert!(
        matches!(&request.operation, Operation::Verify(account, finger)
        if account.uid == h.uid && finger == "any")
    );
    request
        .reply
        .send(Ok(Output::VerifiedFinger(Some(Finger::RightThumb))))
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(2), statuses.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-match".into(), true)
    );
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        "right-thumb"
    );
    check_error(
        q.call_method("GetLastVerifyFinger", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    check_error(
        q.call_method("TestVerifyStart", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        ""
    );
    p.call_method("TestVerifyStart", &()).await.unwrap();
    h.next_verify()
        .await
        .reply
        .send(Ok(Output::VerifiedFinger(None)))
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(2), statuses.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status.body().deserialize::<(String, bool)>().unwrap(),
        ("verify-no-match".into(), true)
    );
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        ""
    );
    p.call_method("VerifyStop", &()).await.unwrap();
    p.call_method("TestVerifyStart", &()).await.unwrap();
    let pending = h.next_verify().await;
    h.state.lock().unwrap().set_hot(true);
    let _ = pending
        .reply
        .send(Ok(Output::VerifiedFinger(Some(Finger::RightThumb))));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        p.call::<_, _, String>("GetLastVerifyFinger", &())
            .await
            .unwrap(),
        ""
    );
    p.call_method("Release", &()).await.unwrap();
    check_error(
        p.call_method("GetLastVerifyFinger", &()).await.unwrap_err(),
        "net.reactivated.Fprint.Error.ClaimDevice",
    );
    drop(statuses);
    drop(q);
    drop(p);
    stranger.close().await.unwrap();
    h.close().await;
}
