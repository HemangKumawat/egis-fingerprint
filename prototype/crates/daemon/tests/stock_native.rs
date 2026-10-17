// SPDX-License-Identifier: LGPL-2.1-or-later
//! Full production native classifier on a private bus and synthetic kernel view.
//! This deliberately does not substitute a mock for stock_origin::classify.
use egis_daemon::stock_origin;
use egis_driver::Cancellation;
use egis_store::Account;
use std::{
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{PermissionsExt, symlink},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zbus::{interface, zvariant::OwnedObjectPath};

#[path = "support/fake_wayland.rs"]
mod fake_wayland;

const MANAGER: &str = "/org/freedesktop/login1";
const SESSION: &str = "/org/freedesktop/login1/session/c1";
const REMOTE: &str = "/org/freedesktop/login1/session/r1";
const OTHER_REMOTE: &str = "/org/freedesktop/login1/session/r2";
const SEAT: &str = "/org/freedesktop/login1/seat/seat0";
const KITTY: u32 = 100010;
const SHELL: u32 = 100020;
const SUDO: u32 = 100030;
const HELPER: u32 = 100040;
const LOCK: u32 = 100050;
const TRUSTED_PEER_HOST: &str = "192.0.2.10";
const TRUSTED_PEER_WHOIS: &str = r#"{"Node":{"StableID":"nTEST1CNTRL","Name":"peer.example.invalid.","Addresses":["192.0.2.10/32"]}}"#;
fn path(value: &str) -> OwnedObjectPath {
    value.try_into().unwrap()
}

#[derive(Clone)]
struct Policy {
    preparing: bool,
    active: bool,
    remote: bool,
    locked: bool,
    seat: String,
    uid: u32,
    kind: String,
    missing: bool,
    wrong_session: bool,
    remote_inventory: bool,
    remote_host: String,
    extra_remote_inventory: bool,
    emit_unknown_transient: bool,
    inventory_delay_ms: u64,
    prebind_session: Option<&'static str>,
    inventory_calls: usize,
    replay_delay_ms: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            preparing: false,
            active: true,
            remote: false,
            locked: false,
            seat: "seat0".into(),
            uid: 0,
            kind: "wayland".into(),
            missing: false,
            wrong_session: false,
            remote_inventory: false,
            remote_host: "100.64.0.10".into(),
            extra_remote_inventory: false,
            emit_unknown_transient: false,
            inventory_delay_ms: 0,
            prebind_session: None,
            inventory_calls: 0,
            replay_delay_ms: 0,
        }
    }
}
#[derive(Clone)]
struct Shared {
    policy: Arc<Mutex<Policy>>,
    starts: Arc<AtomicUsize>,
    anchors: Arc<AtomicUsize>,
}
struct Manager(Shared);
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.login1")]
enum LoginError {
    NoSessionForPID(String),
}
#[interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    #[zbus(property)]
    fn preparing_for_sleep(&self) -> bool {
        self.0.starts.fetch_add(1, Ordering::SeqCst);
        self.0.policy.lock().unwrap().preparing
    }
    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, _pid: u32) -> Result<OwnedObjectPath, LoginError> {
        self.0.anchors.fetch_add(1, Ordering::SeqCst);
        let p = self.0.policy.lock().unwrap();
        if p.missing {
            return Err(LoginError::NoSessionForPID(
                "synthetic UWSM membership omission".into(),
            ));
        }
        Ok(path(if p.wrong_session { REMOTE } else { SESSION }))
    }
    async fn list_sessions(
        &self,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        let (p, prebind) = {
            let mut p = self.0.policy.lock().unwrap();
            p.inventory_calls += 1;
            let prebind = p.prebind_session.take();
            (p.clone(), prebind)
        };
        let delay = if prebind.is_none() && p.replay_delay_ms != 0 {
            p.replay_delay_ms
        } else {
            p.inventory_delay_ms
        };
        if delay != 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        if let Some(id) = prebind {
            let object = path(&format!("/org/freedesktop/login1/session/{id}"));
            Self::session_new(&emitter, id, &object).await.unwrap();
            if id == "gone" {
                Self::session_removed(&emitter, id, &object).await.unwrap();
            }
        }
        let p = self.0.policy.lock().unwrap().clone();
        if p.emit_unknown_transient {
            Self::session_new(&emitter, "r2", &path(OTHER_REMOTE))
                .await
                .unwrap();
            Self::session_removed(&emitter, "r2", &path(OTHER_REMOTE))
                .await
                .unwrap();
        }
        let mut sessions = vec![(
            "c1".into(),
            0,
            "fixture".into(),
            "seat0".into(),
            path(SESSION),
        )];
        if p.remote_inventory {
            sessions.push(("r1".into(), 0, "fixture".into(), "".into(), path(REMOTE)));
        }
        if p.extra_remote_inventory {
            sessions.push((
                "r2".into(),
                0,
                "fixture".into(),
                "".into(),
                path(OTHER_REMOTE),
            ));
        }
        sessions
    }
    #[zbus(signal)]
    async fn session_new(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        id: &str,
        path: &OwnedObjectPath,
    ) -> zbus::Result<()>;
    #[zbus(signal)]
    async fn session_removed(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        id: &str,
        path: &OwnedObjectPath,
    ) -> zbus::Result<()>;
}
struct Session(Shared, bool);
#[interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> String {
        self.0.policy.lock().unwrap().kind.clone()
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        self.0.policy.lock().unwrap().active
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        self.1 || self.0.policy.lock().unwrap().remote
    }
    #[zbus(property)]
    fn remote_host(&self) -> String {
        if self.1 {
            self.0.policy.lock().unwrap().remote_host.clone()
        } else {
            String::new()
        }
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.0.policy.lock().unwrap().locked
    }
    #[zbus(property)]
    fn seat(&self) -> (String, OwnedObjectPath) {
        (self.0.policy.lock().unwrap().seat.clone(), path(SEAT))
    }
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (
            self.0.policy.lock().unwrap().uid,
            path("/org/freedesktop/login1/user/_0"),
        )
    }
}
struct Seat;
#[interface(name = "org.freedesktop.login1.Seat")]
impl Seat {
    #[zbus(property)]
    fn active_session(&self) -> (String, OwnedObjectPath) {
        ("c1".into(), path(SESSION))
    }
}

struct Children(Vec<Child>);
impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn process(pid: u32, parent: u32, group: u32, session: u32, tty: i64, foreground: i32, exe: &str) {
    let root = PathBuf::from(format!("/proc/{pid}"));
    fs::create_dir_all(root.join("fd")).unwrap();
    fs::create_dir_all(root.join("fdinfo")).unwrap();
    fs::create_dir_all(root.join("ns")).unwrap();
    if !root.join("ns/mnt").exists() {
        symlink("/tmp/stock-kernel-proc/self/ns/mnt", root.join("ns/mnt")).unwrap();
    }
    fs::write(root.join("stat"),format!("{pid} (fixture) S {parent} {group} {session} {tty} {foreground} 0 0 0 0 0 0 0 0 0 0 0 0 0 {}",pid as u64+100)).unwrap();
    fs::write(root.join("status"), "Uid: 0 0 0 0\n").unwrap();
    fs::write(root.join("environ"), b"WAYLAND_DISPLAY=wayland-fixture\0").unwrap();
    let _ = fs::remove_file(root.join("exe"));
    symlink(exe, root.join("exe")).unwrap();
}
fn set_name(pid: u32, name: &str) {
    let path = format!("/proc/{pid}/stat");
    let value = fs::read_to_string(&path).unwrap();
    let (_, tail) = value.rsplit_once(") ").unwrap();
    fs::write(path, format!("{pid} ({name}) {tail}")).unwrap();
}
fn reset() {
    state("unlocked");
    fs::write(
        "/tmp/stock-quickshell-status",
        r#"{"secure":true,"sessionLocked":true}"#,
    )
    .unwrap();
}
fn state(value: &str) {
    fs::write("/tmp/stock-wayland-state.next", value).unwrap();
    fs::rename("/tmp/stock-wayland-state.next", "/tmp/stock-wayland-state").unwrap();
}

fn write_trusted_policy(enabled: bool) {
    fs::create_dir_all("/etc/egis-fingerprint").unwrap();
    fs::set_permissions("/etc/egis-fingerprint", fs::Permissions::from_mode(0o755)).unwrap();
    let origins = if enabled {
        r#"[{"tailscale_stable_id":"nTEST1CNTRL","dns_name":"peer.example.invalid."}]"#
    } else {
        "[]"
    };
    fs::write(
        "/etc/egis-fingerprint/trusted-origins.json",
        format!(r#"{{"schema":1,"origins":{origins}}}"#),
    )
    .unwrap();
    fs::set_permissions(
        "/etc/egis-fingerprint/trusted-origins.json",
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    if enabled {
        fs::create_dir_all("/run/tailscale").unwrap();
        fs::set_permissions("/run/tailscale", fs::Permissions::from_mode(0o755)).unwrap();
        let socket = Path::new("/run/tailscale/tailscaled.sock");
        if !socket.exists() {
            std::os::unix::net::UnixListener::bind(socket).unwrap();
            fs::set_permissions(socket, fs::Permissions::from_mode(0o666)).unwrap();
        }
    }
}

fn write_whois_fixture(response: &str) {
    fs::write("/tmp/stock-tailscale-whois", response).unwrap();
    fs::write("/tmp/stock-tailscale-host", TRUSTED_PEER_HOST).unwrap();
    fs::write("/tmp/stock-tailscale-exit", "0").unwrap();
}

fn bootstrap() {
    assert_ne!(
        unsafe { libc::getuid() },
        0,
        "never execute this fixture as host root"
    );
    let root = std::env::temp_dir().join(format!("egis-native-root-{}", std::process::id()));
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::create_dir_all(root.join("share")).unwrap();
    fs::create_dir_all(root.join("etc/egis-fingerprint")).unwrap();
    for name in ["passwd", "group", "nsswitch.conf"] {
        fs::copy(format!("/etc/{name}"), root.join("etc").join(name)).unwrap();
    }
    for name in ["kitty", "sudo", "bash", "sh", "cat", "dbus-daemon"] {
        fs::copy(format!("/usr/bin/{name}"), root.join("bin").join(name)).unwrap();
        fs::set_permissions(
            root.join("bin").join(name),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    fs::copy(std::env::current_exe().unwrap(), root.join("bin/Hyprland")).unwrap();
    fs::set_permissions(root.join("bin/Hyprland"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        root.join("bin/quickshell"),
        "#!/usr/bin/sh\nread -r expected_pid < /tmp/stock-quickshell-pid\n[ \"$#\" -eq 6 ] && [ \"$1\" = ipc ] && [ \"$2\" = --pid ] && [ \"$3\" = \"$expected_pid\" ] && [ \"$4\" = call ] && [ \"$5\" = lock ] && [ \"$6\" = status ] || exit 2\nexec /usr/bin/cat /tmp/stock-quickshell-status\n",
    )
    .unwrap();
    fs::set_permissions(
        root.join("bin/quickshell"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(root.join("bin/tailscale"), "#!/usr/bin/sh\n[ \"$#\" -eq 4 ] && [ \"$1\" = --socket=/run/tailscale/tailscaled.sock ] && [ \"$2\" = whois ] && [ \"$3\" = --json ] || exit 2\nread -r host < /tmp/stock-tailscale-host\n[ \"$4\" = \"$host\" ] || exit 2\nread -r status < /tmp/stock-tailscale-exit\n[ \"$status\" = 0 ] || exit 1\nexec /usr/bin/cat /tmp/stock-tailscale-whois\n").unwrap();
    fs::set_permissions(
        root.join("bin/tailscale"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let helper = root.join("helper");
    fs::copy("/usr/bin/true", &helper).unwrap();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_str()
        .unwrap();
    let executable = std::env::current_exe().unwrap();
    let executable = executable.to_str().unwrap();
    let status = Command::new("/usr/bin/bwrap")
        .args([
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--perms",
            "0755",
            "--tmpfs",
            "/",
            "--ro-bind",
            workspace,
            workspace,
            "--ro-bind",
            executable,
            executable,
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--bind",
            "/tmp",
            "/tmp",
            "--perms",
            "0755",
            "--tmpfs",
            "/run",
            "--ro-bind",
        ])
        .arg(root.join("etc"))
        .args([
            "/etc",
            "--tmpfs",
            "/etc/egis-fingerprint",
            "--dev",
            "/dev",
            "--proc",
            "/tmp/stock-kernel-proc",
            "--tmpfs",
            "/proc",
            "--ro-bind",
        ])
        .arg(&root)
        .arg("/usr")
        .args([
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind",
            "/usr/share",
            "/usr/share",
            "--ro-bind",
        ])
        .arg(&helper)
        .arg("/usr/lib/polkit-1/polkit-agent-helper-1")
        .args(["--setenv", "EGIS_STOCK_NATIVE_SANDBOX", "1"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "stock_full_native_policy",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .status()
        .unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(
        status.success(),
        "production native classifier fixture failed"
    );
}

#[test]
#[ignore = "private Wayland server child of stock_full_native_policy"]
fn stock_wayland_server() {
    assert_eq!(
        std::env::var("EGIS_STOCK_NATIVE_SANDBOX").as_deref(),
        Ok("1")
    );
    fake_wayland::serve(
        Path::new("/run/user/0/wayland-fixture"),
        Path::new("/tmp/stock-wayland-state"),
    );
}

#[test]
#[ignore = "private native Device child; only the namespace fixture invokes it"]
fn stock_native_device_child() {
    assert_eq!(
        std::env::var("EGIS_STOCK_NATIVE_SANDBOX").as_deref(),
        Ok("1")
    );
    assert!(!Path::new("/dev/bus/usb").exists());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let gate = format!("/tmp/p9-device-go-{}", std::process::id());
            tokio::time::timeout(Duration::from_secs(5), async {
                while !Path::new(&gate).exists() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            let connection = zbus::connection::Builder::address("unix:path=/tmp/stock-native-bus")
                .unwrap()
                .build()
                .await
                .unwrap();
            let device = zbus::Proxy::new(
                &connection,
                egis_daemon::SERVICE,
                egis_daemon::DEVICE_PATH,
                egis_daemon::DEVICE_INTERFACE,
            )
            .await
            .unwrap();
            device.call::<_, _, ()>("Claim", &"root").await.unwrap();
            let raw = unsafe { libc::dup(0) };
            assert!(raw >= 0);
            let socket = unsafe { OwnedFd::from_raw_fd(raw) };
            assert!(
                device
                    .call::<_, _, ()>(
                        "VerifyStartForServiceSocket",
                        &("any", "polkit-1", zbus::zvariant::Fd::from(&socket))
                    )
                    .await
                    .is_err()
            );
            assert!(
                device
                    .call::<_, _, ()>("VerifyStartForService", &("any", "polkit-1"))
                    .await
                    .is_err()
            );
            device.call::<_, _, ()>("Release", &()).await.unwrap();
            println!("POLKIT_PASSWORD_ONLY");
            connection.close().await.unwrap();
        });
}

async fn device_trust_cases(server: &zbus::Connection, shared: &Shared) -> usize {
    use egis_daemon::{
        Device,
        runtime::{Backend, Operation, Output},
    };
    // Credentials use the real namespace fdinfo; classifier PID records remain
    // explicitly synthetic. No host proc/bus/device is available.
    symlink("/tmp/stock-kernel-proc/self", "/proc/self").unwrap();
    let (backend, mut requests) = Backend::channel();
    let arms = Arc::new(AtomicUsize::new(0));
    let observed = arms.clone();
    let mutate = Arc::new(Mutex::new(None::<String>));
    let actor_mutate = mutate.clone();
    let actor = tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            let output = match request.operation {
                Operation::Verify(_, _) => {
                    observed.fetch_add(1, Ordering::SeqCst);
                    match actor_mutate.lock().unwrap().as_deref() {
                        Some("policy-change") => write_trusted_policy(false),
                        Some("resolver-loss") => {
                            fs::write("/tmp/stock-tailscale-exit", "1").unwrap()
                        }
                        _ => {}
                    }
                    Output::Verified(true)
                }
                Operation::List(_) => Output::Fingers(vec!["right-index-finger".into()]),
                Operation::Ensure | Operation::Barrier => Output::Ready,
                _ => panic!("unexpected Device trust operation"),
            };
            let _ = request.reply.send(Ok(output));
        }
    });
    server
        .object_server()
        .at(egis_daemon::DEVICE_PATH, Device::system(backend))
        .await
        .unwrap();
    let labels = [
        "trusted-peer",
        "unknown-remote",
        "mixed-remote",
        "spoofed-node",
        "empty-policy",
        "resolver-unavailable",
        "remote-anchor",
        "policy-change",
        "resolver-loss",
    ];
    for label in labels {
        reset();
        write_trusted_policy(true);
        write_whois_fixture(TRUSTED_PEER_WHOIS);
        *shared.policy.lock().unwrap() = Policy {
            remote_inventory: true,
            remote_host: TRUSTED_PEER_HOST.into(),
            ..Policy::default()
        };
        *mutate.lock().unwrap() = None;
        match label {
            "unknown-remote" => shared.policy.lock().unwrap().remote_host = "100.64.0.10".into(),
            "mixed-remote" => shared.policy.lock().unwrap().extra_remote_inventory = true,
            "spoofed-node" => {
                write_whois_fixture(&TRUSTED_PEER_WHOIS.replace("nTEST1CNTRL", "nUntrusted"))
            }
            "empty-policy" => write_trusted_policy(false),
            "resolver-unavailable" => fs::write("/tmp/stock-tailscale-exit", "1").unwrap(),
            "remote-anchor" => shared.policy.lock().unwrap().wrong_session = true,
            "policy-change" | "resolver-loss" => *mutate.lock().unwrap() = Some(label.into()),
            _ => {}
        }
        let before = arms.load(Ordering::SeqCst);
        let (left, _right) = UnixStream::pair().unwrap();
        let mut child = Command::new("/usr/bin/Hyprland")
            .args([
                "--exact",
                "stock_native_device_child",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(left)))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        process(
            pid,
            1,
            pid,
            pid,
            0,
            -1,
            "/usr/lib/polkit-1/polkit-agent-helper-1",
        );
        fs::write(format!("/tmp/p9-device-go-{pid}"), "go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Device child {label} timed out");
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let result = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert!(result.status.success(), "{label}: {stdout}");
        assert!(stdout.contains("POLKIT_PASSWORD_ONLY"), "{label}: {stdout}");
        assert_eq!(
            arms.load(Ordering::SeqCst) - before,
            0,
            "{label}: polkit must never arm"
        );
        println!("POLKIT_PASSWORD_ONLY case={label} arms=0");
    }
    server
        .object_server()
        .remove::<Device, _>(egis_daemon::DEVICE_PATH)
        .await
        .unwrap();
    actor.abort();
    labels.len()
}

#[test]
#[ignore = "only run through offline run-step; creates a nested unprivileged root namespace"]
fn stock_full_native_policy() {
    if std::env::var("EGIS_STOCK_NATIVE_SANDBOX").as_deref() != Ok("1") {
        bootstrap();
        return;
    }
    let mapping = fs::read_to_string("/tmp/stock-kernel-proc/self/uid_map").unwrap();
    assert_ne!(
        mapping.split_whitespace().nth(1).unwrap(),
        "0",
        "namespace root must map to an unprivileged host UID"
    );
    assert!(!Path::new("/dev/bus/usb").exists());
    assert!(!Path::new("/run/dbus/system_bus_socket").exists());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(full_policy());
}

async fn full_policy() {
    let mut children = Children(Vec::new());
    write_trusted_policy(false);
    write_whois_fixture(TRUSTED_PEER_WHOIS);
    fs::write(
        "/tmp/stock-quickshell-pid",
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    reset();
    fs::create_dir_all("/run/user/0").unwrap();
    let wayland = Command::new("/usr/bin/Hyprland")
        .args([
            "--exact",
            "stock_wayland_server",
            "--ignored",
            "--nocapture",
        ])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let compositor = wayland.id();
    children.0.push(wayland);
    process(
        compositor,
        1,
        compositor,
        compositor,
        0,
        -1,
        "/usr/bin/Hyprland",
    );
    for _ in 0..200 {
        if Path::new("/run/user/0/wayland-fixture").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let conf = "<busconfig><type>session</type><listen>unix:path=/tmp/stock-native-bus</listen><policy context='default'><allow send_destination='*'/><allow receive_sender='*'/><allow own='*'/></policy></busconfig>";
    fs::write("/tmp/stock-native-bus.conf", conf).unwrap();
    children.0.push(
        Command::new("/usr/bin/dbus-daemon")
            .args(["--nofork", "--config-file=/tmp/stock-native-bus.conf"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        if Path::new("/tmp/stock-native-bus").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let shared = Shared {
        policy: Arc::new(Mutex::new(Policy::default())),
        starts: Arc::new(AtomicUsize::new(0)),
        anchors: Arc::new(AtomicUsize::new(0)),
    };
    let server = zbus::connection::Builder::address("unix:path=/tmp/stock-native-bus")
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .name(egis_daemon::SERVICE)
        .unwrap()
        .serve_at(MANAGER, Manager(shared.clone()))
        .unwrap()
        .serve_at(SESSION, Session(shared.clone(), false))
        .unwrap()
        .serve_at(REMOTE, Session(shared.clone(), true))
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1/session/local2",
            Session(shared.clone(), false),
        )
        .unwrap()
        .serve_at(
            "/org/freedesktop/login1/session/foreign2",
            Session(
                Shared {
                    policy: Arc::new(Mutex::new(Policy {
                        uid: 1,
                        ..Policy::default()
                    })),
                    starts: shared.starts.clone(),
                    anchors: shared.anchors.clone(),
                },
                true,
            ),
        )
        .unwrap()
        .serve_at(
            OTHER_REMOTE,
            Session(
                Shared {
                    policy: Arc::new(Mutex::new(Policy::default())),
                    starts: shared.starts.clone(),
                    anchors: shared.anchors.clone(),
                },
                true,
            ),
        )
        .unwrap()
        .serve_at(SEAT, Seat)
        .unwrap()
        .build()
        .await
        .unwrap();
    let client = zbus::connection::Builder::address("unix:path=/tmp/stock-native-bus")
        .unwrap()
        .build()
        .await
        .unwrap();
    let account = Account::new(0, "fixture").unwrap();
    let master = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
        .unwrap();
    let mut index: libc::c_uint = 0;
    let unlock: libc::c_int = 0;
    assert_eq!(
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut index) },
        0
    );
    assert_eq!(
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) },
        0
    );
    let tty = ((136 << 8) | (index & 0xff) | ((index & !0xff) << 12)) as i64;
    process(KITTY, 1, KITTY, KITTY, 0, -1, "/usr/bin/kitty");
    process(
        SHELL,
        KITTY,
        SHELL,
        SHELL,
        tty,
        SUDO as i32,
        "/usr/bin/bash",
    );
    process(SUDO, SHELL, SUDO, SHELL, tty, SUDO as i32, "/usr/bin/sudo");
    process(
        HELPER,
        1,
        HELPER,
        HELPER,
        0,
        -1,
        "/usr/lib/polkit-1/polkit-agent-helper-1",
    );
    process(
        LOCK,
        std::process::id(),
        LOCK,
        LOCK,
        0,
        -1,
        "/usr/bin/quickshell",
    );
    process(
        std::process::id(),
        1,
        std::process::id(),
        std::process::id(),
        0,
        -1,
        "/usr/bin/quickshell",
    );
    symlink("/dev/pts/ptmx", format!("/proc/{KITTY}/fd/5")).unwrap();
    fs::write(
        format!("/proc/{KITTY}/fdinfo/5"),
        format!("tty-index: {index}\n"),
    )
    .unwrap();
    for pid in [SUDO, SHELL] {
        symlink(format!("/dev/pts/{index}"), format!("/proc/{pid}/fd/2")).unwrap();
    }
    let classify = |service: &'static str, fd: Option<OwnedFd>, cancel: Cancellation| {
        let pid = match service {
            "polkit-1" => HELPER,
            "omarchy-lock-fingerprint" => LOCK,
            _ => SUDO,
        };
        stock_origin::classify(&client, pid, 0, &account, service, fd, cancel, 0)
    };
    let mut cases = 0;
    for service in ["sudo", "sudo-i", "enroll"] {
        reset();
        let before_calls = shared.starts.load(Ordering::SeqCst);
        let before_anchors = shared.anchors.load(Ordering::SeqCst);
        let binding = classify(service, None, Cancellation::new()).await.unwrap();
        assert_eq!(
            shared.starts.load(Ordering::SeqCst) - before_calls,
            1,
            "one production classification per request"
        );
        let anchor_calls = shared.anchors.load(Ordering::SeqCst) - before_anchors;
        assert_eq!(anchor_calls, 1);
        binding.final_check().await.unwrap();
        assert_eq!(
            shared.starts.load(Ordering::SeqCst) - before_calls,
            1,
            "final fence must not reclassify"
        );
        assert_eq!(
            shared.anchors.load(Ordering::SeqCst) - before_anchors,
            anchor_calls,
            "final fence must not repeat session classification"
        );
        drop(binding);
        cases += 1;
    }
    reset();
    // Explicit UWSM absence is accepted only after the same kernel and seat proof.
    shared.policy.lock().unwrap().missing = true;
    for service in ["sudo", "sudo-i", "enroll"] {
        reset();
        classify(service, None, Cancellation::new()).await.unwrap();
        cases += 1;
    }
    shared.policy.lock().unwrap().missing = false;
    reset();
    for label in [
        "preparing",
        "inactive",
        "remote",
        "locked-hint",
        "wrong-seat",
        "wrong-user",
        "wrong-type",
        "wrong-session",
    ] {
        let mut p = Policy::default();
        match label {
            "preparing" => p.preparing = true,
            "inactive" => p.active = false,
            "remote" => p.remote = true,
            "locked-hint" => p.locked = true,
            "wrong-seat" => p.seat = "seat1".into(),
            "wrong-user" => p.uid = 1,
            "wrong-type" => p.kind = "unspecified".into(),
            "wrong-session" => p.wrong_session = true,
            _ => unreachable!(),
        };
        *shared.policy.lock().unwrap() = p;
        assert!(
            classify("sudo", None, Cancellation::new()).await.is_err(),
            "{label}"
        );
        cases += 1;
    }
    *shared.policy.lock().unwrap() = Policy::default();
    for remote in [
        "ssh",
        "sshd",
        "sshd-session",
        "sshd-auth",
        "dropbear",
        "screen",
    ] {
        set_name(SHELL, remote);
        assert!(
            classify("sudo", None, Cancellation::new()).await.is_err(),
            "remote {remote}"
        );
        set_name(SHELL, "fixture");
        cases += 1;
    }
    for service in ["sshd", "login", "egis-offline"] {
        assert!(classify(service, None, Cancellation::new()).await.is_err());
        cases += 1;
    }
    assert!(
        classify("polkit-1", None, Cancellation::new())
            .await
            .is_err()
    );
    cases += 1;
    shared.policy.lock().unwrap().remote_inventory = true;
    let (left, _right) = UnixStream::pair().unwrap();
    assert!(
        classify("polkit-1", Some(left.into()), Cancellation::new())
            .await
            .is_err()
    );
    cases += 1;
    // An unrelated remote session does not poison the local sudo ancestry path.
    classify("sudo", None, Cancellation::new()).await.unwrap();
    cases += 1;
    // Root-authorized standing trusted peer presence permits a LOCAL native agent.
    // It supplies no original-action identity to native PAM.
    write_trusted_policy(true);
    shared.policy.lock().unwrap().remote_host = TRUSTED_PEER_HOST.into();
    let binding = classify("enroll", None, Cancellation::new()).await.unwrap();
    binding.final_check().await.unwrap();
    drop(binding);
    cases += 1;
    for label in [
        "unknown-host",
        "mixed",
        "spoofed-id",
        "spoofed-name",
        "spoofed-address",
        "bad-json",
        "resolver-failed",
        "empty-policy",
        "remote-hostname",
    ] {
        write_trusted_policy(true);
        write_whois_fixture(TRUSTED_PEER_WHOIS);
        {
            let mut p = shared.policy.lock().unwrap();
            p.remote_host = TRUSTED_PEER_HOST.into();
            p.extra_remote_inventory = false;
            match label {
                "unknown-host" => p.remote_host = "100.64.0.10".into(),
                "mixed" => p.extra_remote_inventory = true,
                "remote-hostname" => p.remote_host = "peer.example.invalid.".into(),
                _ => {}
            }
        }
        match label {
            "spoofed-id" => {
                write_whois_fixture(&TRUSTED_PEER_WHOIS.replace("nTEST1CNTRL", "nUntrusted"))
            }
            "spoofed-name" => write_whois_fixture(
                &TRUSTED_PEER_WHOIS.replace("peer.example.invalid.", "evil.example.invalid."),
            ),
            "spoofed-address" => {
                write_whois_fixture(&TRUSTED_PEER_WHOIS.replace("192.0.2.10/32", "100.64.0.10/32"))
            }
            "bad-json" => write_whois_fixture("{"),
            "resolver-failed" => fs::write("/tmp/stock-tailscale-exit", "1").unwrap(),
            "empty-policy" => write_trusted_policy(false),
            _ => {}
        }
        assert!(
            classify("enroll", None, Cancellation::new()).await.is_err(),
            "{label}"
        );
        cases += 1;
    }
    write_trusted_policy(true);
    write_whois_fixture(TRUSTED_PEER_WHOIS);
    shared.policy.lock().unwrap().remote_host = TRUSTED_PEER_HOST.into();
    for label in [
        "policy-changed",
        "node-changed",
        "resolver-disappeared",
        "daemon-socket-disappeared",
    ] {
        write_trusted_policy(true);
        write_whois_fixture(TRUSTED_PEER_WHOIS);
        let binding = classify("enroll", None, Cancellation::new()).await.unwrap();
        match label {
            "policy-changed" => write_trusted_policy(false),
            "node-changed" => {
                write_whois_fixture(&TRUSTED_PEER_WHOIS.replace("nTEST1CNTRL", "nUntrusted"))
            }
            "resolver-disappeared" => fs::write("/tmp/stock-tailscale-exit", "1").unwrap(),
            "daemon-socket-disappeared" => {
                fs::remove_file("/run/tailscale/tailscaled.sock").unwrap()
            }
            _ => unreachable!(),
        }
        assert!(binding.final_check().await.is_err(), "late {label}");
        cases += 1;
    }
    write_trusted_policy(true);
    write_whois_fixture(TRUSTED_PEER_WHOIS);
    // An accepted local dialog survives harmless trusted peer state and its removal.
    let cancel = Cancellation::new();
    let binding = classify("enroll", None, cancel.clone()).await.unwrap();
    server
        .emit_signal(
            None::<&str>,
            REMOTE,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(
                "org.freedesktop.login1.Session",
                std::collections::HashMap::from([(
                    "Active",
                    zbus::zvariant::OwnedValue::from(false),
                )]),
                Vec::<String>::new(),
            ),
        )
        .await
        .unwrap();
    binding.checkpoint().await.unwrap();
    assert!(!cancel.is_cancelled());
    shared.policy.lock().unwrap().remote_inventory = false;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "SessionRemoved",
            &("r1", path(REMOTE)),
        )
        .await
        .unwrap();
    binding.final_check().await.unwrap();
    assert!(!cancel.is_cancelled());
    drop(binding);
    cases += 1;
    shared.policy.lock().unwrap().remote_inventory = true;
    for key in ["Remote", "RemoteHost", "User"] {
        let cancel = Cancellation::new();
        let binding = classify("enroll", None, cancel.clone()).await.unwrap();
        server
            .emit_signal(
                None::<&str>,
                REMOTE,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(
                    "org.freedesktop.login1.Session",
                    std::collections::HashMap::from([(
                        key,
                        zbus::zvariant::OwnedValue::from(false),
                    )]),
                    Vec::<String>::new(),
                ),
            )
            .await
            .unwrap();
        assert!(
            binding.checkpoint().await.is_err(),
            "trusted identity {key}"
        );
        assert!(cancel.is_cancelled());
        cases += 1;
    }
    // Authenticated, bounded revalidation admits a new trusted trusted peer session
    // while retaining exact-object checks for transient unknown additions.
    shared.policy.lock().unwrap().remote_inventory = false;
    let cancel = Cancellation::new();
    let binding = classify("enroll", None, cancel.clone()).await.unwrap();
    shared.policy.lock().unwrap().remote_inventory = true;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "SessionNew",
            &("r1", path(REMOTE)),
        )
        .await
        .unwrap();
    binding.final_check().await.unwrap();
    assert!(!cancel.is_cancelled());
    drop(binding);
    cases += 1;
    // Preserve an already proved trusted peer path until a removal queued during an
    // unrelated local addition's inventory scan has been consumed.
    let cancel = Cancellation::new();
    let binding = classify("enroll", None, cancel.clone()).await.unwrap();
    shared.policy.lock().unwrap().inventory_delay_ms = 100;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "SessionNew",
            &("local2", path("/org/freedesktop/login1/session/local2")),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    shared.policy.lock().unwrap().remote_inventory = false;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "SessionRemoved",
            &("r1", path(REMOTE)),
        )
        .await
        .unwrap();
    binding.checkpoint().await.unwrap();
    assert!(!cancel.is_cancelled());
    shared.policy.lock().unwrap().inventory_delay_ms = 0;
    binding.final_check().await.unwrap();
    drop(binding);
    cases += 1;
    shared.policy.lock().unwrap().remote_inventory = true;
    let cancel = Cancellation::new();
    let binding = classify("enroll", None, cancel.clone()).await.unwrap();
    let gone = path("/org/freedesktop/login1/session/gone");
    for member in ["SessionNew", "SessionRemoved"] {
        server
            .emit_signal(
                None::<&str>,
                MANAGER,
                "org.freedesktop.login1.Manager",
                member,
                &("gone", gone.clone()),
            )
            .await
            .unwrap();
    }
    assert!(binding.checkpoint().await.is_err());
    assert!(cancel.is_cancelled());
    drop(binding);
    cases += 1;
    // Independently authenticated local/other-account sessions are irrelevant
    // to this route's same-account remote inventory, through their lifecycle.
    for id in ["local2", "foreign2"] {
        let cancel = Cancellation::new();
        let binding = classify("enroll", None, cancel.clone()).await.unwrap();
        let object = path(&format!("/org/freedesktop/login1/session/{id}"));
        for member in ["SessionNew", "SessionRemoved"] {
            server
                .emit_signal(
                    None::<&str>,
                    MANAGER,
                    "org.freedesktop.login1.Manager",
                    member,
                    &(id, object.clone()),
                )
                .await
                .unwrap();
            binding.checkpoint().await.unwrap();
            assert!(!cancel.is_cancelled(), "{id} {member}");
        }
        binding.final_check().await.unwrap();
        drop(binding);
        cases += 1;
    }
    // Subscription begins before classification; an unknown session cannot
    // appear and disappear during the inventory call without revoking it.
    shared.policy.lock().unwrap().emit_unknown_transient = true;
    assert!(classify("enroll", None, Cancellation::new()).await.is_err());
    cases += 1;
    shared.policy.lock().unwrap().emit_unknown_transient = false;
    // SessionNew signals emitted by the initial inventory RPC are buffered
    // before binding. Replay must authenticate each exact object before ack;
    // harmless additions retain enrollment fingerprint.
    for service in ["enroll"] {
        for id in ["local2", "foreign2", "r1", "r2", "gone"] {
            *shared.policy.lock().unwrap() = Policy {
                remote_inventory: true,
                remote_host: TRUSTED_PEER_HOST.into(),
                prebind_session: Some(id),
                ..Policy::default()
            };
            let cancel = Cancellation::new();
            let result = classify(service, None, cancel.clone()).await;
            if matches!(id, "r2" | "gone") {
                assert!(result.is_err(), "prebind {service} {id}");
                assert!(cancel.is_cancelled());
            } else {
                let binding = result
                    .unwrap_or_else(|error| panic!("safe prebind {service} {id} refused: {error}"));
                assert!(shared.policy.lock().unwrap().inventory_calls >= 2);
                binding.final_check().await.unwrap();
                assert!(!cancel.is_cancelled(), "prebind {service} {id}");
            }
            println!("PHASE10_PREBIND service={service} addition={id} pass=true");
            cases += 1;
        }
        // Hold the replay's inventory RPC, then inject global revocation or
        // an unknown transient. Binding must not acknowledge while it waits.
        for event in ["sleep", "owner", "cancel", "queued-gone", "safe-removal"] {
            *shared.policy.lock().unwrap() = Policy {
                remote_inventory: true,
                remote_host: TRUSTED_PEER_HOST.into(),
                prebind_session: Some("local2"),
                replay_delay_ms: if matches!(event, "queued-gone" | "safe-removal") {
                    60
                } else {
                    1_000
                },
                ..Policy::default()
            };
            let cancel = Cancellation::new();
            let classification = classify(service, None, cancel.clone());
            tokio::pin!(classification);
            tokio::select! {
                biased;
                result = &mut classification => panic!(
                    "prebind {service} {event} completed before replay query: {}",
                    if result.is_ok() { "accepted" } else { "refused" }
                ),
                ready = tokio::time::timeout(Duration::from_millis(150), async {
                    while shared.policy.lock().unwrap().inventory_calls < 2 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }) => ready.expect("replay must query before binding acknowledgement"),
            }
            let began = Instant::now();
            match event {
                "sleep" => server
                    .emit_signal(
                        None::<&str>,
                        MANAGER,
                        "org.freedesktop.login1.Manager",
                        "PrepareForSleep",
                        &true,
                    )
                    .await
                    .unwrap(),
                "owner" => {
                    server.release_name("org.freedesktop.login1").await.unwrap();
                }
                "cancel" => cancel.cancel(),
                "queued-gone" => {
                    for member in ["SessionNew", "SessionRemoved"] {
                        server
                            .emit_signal(
                                None::<&str>,
                                MANAGER,
                                "org.freedesktop.login1.Manager",
                                member,
                                &("gone", path("/org/freedesktop/login1/session/gone")),
                            )
                            .await
                            .unwrap();
                    }
                }
                "safe-removal" => {
                    shared.policy.lock().unwrap().remote_inventory = false;
                    server
                        .emit_signal(
                            None::<&str>,
                            MANAGER,
                            "org.freedesktop.login1.Manager",
                            "SessionRemoved",
                            &("r1", path(REMOTE)),
                        )
                        .await
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let result = tokio::time::timeout(Duration::from_millis(150), classification)
                .await
                .expect("prebind revocation/drain must finish before inventory deadline");
            assert!(began.elapsed() < Duration::from_millis(150));
            shared.policy.lock().unwrap().replay_delay_ms = 0;
            if event == "safe-removal" {
                let binding = result.unwrap();
                binding.final_check().await.unwrap();
                assert!(!cancel.is_cancelled());
            } else {
                assert!(result.is_err(), "prebind {service} {event}");
                assert!(cancel.is_cancelled());
            }
            if event == "owner" {
                server.request_name("org.freedesktop.login1").await.unwrap();
            }
            println!("PHASE10_PREBIND service={service} replay_event={event} pass=true");
            cases += 1;
        }
    }
    *shared.policy.lock().unwrap() = Policy {
        remote_inventory: true,
        remote_host: TRUSTED_PEER_HOST.into(),
        ..Policy::default()
    };
    // The entire authenticated inventory operation is bounded, including
    // logind RPCs. A stuck manager fails closed at initial and final checks.
    shared.policy.lock().unwrap().inventory_delay_ms = 1_000;
    let began = Instant::now();
    assert!(classify("enroll", None, Cancellation::new()).await.is_err());
    assert!(began.elapsed() < Duration::from_millis(600));
    cases += 1;
    shared.policy.lock().unwrap().inventory_delay_ms = 0;
    let binding = classify("enroll", None, Cancellation::new()).await.unwrap();
    shared.policy.lock().unwrap().inventory_delay_ms = 1_000;
    let began = Instant::now();
    assert!(binding.final_check().await.is_err());
    assert!(began.elapsed() < Duration::from_millis(600));
    drop(binding);
    cases += 1;
    shared.policy.lock().unwrap().inventory_delay_ms = 0;
    // A new-session query must not delay global sleep cancellation.
    let cancel = Cancellation::new();
    let binding = classify("enroll", None, cancel.clone()).await.unwrap();
    shared.policy.lock().unwrap().inventory_delay_ms = 1_000;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "SessionNew",
            &("r1", path(REMOTE)),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    server
        .emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
            &true,
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(150), cancel.cancelled())
        .await
        .expect("sleep must cancel before the inventory deadline");
    assert!(binding.checkpoint().await.is_err());
    drop(binding);
    shared.policy.lock().unwrap().inventory_delay_ms = 0;
    cases += 1;
    // Trust is a presence exception, never permission for a remote request.
    shared.policy.lock().unwrap().wrong_session = true;
    for service in ["sudo", "enroll"] {
        assert!(
            classify(service, None, Cancellation::new()).await.is_err(),
            "trusted peer-origin {service}"
        );
        cases += 1;
    }
    shared.policy.lock().unwrap().wrong_session = false;
    write_trusted_policy(false);
    shared.policy.lock().unwrap().remote_inventory = false;
    state("locked");
    assert!(classify("sudo", None, Cancellation::new()).await.is_err());
    cases += 1;
    // The production secure-lock command intentionally clears supplemental
    // groups before dropping privileges. Unprivileged user namespaces deny
    // setgroups(), so this branch cannot produce a positive full lock result.
    // Preserve that guard and report the exact limit rather than replacing it.
    let error = match classify("omarchy-lock-fingerprint", None, Cancellation::new()).await {
        Ok(_) => panic!("namespace unexpectedly allowed the secure-lock helper"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("lock query cannot assume target account"),
        "{error}"
    );
    println!(
        "PHASE7_FULL_NATIVE_LIMIT service=omarchy-lock-fingerprint positive=UNTESTED reason=namespace_setgroups_denied no_production_override=true"
    );
    reset();
    assert!(
        classify("omarchy-lock-fingerprint", None, Cancellation::new())
            .await
            .is_err()
    );
    cases += 1;
    // The real Wayland monitor revokes a terminal request when secure lock starts.
    let cancel = Cancellation::new();
    let binding = classify("sudo", None, cancel.clone()).await.unwrap();
    state("locked");
    tokio::time::timeout(Duration::from_secs(1), cancel.cancelled())
        .await
        .unwrap();
    assert!(binding.final_check().await.is_err());
    drop(binding);
    cases += 1;
    reset();
    // Pinned PID start time blocks a late result without a second classification.
    let binding = classify("sudo", None, Cancellation::new()).await.unwrap();
    let stat = format!("/proc/{SUDO}/stat");
    let value = fs::read_to_string(&stat).unwrap();
    fs::write(
        &stat,
        value.replacen(&(SUDO + 100).to_string(), "999999999", 1),
    )
    .unwrap();
    assert!(binding.final_check().await.is_err());
    drop(binding);
    cases += 1;
    cases += device_trust_cases(&server, &shared).await;
    println!(
        "PHASE7_FULL_NATIVE cases={cases} production_classifier=true synthetic_proc=true private_logind=true kernel_wayland_peer=true host_bus=false sensor=false"
    );
    client.close().await.unwrap();
    server.close().await.unwrap();
    drop(children);
}
