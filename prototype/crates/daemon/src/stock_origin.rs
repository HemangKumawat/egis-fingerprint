// SPDX-License-Identifier: LGPL-2.1-or-later
//! Stock consumer policy. One classification, followed by identity/event fences.
//! Protocol/API reference: Joshua Grisham and the fprintd authors.
use crate::{stock_watch::StockWatch, terminal, trusted_origins::Inventory};
use egis_driver::Cancellation;
use egis_store::Account;
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};
use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const MANAGER: &str = "/org/freedesktop/login1";
const SESSION: &str = "org.freedesktop.login1.Session";
type Properties = HashMap<String, OwnedValue>;

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("local PAM request refused: {reason}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    pid: u32,
    parent: u32,
    start: u64,
    uid: u32,
    name: String,
}
fn process(pid: u32) -> zbus::Result<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| refused("request process unavailable"))?;
    parse_process(
        pid,
        &stat,
        std::fs::metadata(format!("/proc/{pid}"))
            .map_err(|_| refused("request credentials unavailable"))?
            .uid(),
    )
}
fn parse_process(pid: u32, stat: &str, uid: u32) -> zbus::Result<Process> {
    if stat.len() > 16384 {
        return Err(refused("oversized process identity"));
    }
    let (prefix, tail) = stat
        .rsplit_once(") ")
        .ok_or_else(|| refused("invalid process identity"))?;
    let (number, name) = prefix
        .split_once(" (")
        .ok_or_else(|| refused("invalid process name"))?;
    let fields: Vec<_> = tail.split_whitespace().collect();
    if number.parse::<u32>().ok() != Some(pid) || matches!(fields.first(), Some(&"Z" | &"X" | &"x"))
    {
        return Err(refused("process exited or identity changed"));
    }
    Ok(Process {
        pid,
        parent: fields
            .get(1)
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| refused("invalid parent"))?,
        start: fields
            .get(19)
            .and_then(|v| v.parse().ok())
            .filter(|v| *v > 0)
            .ok_or_else(|| refused("invalid start time"))?,
        uid,
        name: name.into(),
    })
}
fn remote_name(name: &str) -> bool {
    matches!(
        name,
        "ssh" | "sshd" | "sshd-session" | "sshd-auth" | "dropbear" | "tailscaled" | "screen"
    )
}
fn lineage(pid: u32, uid: u32) -> zbus::Result<Vec<Process>> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    let mut current = pid;
    while current != 1 {
        if current <= 1 || !seen.insert(current) || values.len() >= 64 {
            return Err(refused("unclassified process ancestry"));
        }
        let value = process(current)?;
        let exe = std::fs::read_link(format!("/proc/{current}/exe"))
            .map_err(|_| refused("process image unavailable"))?;
        if remote_name(&value.name)
            || exe
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(remote_name)
            || ![0, uid].contains(&value.uid)
        {
            return Err(refused("remote or foreign process ancestry"));
        }
        current = value.parent;
        values.push(value);
    }
    Ok(values)
}

async fn proxy<'a>(
    connection: &'a Connection,
    owner: &'a str,
    path: &'a str,
    interface: &'a str,
) -> zbus::Result<zbus::Proxy<'a>> {
    zbus::proxy::Builder::new(connection)
        .destination(owner)?
        .path(path)?
        .interface(interface)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
}
async fn properties(
    connection: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
) -> zbus::Result<Properties> {
    proxy(connection, owner, path, "org.freedesktop.DBus.Properties")
        .await?
        .call("GetAll", &interface)
        .await
}
fn boolean(values: &Properties, key: &str) -> zbus::Result<bool> {
    values
        .get(key)
        .and_then(|v| bool::try_from(v).ok())
        .ok_or_else(|| refused("missing boolean session property"))
}
fn local_session(values: &Properties, uid: u32, locked: bool) -> zbus::Result<()> {
    let user = values
        .get("User")
        .and_then(|v| <(u32, OwnedObjectPath)>::try_from(v.try_clone().ok()?).ok());
    let seat = values
        .get("Seat")
        .and_then(|v| <(String, OwnedObjectPath)>::try_from(v.try_clone().ok()?).ok());
    let kind = values.get("Type").and_then(|v| <&str>::try_from(v).ok());
    if !boolean(values, "Active")?
        || boolean(values, "Remote")?
        || user.as_ref().map(|v| v.0) != Some(uid)
        || seat.as_ref().map(|v| v.0.as_str()) != Some("seat0")
        || !matches!(kind, Some("wayland" | "x11" | "tty"))
        || (!locked && boolean(values, "LockedHint")?)
    {
        return Err(refused("session is not the active local target session"));
    }
    Ok(())
}

pub struct Binding {
    processes: Vec<Process>,
    terminal: Option<terminal::LocalTerminal>,
    pub watch: StockWatch,
    pub lock_watch: crate::lock_watch::LockWatch,
    inventory: Option<Inventory>,
}
impl Binding {
    pub async fn checkpoint(&self) -> zbus::Result<()> {
        self.watch.checkpoint().await?;
        self.lock_watch.checkpoint().await
    }
    /// Cheap pinned kernel identities, not another classification. The tmux
    /// membership snapshot is compared once at result delivery.
    pub async fn final_check(&self) -> zbus::Result<()> {
        for old in &self.processes {
            let now = process(old.pid)?;
            if now.start != old.start || now.uid != old.uid {
                return Err(refused("original process identity changed"));
            }
        }
        if let Some(terminal) = &self.terminal {
            terminal::check_identity(terminal)?;
        }
        if let Some(inventory) = &self.inventory {
            inventory.revalidate().await?;
        }
        self.checkpoint().await
    }
}

/// Called exactly once for the native PAM service, after subscribing to logind.
#[allow(clippy::too_many_arguments)]
pub async fn classify(
    connection: &Connection,
    pid: u32,
    caller_uid: u32,
    account: &Account,
    service: &str,
    socket: Option<OwnedFd>,
    cancel: Cancellation,
    expected_logind_uid: u32,
) -> zbus::Result<Binding> {
    if !matches!(
        service,
        "sudo" | "sudo-i" | "omarchy-lock-fingerprint" | "enroll"
    ) {
        return Err(refused("unreviewed PAM service"));
    }
    let watch = StockWatch::start(connection, expected_logind_uid, cancel.clone()).await?;
    let owner = watch.owner.as_str();
    let manager = proxy(connection, owner, MANAGER, "org.freedesktop.login1.Manager").await?;
    if manager.get_property::<bool>("PreparingForSleep").await? {
        return Err(refused("system preparing for sleep"));
    }
    let is_lock = service == "omarchy-lock-fingerprint";
    let is_enroll = service == "enroll";
    let mut terminal = None;
    let mut lock_client = None;
    let processes = lineage(pid, account.uid)?;
    let anchors: Vec<u32>;
    if is_lock {
        if caller_uid != account.uid {
            return Err(refused("lock PAM must run in target session"));
        }
        terminal::trusted_process(pid, account.uid, Path::new("/usr/bin/quickshell"))?;
        let mut client = pid;
        for value in &processes {
            if terminal::trusted_process(value.pid, account.uid, Path::new("/usr/bin/quickshell"))
                .is_ok()
            {
                client = value.pid;
            } else {
                break;
            }
        }
        anchors = vec![client];
        lock_client = Some((client, account.uid));
    } else if is_enroll {
        if ![0, account.uid].contains(&caller_uid) || socket.is_some() {
            return Err(refused("enrollment caller credentials differ"));
        }
        anchors = vec![pid];
    } else {
        if caller_uid != 0 || socket.is_some() {
            return Err(refused("sudo requires root PAM"));
        }
        crate::origin::trusted_executable(pid, "/usr/bin/sudo")?;
        let value = terminal::classify(pid, account.uid)?;
        anchors = value.anchors.iter().map(|v| v.pid).collect();
        terminal = Some(value);
    }
    if anchors.is_empty() {
        return Err(refused("no local session anchor"));
    }
    let seat = proxy(
        connection,
        owner,
        "/org/freedesktop/login1/seat/seat0",
        "org.freedesktop.login1.Seat",
    )
    .await?;
    let (_, active): (String, OwnedObjectPath) = seat.get_property("ActiveSession").await?;
    if active.as_str() == "/" {
        return Err(refused("no active seat0 session"));
    }
    let values = properties(connection, owner, active.as_str(), SESSION).await?;
    local_session(&values, account.uid, is_lock)?;
    for anchor in &anchors {
        match manager
            .call::<_, _, OwnedObjectPath>("GetSessionByPID", anchor)
            .await
        {
            Ok(session) if session != active => {
                return Err(refused("request belongs to another session"));
            }
            Ok(_) => {}
            // Explicit UWSM case: kernel-bound kitty/Quickshell is local and
            // seat0's active session is the same account. No User.Display lookup.
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.login1.NoSessionForPID" => {}
            Err(error) => return Err(error),
        }
    }
    // Trusted presence never substitutes for the enrollment requester.
    let inventory = if is_enroll {
        let (inventory, mut trusted) = Inventory::start(connection, owner, account.uid).await?;
        trusted.retain(|path| path != active.as_str());
        watch
            .bind_inventory_scope(
                active.as_str(),
                "/org/freedesktop/login1/seat/seat0",
                inventory.clone(),
                trusted,
            )
            .await?;
        Some(inventory)
    } else {
        watch
            .bind_scope(active.as_str(), "/org/freedesktop/login1/seat/seat0", false)
            .await?;
        None
    };
    let lock_watch = crate::lock_watch::LockWatch::start(
        account.uid,
        terminal
            .as_ref()
            .map(|v| v.desktop_pid)
            .unwrap_or(anchors[0]),
        cancel,
    )
    .await?;
    if lock_watch.locked != is_lock {
        return Err(refused(
            "compositor lock state differs from requested scope",
        ));
    }
    if is_lock {
        let (client, uid) = lock_client.unwrap();
        secure_lock(client, uid)?;
    }
    let binding = Binding {
        processes,
        terminal,
        watch,
        lock_watch,
        inventory,
    };
    binding.checkpoint().await?;
    Ok(binding)
}

fn secure_lock(pid: u32, uid: u32) -> zbus::Result<()> {
    lock_status(&mut lock_command(
        Path::new("/usr/bin/quickshell"),
        pid,
        uid,
    )?)
}

fn lock_command(program: &Path, pid: u32, uid: u32) -> zbus::Result<std::process::Command> {
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command
        .args(["ipc", "--pid", &pid.to_string(), "call", "lock", "status"])
        .env_clear()
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env("LC_ALL", "C")
        .env("QT_QPA_PLATFORM", "offscreen")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::query_child::credentials(&mut command, uid)
        .map_err(|_| refused("lock query cannot assume target account"))?;
    Ok(command)
}

fn lock_status(command: &mut std::process::Command) -> zbus::Result<()> {
    use std::time::{Duration, Instant};
    let mut child = command
        .spawn()
        .map_err(|_| refused("native lock status unavailable"))?;
    let result = (|| {
        let mut pipe = child
            .stdout
            .take()
            .ok_or_else(|| refused("lock status pipe unavailable"))?;
        if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(refused("lock status pipe unavailable"));
        }
        let deadline = Instant::now() + crate::query_child::STATUS_TIMEOUT;
        let mut bytes = Vec::new();
        let mut eof = false;
        let mut exited = None;
        loop {
            let mut buf = [0; 2048];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        bytes.extend_from_slice(&buf[..n]);
                        if bytes.len() > 16384 {
                            return Err(refused("lock status exceeds bound"));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(refused("lock status read failed")),
                }
            }
            if exited.is_none() {
                exited = child
                    .try_wait()
                    .map_err(|_| refused("lock status process unavailable"))?;
            }
            if let Some(status) = exited.filter(|_| eof) {
                if !status.success() {
                    return Err(refused("lock status refused"));
                }
                let value: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| refused("invalid native lock status"))?;
                return secure_status(&value);
            }
            if Instant::now() >= deadline {
                return Err(refused("native lock status timed out"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}
fn secure_status(value: &serde_json::Value) -> zbus::Result<()> {
    if value.get("secure").and_then(|v| v.as_bool()) == Some(true)
        && value.get("sessionLocked").and_then(|v| v.as_bool()) == Some(true)
    {
        Ok(())
    } else {
        Err(refused("caller is not the secure native lock client"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_ancestry_names() {
        for name in [
            "ssh",
            "sshd",
            "sshd-session",
            "sshd-auth",
            "dropbear",
            "tailscaled",
            "screen",
        ] {
            assert!(remote_name(name));
        }
        for name in ["kitty", "quickshell", "sudo", "systemd", "tmux"] {
            assert!(!remote_name(name));
        }
    }
    #[test]
    fn native_lock_requires_secure_ack() {
        for value in [
            serde_json::json!({}),
            serde_json::json!({"locked":true}),
            serde_json::json!({"secure":false,"sessionLocked":true}),
            serde_json::json!({"secure":true,"sessionLocked":false}),
        ] {
            assert!(secure_status(&value).is_err());
        }
        assert!(secure_status(&serde_json::json!({"secure":true,"sessionLocked":true})).is_ok());
    }
    #[test]
    fn native_lock_command_and_exit_zero_non_json_regression() {
        use std::os::unix::fs::PermissionsExt;
        let pid = std::process::id();
        let uid = unsafe { libc::getuid() };
        let directory = std::env::temp_dir().join(format!("egis-lock-query-{pid}"));
        std::fs::create_dir(&directory).unwrap();
        let helper = directory.join("quickshell");
        std::fs::write(&helper, "#!/usr/bin/python3\nimport os,sys,json\nprint(json.dumps(dict(secure=True,sessionLocked=True,uid=os.getuid(),gid=os.getgid(),groups=os.getgroups(),args=sys.argv[1:],runtime=os.environ.get('XDG_RUNTIME_DIR'),cwd=os.getcwd())))\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut command = lock_command(&helper, pid, uid).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["args"],
            serde_json::json!(["ipc", "--pid", pid.to_string(), "call", "lock", "status"])
        );
        assert_eq!(value["uid"], uid);
        assert_eq!(value["gid"], unsafe { libc::getgid() });
        assert_eq!(value["runtime"], format!("/run/user/{uid}"));
        assert_eq!(value["cwd"], "/");
        if uid == 0 {
            assert_eq!(value["groups"], serde_json::json!([]));
        }
        assert!(lock_status(&mut lock_command(&helper, pid, uid).unwrap()).is_ok());
        let error = include_str!("../../../fixtures/quickshell-0.3.1-selection-error.txt");
        // Quickshell 0.3.1 reports selection errors while exiting successfully.
        // Both stdout diagnostics and stderr-only/empty stdout must refuse.
        for body in [
            format!(
                "import sys; sys.stdout.write({})",
                serde_json::to_string(error).unwrap()
            ),
            format!(
                "import sys; sys.stderr.write({})",
                serde_json::to_string(error).unwrap()
            ),
            "print('{\"secure\":false,\"sessionLocked\":true}')".into(),
        ] {
            std::fs::write(&helper, format!("#!/usr/bin/python3\n{body}\n")).unwrap();
            assert!(lock_status(&mut lock_command(&helper, pid, uid).unwrap()).is_err());
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn native_lock_slow_status_and_hung_child() {
        use std::{os::unix::fs::PermissionsExt, time::Instant};
        let pid = std::process::id();
        let uid = unsafe { libc::getuid() };
        let directory = std::env::temp_dir().join(format!("egis-lock-slow-query-{pid}"));
        std::fs::create_dir(&directory).unwrap();
        let helper = directory.join("quickshell");
        for secure in [true, false] {
            std::fs::write(
                &helper,
                format!("#!/usr/bin/python3\nimport time\ntime.sleep(0.4)\nprint('{{\"secure\":{secure},\"sessionLocked\":true}}')\n"),
            ).unwrap();
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                lock_status(&mut lock_command(&helper, pid, uid).unwrap()).is_ok(),
                secure
            );
        }
        let pid_file = directory.join("child.pid");
        std::fs::write(
            &helper,
            format!("#!/usr/bin/python3\nimport os,time\nwith open({}, 'w') as f: f.write(str(os.getpid()))\ntime.sleep(60)\n", serde_json::to_string(&pid_file).unwrap()),
        ).unwrap();
        let started = Instant::now();
        let error = lock_status(&mut lock_command(&helper, pid, uid).unwrap()).unwrap_err();
        let elapsed = started.elapsed();
        assert!(error.to_string().contains("native lock status timed out"));
        assert!(elapsed >= crate::query_child::STATUS_TIMEOUT);
        // Scheduling slack is separate from the production one-second bound.
        assert!(elapsed < crate::query_child::STATUS_TIMEOUT + std::time::Duration::from_secs(1));
        let child: libc::pid_t = std::fs::read_to_string(pid_file).unwrap().parse().unwrap();
        assert_eq!(unsafe { libc::kill(child, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        assert_eq!(
            unsafe { libc::waitpid(child, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn process_identity_rejects_missing_or_dead() {
        for stat in ["", "123 (x) Z 1", "124 (x) S 1"] {
            assert!(parse_process(123, stat, 1000).is_err());
        }
    }
}
