// SPDX-License-Identifier: LGPL-2.1-or-later
//! Restricted requester binding. A user's Display is never caller provenance.
use egis_driver::Cancellation;
use egis_store::Account;
use futures_util::StreamExt;
use std::{collections::HashSet, io::Read, time::Duration};
use zbus::{Connection, zvariant::OwnedObjectPath};

const LOGIN: &str = "org.freedesktop.login1";
const SESSION: &str = "org.freedesktop.login1.Session";
const SEAT: &str = "/org/freedesktop/login1/seat/seat0";
type Sessions = Vec<(String, u32, String, String, OwnedObjectPath)>;
type Users = Vec<(u32, String, OwnedObjectPath)>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginBinding {
    owner: String,
    session: OwnedObjectPath,
    pid: u32,
    start_time: u64,
    account: Account,
    expected_logind_uid: u32,
    scope: Scope,
    terminal: Option<crate::terminal::TerminalBinding>,
    locked: Option<bool>,
    desktop: Option<crate::desktop::DesktopBinding>,
    pinned: Option<crate::desktop_session::SessionBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    Caller,
    Polkit { start: u64, action: String },
}

impl OriginBinding {
    pub fn location(&self) -> &'static str {
        if self.terminal.is_some() {
            "kitty"
        } else {
            "local foreground virtual console"
        }
    }
    pub fn session_path(&self) -> &str {
        self.session.as_str()
    }
    pub fn logind_owner(&self) -> &str {
        &self.owner
    }
}

fn no_session(error: &zbus::Error) -> bool {
    matches!(error,zbus::Error::MethodError(name,_,_) if name.as_str()=="org.freedesktop.login1.NoSessionForPID")
}

/// Root-only forwarders must run the immutable packaged executable, rather
/// than use an executable name, argv or environment as their identity.
pub fn trusted_executable(pid: u32, path: &str) -> zbus::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::metadata(path).map_err(|_| refused("trusted consumer missing"))?;
    let live = std::fs::metadata(format!("/proc/{pid}/exe"))
        .map_err(|_| refused("consumer image unavailable"))?;
    if !file.is_file()
        || file.uid() != 0
        || file.mode() & 0o022 != 0
        || (file.dev(), file.ino()) != (live.dev(), live.ino())
    {
        return Err(refused(
            "consumer image is not the packaged trusted program",
        ));
    }
    Ok(())
}

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("request origin refused: {reason}"))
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

/// `pid` must come from kernel-authenticated D-Bus credentials (or this PAM
/// process itself), never a method argument or a caller-controlled environment.
pub async fn bind(
    connection: &Connection,
    pid: u32,
    account: &Account,
    expected_logind_uid: u32,
) -> zbus::Result<OriginBinding> {
    bind_scope(connection, pid, account, expected_logind_uid, Scope::Caller).await
}

/// Only the privileged registered agent may supply this original subject.
/// Its trusted BeginAuthentication carries action and PID; start time pins the
/// process from that handoff to the terminal authentication result.
pub async fn bind_polkit(
    connection: &Connection,
    pid: u32,
    start: u64,
    action: &str,
    account: &Account,
    expected_logind_uid: u32,
) -> zbus::Result<OriginBinding> {
    if start == 0
        || action.is_empty()
        || action.len() > 256
        || !action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(refused("invalid pending polkit subject"));
    }
    bind_scope(
        connection,
        pid,
        account,
        expected_logind_uid,
        Scope::Polkit {
            start,
            action: action.into(),
        },
    )
    .await
}

async fn bind_scope(
    connection: &Connection,
    pid: u32,
    account: &Account,
    expected_logind_uid: u32,
    scope: Scope,
) -> zbus::Result<OriginBinding> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let process = process_lineage(pid)?;
        let start_time = process.start;
        if matches!(&scope, Scope::Polkit { start, .. } if *start != start_time) {
            return Err(refused("pending polkit process changed"));
        }
        // Only an authenticated kernel PTY/kitty chain can change the session
        // lookup anchor. A detached user service has no such chain.
        let mut terminal = if scope == Scope::Caller
            && process.tty != 0
            && !((1025..=1087).contains(&process.tty))
        {
            Some(crate::terminal::bind(pid, account.uid)?)
        } else {
            None
        };
        let session_pid = terminal.as_ref().map_or(pid, |value| value.terminal_pid);
        let mut desktop = terminal
            .as_ref()
            .map(|value| crate::desktop::bind(value.terminal_pid, account.uid))
            .transpose()?;
        let bus = zbus::fdo::DBusProxy::new(connection).await?;
        let owner = bus.get_name_owner(LOGIN.try_into()?).await?;
        if bus.get_connection_unix_user(owner.clone().into()).await? != expected_logind_uid {
            return Err(refused("untrusted logind owner"));
        }
        let manager = proxy(
            connection,
            owner.as_str(),
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        let direct: Option<OwnedObjectPath> =
            match manager.call("GetSessionByPID", &session_pid).await {
                Ok(path) => Some(path),
                Err(error) if no_session(&error) => None,
                Err(error) => return Err(error),
            };
        // A detached polkit subject needs its own mapped GUI window or its
        // kernel PTY→kitty chain. A user's Display or mere lack of SSH is never
        // an origin. The trusted registered agent separately proves its dialog.
        if direct.is_none() && matches!(scope, Scope::Polkit { .. }) {
            terminal = crate::terminal::bind(pid, account.uid).ok();
            let visible_pid = terminal.as_ref().map_or(pid, |value| value.terminal_pid);
            desktop = Some(crate::desktop::bind_mapped(visible_pid, account.uid)?);
        }
        let compositor = desktop
            .as_ref()
            .map(|v| (v.compositor_pid, v.compositor_start));
        let pinned = compositor
            .map(|(pid, start)| crate::desktop_session::load(account, pid, start))
            .transpose()?;
        let session = match (&direct, &pinned) {
            (Some(direct), Some(pin)) if *direct != pin.session => {
                return Err(refused("request and pinned physical desktop differ"));
            }
            (_, Some(pin)) => pin.session.clone(),
            (Some(direct), None) => direct.clone(),
            (None, None) => return Err(refused("no authenticated original session")),
        };
        if let Some((pid, _)) = compositor {
            match manager
                .call::<_, _, OwnedObjectPath>("GetSessionByPID", &pid)
                .await
            {
                Ok(path) if path != session => {
                    return Err(refused("compositor and request sessions differ"));
                }
                Ok(_) => {}
                Err(error) if no_session(&error) && pinned.is_some() => {}
                Err(error) => return Err(error),
            }
        }
        let users: Users = manager.call("ListUsers", &()).await?;
        if users.len() > 256 {
            return Err(refused("too many logind users"));
        }
        let mut targets = users
            .into_iter()
            .filter(|(uid, name, _)| *uid == account.uid || name == &account.name);
        let Some((uid, name, user_path)) = targets.next() else {
            return Err(refused("target has no logind user"));
        };
        if uid != account.uid || name != account.name || targets.next().is_some() {
            return Err(refused("ambiguous target identity"));
        }
        let sessions: Sessions = manager.call("ListSessions", &()).await?;
        if sessions.len() > 256 {
            return Err(refused("too many logind sessions"));
        }
        let mut seen = HashSet::new();
        let mut found = false;
        let mut locked = None;
        for (id, uid, name, seat, path) in sessions {
            if !seen.insert(path.clone()) || id.is_empty() || path.as_str() == "/" {
                return Err(refused("ambiguous logind session list"));
            }
            if uid != account.uid {
                continue;
            }
            if name != account.name {
                return Err(refused("session user changed"));
            }
            let current = proxy(connection, owner.as_str(), path.as_str(), SESSION).await?;
            let remote: bool = current.get_property("Remote").await?;
            let user: (u32, OwnedObjectPath) = current.get_property("User").await?;
            if remote || user != (account.uid, user_path.clone()) {
                return Err(refused("target has a remote or unclassified session"));
            }
            if path == session {
                if pinned.as_ref().is_some_and(|pin| pin.session_id != id) {
                    return Err(refused("pinned session identity changed"));
                }
                let active: bool = current.get_property("Active").await?;
                let current_seat: (String, OwnedObjectPath) = current.get_property("Seat").await?;
                let session_type: String = current.get_property("Type").await?;
                if !active
                    || seat != "seat0"
                    || current_seat.0 != "seat0"
                    || current_seat.1.as_str() != SEAT
                {
                    return Err(refused("caller is not on the active local seat0"));
                }
                if terminal.is_some() || matches!(scope, Scope::Polkit { .. }) {
                    let hint: bool = current.get_property("LockedHint").await?;
                    if hint || !matches!(session_type.as_str(), "wayland" | "x11") {
                        return Err(refused(
                            "graphical approval lock state or session type differs",
                        ));
                    }
                    locked = Some(hint);
                } else {
                    let tty: String = current.get_property("TTY").await?;
                    if session_type != "tty" || !native_vt(&process, &tty) {
                        return Err(refused(
                            "caller is not a foreground native virtual-console request",
                        ));
                    }
                }
                found = true;
            }
        }
        if !found {
            return Err(refused("caller session is not the target's local session"));
        }
        let unchanged: Option<OwnedObjectPath> =
            match manager.call("GetSessionByPID", &session_pid).await {
                Ok(path) => Some(path),
                Err(error) if no_session(&error) => None,
                Err(error) => return Err(error),
            };
        if unchanged != direct
            || bus.get_name_owner(LOGIN.try_into()?).await?.as_str() != owner.as_str()
            || process_lineage(pid)? != process
        {
            return Err(refused("caller or logind binding changed"));
        }
        if let Some(value) = &terminal {
            crate::terminal::recheck(value)?;
        }
        if let Some(value) = &desktop {
            crate::desktop::recheck(value)?;
        }
        if let Some(value) = &pinned {
            crate::desktop_session::recheck(value)?;
        }
        Ok(OriginBinding {
            owner: owner.to_string(),
            session,
            pid,
            start_time,
            account: account.clone(),
            expected_logind_uid,
            scope,
            terminal,
            locked,
            desktop,
            pinned,
        })
    })
    .await
    .map_err(|_| refused("classification timed out"))?
}

/// Re-resolve all properties rather than use a proxy cache; callers must run
/// this immediately before arming and before accepting a genuine match.
pub async fn recheck(connection: &Connection, binding: &OriginBinding) -> zbus::Result<()> {
    if bind_scope(
        connection,
        binding.pid,
        &binding.account,
        binding.expected_logind_uid,
        binding.scope.clone(),
    )
    .await?
        != *binding
    {
        return Err(refused("original requester binding changed"));
    }
    Ok(())
}

/// No idle polling: watch authenticated logind changes only while this request
/// is live. Dropping the guard removes its subscriptions and aborts the task.
pub struct OriginWatch {
    task: tokio::task::JoinHandle<()>,
    desktop_watch: Option<crate::desktop::DesktopWatch>,
    checkpoints: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
    connection: Connection,
    owner: String,
    cancel: Cancellation,
}
impl OriginWatch {
    /// Fence the authenticated sender, then drain its queued revocations before
    /// acknowledging. A final-good property read alone cannot erase a transient
    /// loss of authority that the watcher has not yet been scheduled to handle.
    pub async fn checkpoint(&self) -> zbus::Result<()> {
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            if self.cancel.is_cancelled() {
                return Err(refused("origin watch cancelled"));
            }
            let peer = proxy(
                &self.connection,
                &self.owner,
                "/org/freedesktop/login1",
                "org.freedesktop.DBus.Peer",
            )
            .await?;
            peer.call::<_, _, ()>("Ping", &()).await?;
            if let Some(watch) = &self.desktop_watch {
                watch.checkpoint().await?;
            }
            let (ack, received) = tokio::sync::oneshot::channel();
            self.checkpoints
                .send(ack)
                .await
                .map_err(|_| refused("origin watch stopped"))?;
            received
                .await
                .map_err(|_| refused("origin watch revoked"))?;
            if self.cancel.is_cancelled() {
                return Err(refused("origin watch cancelled"));
            }
            Ok(())
        })
        .await
        .map_err(|_| refused("origin checkpoint timed out"))
        .and_then(|v| v);
        if result.is_err() {
            self.cancel.cancel();
        }
        result
    }
}
impl Drop for OriginWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub async fn watch(
    connection: &Connection,
    binding: &OriginBinding,
    cancel: Cancellation,
) -> zbus::Result<OriginWatch> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(binding.owner.as_str())?
            .path_namespace("/org/freedesktop/login1")?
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
        // Close bind/subscription races before the caller arms the sensor.
        recheck(connection, binding).await?;
        let desktop_watch=match &binding.desktop {
            // The privileged agent creates/focuses its own request window after
            // this subject binding. It independently watches that exact dialog;
            // final rechecks still require the original subject to stay mapped.
            Some(_) if matches!(binding.scope,Scope::Polkit{..})=>None,
            Some(desktop)=>Some(crate::desktop::watch(desktop,cancel.clone()).await?),
            None=>None,
        };
        let (checkpoints,mut pending)=tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
        let guard_connection=connection.clone();
        let guard_owner=binding.owner.clone();
        let guard_cancel=cancel.clone();
        let connection = connection.clone();
        let binding = binding.clone();
        Ok(OriginWatch { task:tokio::spawn(async move {
            loop {
                let changed = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    owner = owners.next() => {
                        let valid = owner.and_then(Result::ok)
                            .and_then(|message| message.body().deserialize::<(String, String, String)>().ok())
                            .is_some_and(|(name, _, new)| name == LOGIN && new == binding.owner);
                        if !valid {
                            eprintln!("fingerprint request cancelled: logind owner changed or monitor unavailable");
                            cancel.cancel();
                            return;
                        }
                        true
                    }
                    change = changes.next() => {
                        let Some(Ok(message))=change else { cancel.cancel(); return; };
                        let header=message.header();
                        if header.interface().map(|v|v.as_str())==Some("org.freedesktop.login1.Manager")
                            && header.member().map(|v|v.as_str())==Some("PrepareForSleep")
                            && !matches!(message.body().deserialize::<bool>(),Ok(false)) {
                            cancel.cancel(); return;
                        }
                        if header.interface().map(|v|v.as_str())==Some("org.freedesktop.login1.Manager")
                            && matches!(header.member().map(|v|v.as_str()),Some("SessionNew" | "SessionRemoved"
                                | "UserNew" | "UserRemoved" | "SeatNew" | "SeatRemoved")) {
                            // A short-lived remote session must revoke even if
                            // the session list is already restored on re-read.
                            cancel.cancel(); return;
                        }
                        if header.interface().map(|v|v.as_str())==Some("org.freedesktop.DBus.Properties")
                            && header.member().map(|v|v.as_str())==Some("PropertiesChanged") {
                            let Ok((interface,changed,invalidated))=message.body().deserialize::<(String,
                                std::collections::HashMap<String,zbus::zvariant::OwnedValue>,Vec<String>)>() else {
                                cancel.cancel(); return;
                            };
                            // Latch loss of locality/identity, not just today's
                            // final property value: false->true must not revive
                            // a touch collected while this request was inactive.
                            let sensitive: &[&str] = match interface.as_str() {
                                SESSION => &["Active", "Remote", "Seat", "Type", "User", "LockedHint", "TTY", "Name"],
                                "org.freedesktop.login1.Seat" => &["ActiveSession", "Sessions"],
                                "org.freedesktop.login1.User" => &["Sessions"],
                                "org.freedesktop.login1.Manager" => &["PreparingForSleep"],
                                _ => &[],
                            };
                            if sensitive.iter().any(|key| changed.contains_key(*key)
                                || invalidated.iter().any(|value| value==key)) {
                                cancel.cancel(); return;
                            }
                        }
                        true
                    },
                    checkpoint = pending.recv() => {
                        let Some(ack)=checkpoint else { cancel.cancel(); return; };
                        // Biased select polls both authenticated streams above
                        // before accepting a checkpoint. No ready revocation may
                        // be bypassed merely because a match is also ready.
                        if !cancel.is_cancelled() { let _=ack.send(()); }
                        continue;
                    },
                };
                if !changed {
                    eprintln!("fingerprint request cancelled: logind event monitor unavailable");
                    cancel.cancel();
                    return;
                }
                if let Err(error) = recheck(&connection, &binding).await {
                    eprintln!("fingerprint request cancelled: {error}");
                    cancel.cancel();
                    return;
                }
            }
        }),desktop_watch,checkpoints,connection:guard_connection,owner:guard_owner,cancel:guard_cancel })
    })
    .await
    .map_err(|_| refused("event monitor setup timed out"))?
}

#[derive(Debug, PartialEq, Eq)]
struct Process {
    name: String,
    parent: u32,
    group: i32,
    tty: i64,
    foreground: i32,
    start: u64,
}

fn parse_stat(stat: &str, pid: u32) -> zbus::Result<Process> {
    let (prefix, rest) = stat
        .rsplit_once(") ")
        .ok_or_else(|| refused("invalid process stat"))?;
    let (number, name) = prefix
        .split_once(" (")
        .ok_or_else(|| refused("invalid process identity"))?;
    if number.parse::<u32>().ok() != Some(pid) {
        return Err(refused("process identity changed"));
    }
    let fields: Vec<_> = rest.split_whitespace().collect();
    let parent = fields
        .get(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| refused("invalid process parent"))?;
    let group = fields
        .get(2)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| refused("invalid process group"))?;
    let tty = fields
        .get(4)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| refused("invalid controlling terminal"))?;
    let foreground = fields
        .get(5)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| refused("invalid foreground group"))?;
    let start = fields
        .get(19)
        .and_then(|v| v.parse().ok())
        .filter(|v| *v != 0)
        .ok_or_else(|| refused("invalid process start time"))?;
    Ok(Process {
        name: name.into(),
        parent,
        group,
        tty,
        foreground,
        start,
    })
}

fn native_vt(process: &Process, tty: &str) -> bool {
    let Some(number) = tty
        .strip_prefix("tty")
        .and_then(|number| number.parse::<u32>().ok())
    else {
        return false;
    };
    // Linux native VT devices use major 4, minor 1..63. A PTY, inherited FD,
    // caller-supplied TTY name, or user-manager cgroup cannot satisfy this.
    (1..=63).contains(&number)
        && tty == format!("tty{number}")
        && process.tty == i64::from((4 << 8) | number)
        && process.group > 0
        && process.group == process.foreground
}

fn blocked_process(name: &str) -> bool {
    matches!(
        name,
        "ssh" | "sshd" | "sshd-session" | "sshd-auth" | "dropbear" | "tmux" | "screen"
    )
}

fn process_lineage(pid: u32) -> zbus::Result<Process> {
    if pid <= 1 {
        return Err(refused("invalid requester PID"));
    }
    let mut current = pid;
    let mut seen = HashSet::new();
    let mut original = None;
    for _ in 0..64 {
        if current == 1 {
            return original.ok_or_else(|| refused("missing requester process"));
        }
        if current == 0 || !seen.insert(current) {
            return Err(refused("unknown process ancestry"));
        }
        let mut stat = String::new();
        std::fs::File::open(format!("/proc/{current}/stat"))
            .and_then(|file| file.take(16385).read_to_string(&mut stat))
            .map_err(|_| refused("process ancestry unavailable"))?;
        if stat.len() > 16384 {
            return Err(refused("oversized process stat"));
        }
        let process = parse_stat(&stat, current)?;
        let executable = std::fs::read_link(format!("/proc/{current}/exe"))
            .map_err(|_| refused("process executable unavailable"))?;
        let executable = executable
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| refused("unclassified process executable"))?;
        if blocked_process(&process.name) || blocked_process(executable) {
            return Err(refused("remote or multiplexer process ancestry"));
        }
        current = process.parent;
        if original.is_none() {
            original = Some(process);
        }
    }
    Err(refused("process ancestry exceeded bound"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_stat_parses_kernel_fields_and_rejects_unclassified_data() {
        let stat = format!("12 (a ) tricky) S 7 {} 99", "0 ".repeat(17));
        assert_eq!(
            parse_stat(&stat, 12).unwrap(),
            Process {
                name: "a ) tricky".into(),
                parent: 7,
                group: 0,
                tty: 0,
                foreground: 0,
                start: 99
            }
        );
        for invalid in ["", "12 bad", "13 (app) S 1", "12 (app) S 1 0"] {
            assert!(parse_stat(invalid, 12).is_err());
        }
    }
    #[test]
    fn remote_and_multiplexer_ancestry_never_borrows_local_session() {
        for process in [
            "ssh",
            "sshd",
            "sshd-session",
            "sshd-auth",
            "dropbear",
            "tmux",
            "screen",
        ] {
            assert!(blocked_process(process));
        }
        for process in ["kitty", "sudo", "bash", "quickshell", "systemd"] {
            assert!(!blocked_process(process));
        }
        assert!(process_lineage(0).is_err());
        assert!(process_lineage(1).is_err());
        assert!(process_lineage(u32::MAX).is_err());
    }
    #[test]
    fn only_kernel_foreground_native_vt_matches_logind_tty() {
        let mut process = Process {
            name: "sudo".into(),
            parent: 1,
            group: 12,
            tty: 1025,
            foreground: 12,
            start: 99,
        };
        assert!(native_vt(&process, "tty1"));
        for tty in [
            "",
            "pts/1",
            "/dev/tty1",
            "tty0",
            "tty01",
            "tty64",
            "tty-1",
            "tty",
        ] {
            assert!(!native_vt(&process, tty));
        }
        assert!(!native_vt(&process, "tty2"));
        process.tty = 34817; // PTY major 136, minor 1.
        assert!(!native_vt(&process, "tty1"));
        process.tty = 1025;
        process.foreground = 13;
        assert!(!native_vt(&process, "tty1"));
        process.group = 0;
        process.foreground = 0;
        assert!(!native_vt(&process, "tty1"));
    }
}
