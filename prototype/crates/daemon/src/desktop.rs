// SPDX-License-Identifier: LGPL-2.1-or-later
//! Authenticated Hyprland IPC proof for the visible terminal request.
use crate::terminal;
use egis_driver::Cancellation;
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::io::AsyncReadExt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopBinding {
    pub compositor_pid: u32,
    pub compositor_start: u64,
    pub socket_path: PathBuf,
    terminal_pid: u32,
    uid: u32,
    window: String,
    socket_device: u64,
    socket_inode: u64,
    require_focus: bool,
}

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("visible desktop request refused: {reason}"))
}

fn instance_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
}

fn connect(path: &Path) -> zbus::Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: zero is valid for sockaddr_un; fields are filled before use.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(refused("invalid compositor socket path"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, byte) in address.sun_path.iter_mut().zip(bytes) {
        *target = *byte as libc::c_char;
    }
    // SAFETY: socket has no pointer arguments. OwnedFd takes ownership of a
    // successful fresh descriptor and closes every subsequent error path.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(refused("compositor socket unavailable"));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: address has exactly the initialized family/path bytes indicated
    // by length. Nonblocking connect prevents an untrusted backlog from hanging.
    let result = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(refused("compositor socket not immediately available"));
    }
    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(false)
        .map_err(|_| refused("compositor socket mode unavailable"))?;
    Ok(stream)
}

fn peer(stream: &UnixStream) -> zbus::Result<(u32, u32)> {
    // SAFETY: Linux SO_PEERCRED writes at most sizeof(ucred) into this buffer.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != std::mem::size_of::<libc::ucred>() || credentials.pid <= 1
    {
        return Err(refused("compositor peer credentials unavailable"));
    }
    Ok((credentials.pid as u32, credentials.uid))
}

fn exchange(
    stream: &mut UnixStream,
    command: &[u8],
    maximum: usize,
    deadline: Instant,
) -> zbus::Result<Value> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| refused("compositor proof timed out"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| refused("compositor timeout unavailable"))?;
    stream
        .write_all(command)
        .map_err(|_| refused("compositor request failed"))?;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| refused("compositor proof timed out"))?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| refused("compositor timeout unavailable"))?;
        let mut buffer = [0_u8; 4096];
        let count = stream
            .read(&mut buffer)
            .map_err(|_| refused("compositor response unavailable"))?;
        if count == 0 {
            break;
        }
        if bytes.len().saturating_add(count) > maximum {
            return Err(refused("compositor response exceeded bound"));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    serde_json::from_slice(&bytes).map_err(|_| refused("invalid compositor response"))
}

fn request(
    socket: &Path,
    uid: u32,
    command: &[u8],
    maximum: usize,
    deadline: Instant,
) -> zbus::Result<(u32, u64, Value)> {
    let mut stream = connect(socket)?;
    let (pid, actual_uid) = peer(&stream)?;
    if actual_uid != uid {
        return Err(refused("compositor peer UID differs"));
    }
    let start = terminal::trusted_process(pid, uid, Path::new("/usr/bin/Hyprland"))?;
    let reply = exchange(&mut stream, command, maximum, deadline)?;
    if terminal::trusted_process(pid, uid, Path::new("/usr/bin/Hyprland"))? != start {
        return Err(refused("compositor process changed"));
    }
    Ok((pid, start, reply))
}

fn visible(active: &Value, clients: &Value, terminal: u32) -> zbus::Result<String> {
    let address = active
        .get("address")
        .and_then(Value::as_str)
        .filter(|value| {
            value.starts_with("0x")
                && value.len() > 2
                && value.len() <= 34
                && value[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .ok_or_else(|| refused("active window address missing"))?;
    if active.get("pid").and_then(Value::as_u64) != Some(u64::from(terminal)) {
        return Err(refused("requesting kitty is not the focused window"));
    }
    let clients = clients
        .as_array()
        .filter(|clients| clients.len() <= 2048)
        .ok_or_else(|| refused("invalid compositor client list"))?;
    let mut matches = clients
        .iter()
        .filter(|client| client.get("address").and_then(Value::as_str) == Some(address));
    let client = matches
        .next()
        .ok_or_else(|| refused("active window is not mapped"))?;
    if matches.next().is_some()
        || client.get("pid").and_then(Value::as_u64) != Some(u64::from(terminal))
        || client.get("mapped").and_then(Value::as_bool) != Some(true)
        || client.get("hidden").and_then(Value::as_bool) != Some(false)
    {
        return Err(refused(
            "requesting terminal is hidden, unmapped or ambiguous",
        ));
    }
    Ok(address.to_owned())
}

fn mapped(clients: &Value, pid: u32) -> zbus::Result<String> {
    let entries = clients
        .as_array()
        .filter(|entries| entries.len() <= 2048)
        .ok_or_else(|| refused("unclassified compositor window list"))?;
    let mut matches = entries
        .iter()
        .filter(|entry| entry.get("pid").and_then(Value::as_u64) == Some(u64::from(pid)));
    let entry = matches
        .next()
        .ok_or_else(|| refused("original requester has no mapped window"))?;
    if matches.next().is_some() {
        return Err(refused("original requester has multiple windows"));
    }
    // The existing validator also rejects missing/malformed address, mapping,
    // visibility, duplicate address and PID evidence. Focus is checked later
    // against the separate, root-launched polkit approval window.
    visible(entry, clients, pid)
}

fn read_binding(
    socket: &Path,
    terminal_pid: u32,
    uid: u32,
    deadline: Instant,
    require_focus: bool,
) -> zbus::Result<DesktopBinding> {
    let metadata =
        std::fs::symlink_metadata(socket).map_err(|_| refused("compositor socket unavailable"))?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid {
        return Err(refused("unclassified compositor socket"));
    }
    let (pid, start, active) = request(socket, uid, b"j/activewindow", 65536, deadline)?;
    let (client_pid, client_start, clients) = request(socket, uid, b"j/clients", 524288, deadline)?;
    let window = if require_focus {
        visible(&active, &clients, terminal_pid)?
    } else {
        mapped(&clients, terminal_pid)?
    };
    let (last_pid, last_start, last_active) =
        request(socket, uid, b"j/activewindow", 65536, deadline)?;
    if (client_pid, client_start) != (pid, start)
        || (last_pid, last_start) != (pid, start)
        || (if require_focus {
            visible(&last_active, &clients, terminal_pid)?
        } else {
            mapped(&clients, terminal_pid)?
        }) != window
    {
        return Err(refused("focused window or compositor changed"));
    }
    let unchanged =
        std::fs::symlink_metadata(socket).map_err(|_| refused("compositor socket changed"))?;
    if unchanged.dev() != metadata.dev() || unchanged.ino() != metadata.ino() {
        return Err(refused("compositor socket replaced"));
    }
    Ok(DesktopBinding {
        compositor_pid: pid,
        compositor_start: start,
        socket_path: socket.to_owned(),
        terminal_pid,
        uid,
        window,
        socket_device: metadata.dev(),
        socket_inode: metadata.ino(),
        require_focus,
    })
}

/// Origin must additionally prove this compositor's exact logind session is the
/// requesting terminal's active, unlocked local seat0 session. No Display route.
pub fn bind(terminal_pid: u32, uid: u32) -> zbus::Result<DesktopBinding> {
    bind_mode(terminal_pid, uid, true)
}

/// A polkit original subject may retain its mapped window while the separate
/// authenticated approval dialog owns focus. This proof alone never arms.
pub fn bind_mapped(pid: u32, uid: u32) -> zbus::Result<DesktopBinding> {
    bind_mode(pid, uid, false)
}

fn bind_mode(terminal_pid: u32, uid: u32, require_focus: bool) -> zbus::Result<DesktopBinding> {
    let deadline = Instant::now() + crate::query_child::STATUS_TIMEOUT;
    let directory = PathBuf::from(format!("/run/user/{uid}/hypr"));
    let metadata = std::fs::symlink_metadata(&directory)
        .map_err(|_| refused("Hyprland registry unavailable"))?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
        return Err(refused("unclassified Hyprland registry"));
    }
    let mut found = None;
    for (count, entry) in std::fs::read_dir(&directory)
        .map_err(|_| refused("Hyprland registry unavailable"))?
        .enumerate()
    {
        if Instant::now() >= deadline {
            return Err(refused("compositor proof timed out"));
        }
        if count >= 16 {
            return Err(refused("Hyprland instance count exceeded bound"));
        }
        let entry = entry.map_err(|_| refused("Hyprland registry changed"))?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(instance_name) {
            return Err(refused("unclassified Hyprland instance name"));
        }
        let path = entry.path().join(".socket.sock");
        if let Ok(binding) = read_binding(&path, terminal_pid, uid, deadline, require_focus)
            && found.replace(binding).is_some()
        {
            return Err(refused("multiple compositors claim this terminal"));
        }
    }
    found.ok_or_else(|| refused("no authenticated visible terminal window"))
}

pub fn recheck(binding: &DesktopBinding) -> zbus::Result<()> {
    if read_binding(
        &binding.socket_path,
        binding.terminal_pid,
        binding.uid,
        Instant::now() + crate::query_child::STATUS_TIMEOUT,
        binding.require_focus,
    )? != *binding
    {
        return Err(refused("original visible desktop request changed"));
    }
    Ok(())
}

/// A live request subscribes only while armed. Any compositor event cancels
/// conservatively, so focus loss followed by restoration cannot revive a match.
pub struct DesktopWatch {
    task: tokio::task::JoinHandle<()>,
    checkpoints: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
    cancel: Cancellation,
}

impl DesktopWatch {
    /// Ask the event owner to inspect the actual kernel receive queue before
    /// committing a result; cached async readiness alone is not a barrier.
    pub async fn checkpoint(&self) -> zbus::Result<()> {
        let result = tokio::time::timeout(Duration::from_millis(200), async {
            if self.cancel.is_cancelled() {
                return Err(refused("desktop watch cancelled"));
            }
            let (ack, received) = tokio::sync::oneshot::channel();
            self.checkpoints
                .send(ack)
                .await
                .map_err(|_| refused("desktop watch stopped"))?;
            received
                .await
                .map_err(|_| refused("desktop watch revoked"))?;
            if self.cancel.is_cancelled() {
                return Err(refused("desktop watch cancelled"));
            }
            Ok(())
        })
        .await
        .map_err(|_| refused("desktop checkpoint timed out"))
        .and_then(|v| v);
        if result.is_err() {
            self.cancel.cancel();
        }
        result
    }
}

impl Drop for DesktopWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn watch(binding: &DesktopBinding, cancel: Cancellation) -> zbus::Result<DesktopWatch> {
    let path = binding.socket_path.with_file_name(".socket2.sock");
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| refused("compositor event socket unavailable"))?;
    if !metadata.file_type().is_socket() || metadata.uid() != binding.uid {
        return Err(refused("unclassified compositor event socket"));
    }
    let stream = connect(&path)?;
    let (pid, uid) = peer(&stream)?;
    if pid != binding.compositor_pid
        || uid != binding.uid
        || terminal::trusted_process(pid, uid, Path::new("/usr/bin/Hyprland"))?
            != binding.compositor_start
    {
        return Err(refused(
            "compositor event owner differs from visible request",
        ));
    }
    let unchanged =
        std::fs::symlink_metadata(&path).map_err(|_| refused("compositor event socket changed"))?;
    if unchanged.dev() != metadata.dev() || unchanged.ino() != metadata.ino() {
        return Err(refused("compositor event socket replaced"));
    }
    stream
        .set_nonblocking(true)
        .map_err(|_| refused("compositor event mode unavailable"))?;
    let stream = tokio::net::UnixStream::from_std(stream)
        .map_err(|_| refused("compositor event subscription unavailable"))?;
    // Subscribe before the last proof: queued focus/lock/window transitions
    // cannot disappear merely because the former window becomes active again.
    recheck(binding)?;
    Ok(watch_stream(stream, cancel))
}

fn watch_stream(mut stream: tokio::net::UnixStream, cancel: Cancellation) -> DesktopWatch {
    let (checkpoints, mut pending) =
        tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
    let guard_cancel = cancel.clone();
    DesktopWatch {
        task: tokio::spawn(async move {
            let mut bytes = [0_u8; 512];
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = stream.read(&mut bytes) => {
                        // Event content does not confer authority. Any data, EOF or
                        // stream error permanently revokes this request generation.
                        cancel.cancel();
                        return;
                    },
                    checkpoint=pending.recv()=>{
                        let Some(ack)=checkpoint else { cancel.cancel(); return; };
                        // SAFETY: owned live Unix stream and one initialized byte. Peek
                        // bypasses stale Tokio readiness and never blocks or consumes.
                        let count=unsafe { libc::recv(stream.as_raw_fd(),bytes.as_mut_ptr().cast(),1,
                            libc::MSG_DONTWAIT | libc::MSG_PEEK) };
                        if count>=0 || std::io::Error::last_os_error().kind()!=std::io::ErrorKind::WouldBlock {
                            cancel.cancel(); return;
                        }
                        let _=ack.send(());
                    },
                }
            }
        }),
        checkpoints,
        cancel: guard_cancel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::net::UnixListener;

    fn fixture() -> (Value, Value) {
        (
            json!({"address":"0x1234","pid":10}),
            json!([{"address":"0x1234","pid":10,"mapped":true,"hidden":false}]),
        )
    }

    #[test]
    fn only_focused_mapped_unhidden_exact_pid_window_is_eligible() {
        let (active, clients) = fixture();
        assert_eq!(visible(&active, &clients, 10).unwrap(), "0x1234");
        assert!(visible(&active, &clients, 11).is_err());
        for mutation in 0..7 {
            let (mut active, mut clients) = fixture();
            let duplicate = clients[0].clone();
            match mutation {
                0 => clients[0]["mapped"] = json!(false),
                1 => clients[0]["hidden"] = json!(true),
                2 => clients[0]["pid"] = json!(11),
                3 => clients[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("mapped")
                    .map(|_| ())
                    .unwrap(),
                4 => active["address"] = json!("0xmissing"),
                5 => clients.as_array_mut().unwrap().push(duplicate),
                _ => active["pid"] = json!("10"),
            }
            assert!(visible(&active, &clients, 10).is_err());
        }
    }

    #[test]
    fn registry_names_and_window_counts_are_bounded() {
        for name in ["hash_172839", "a-b.0123"] {
            assert!(instance_name(name));
        }
        for name in ["", ".", "..", "../../escape", "bad/name", "bad\0name"] {
            assert!(!instance_name(name));
        }
        assert!(!instance_name(&"x".repeat(129)));
        let (active, clients) = fixture();
        assert!(visible(&active, &Value::Array(vec![clients[0].clone(); 2049]), 10).is_err());
    }

    #[test]
    fn polkit_subject_stays_mapped_while_its_separate_approval_takes_focus() {
        let (mut active, mut clients) = fixture();
        assert_eq!(mapped(&clients, 10).unwrap(), "0x1234");
        active["pid"] = json!(99);
        active["address"] = json!("0x9999");
        assert!(visible(&active, &clients, 10).is_err());
        assert_eq!(mapped(&clients, 10).unwrap(), "0x1234");
        assert!(mapped(&clients, 99).is_err());
        clients[0]["hidden"] = json!(true);
        assert!(mapped(&clients, 10).is_err());
        clients[0]["hidden"] = json!(false);
        clients[0]["mapped"] = json!(false);
        assert!(mapped(&clients, 10).is_err());
        let (_, mut clients) = fixture();
        let mut second = clients[0].clone();
        second["address"] = json!("0x5678");
        clients.as_array_mut().unwrap().push(second);
        assert!(mapped(&clients, 10).is_err());
    }

    #[test]
    fn private_socket_checks_actual_kernel_peer_and_bounded_response() {
        let path =
            std::env::temp_dir().join(format!("egis-desktop-peer-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = [0_u8; 14];
            stream.read_exact(&mut command).unwrap();
            assert_eq!(&command, b"j/activewindow");
            stream
                .write_all(b"{\"address\":\"0x1234\",\"pid\":10}")
                .unwrap();
        });
        let mut stream = connect(&path).unwrap();
        assert_eq!(peer(&stream).unwrap().0, std::process::id());
        assert!(
            terminal::trusted_process(
                std::process::id(),
                unsafe { libc::getuid() },
                Path::new("/usr/bin/Hyprland")
            )
            .is_err()
        );
        let value = exchange(
            &mut stream,
            b"j/activewindow",
            65536,
            Instant::now() + Duration::from_millis(200),
        )
        .unwrap();
        assert_eq!(value["pid"], 10);
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut byte = [0];
            server.read_exact(&mut byte).unwrap();
            server.write_all(b"12345").unwrap();
        });
        assert!(
            exchange(
                &mut client,
                b"x",
                4,
                Instant::now() + Duration::from_millis(200)
            )
            .is_err()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn live_event_then_focus_restoration_cannot_revive_request() {
        let (client, mut server) = tokio::net::UnixStream::pair().unwrap();
        let cancel = Cancellation::default();
        let _guard = watch_stream(client, cancel.clone());
        use tokio::io::AsyncWriteExt;
        server
            .write_all(b"activewindowv2>>0xother\nactivewindowv2>>0x1234\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), cancel.cancelled())
            .await
            .unwrap();
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn production_request_rejects_forged_same_uid_compositor_before_sending_command() {
        let path =
            std::env::temp_dir().join(format!("egis-desktop-forged-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = [0_u8; 32];
            assert_eq!(stream.read(&mut bytes).unwrap(), 0);
        });
        // SAFETY: getuid has no memory arguments and only reads kernel UID.
        let uid = unsafe { libc::getuid() };
        assert!(
            request(
                &path,
                uid,
                b"j/activewindow",
                65536,
                Instant::now() + Duration::from_millis(200)
            )
            .is_err()
        );
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn checkpoint_cannot_accept_queued_focus_loss_even_before_async_readiness() {
        let (client, mut server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let client = tokio::net::UnixStream::from_std(client).unwrap();
        let cancel = Cancellation::new();
        let guard = watch_stream(client, cancel.clone());
        // No await: the watcher/reactor has never run. Both loss and restoration
        // are already in the kernel socket when the checkpoint actor starts.
        server
            .write_all(b"activewindowv2>>0xother\nactivewindowv2>>0x1234\n")
            .unwrap();
        assert!(guard.checkpoint().await.is_err());
        assert!(cancel.is_cancelled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn checkpoint_accepts_idle_stream_but_refuses_queued_eof() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let cancel = Cancellation::new();
        let guard = watch_stream(client, cancel.clone());
        guard.checkpoint().await.unwrap();
        assert!(!cancel.is_cancelled());
        drop(server);
        assert!(guard.checkpoint().await.is_err());
        assert!(cancel.is_cancelled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn lost_event_stream_cancels_and_guard_drop_closes_subscription() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let cancel = Cancellation::default();
        let guard = watch_stream(client, cancel.clone());
        drop(server);
        tokio::time::timeout(Duration::from_secs(1), cancel.cancelled())
            .await
            .unwrap();
        assert!(cancel.is_cancelled());
        drop(guard);
        let (client, mut server) = tokio::net::UnixStream::pair().unwrap();
        let guard = watch_stream(client, Cancellation::default());
        drop(guard);
        let mut bytes = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), server.read(&mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
