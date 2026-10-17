// SPDX-License-Identifier: LGPL-2.1-or-later
//! Event-driven lock truth from the kernel-authenticated Hyprland connection.
use egis_driver::Cancellation;
use std::{
    io::{self, Read},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::unix::AsyncFd;
use wayland_client::{
    Connection, Dispatch, EventQueue, QueueHandle,
    protocol::{wl_callback, wl_registry},
};

#[allow(unused_imports)]
mod protocol {
    use wayland_client;
    use wayland_client::protocol::*;
    pub mod __interfaces {
        use wayland_client::backend as wayland_backend;
        use wayland_client::protocol::__interfaces::*;
        wayland_scanner::generate_interfaces!("protocols/hyprland-lock-notify-v1.xml");
    }
    use self::__interfaces::*;
    wayland_scanner::generate_client_code!("protocols/hyprland-lock-notify-v1.xml");
}
use protocol::{hyprland_lock_notification_v1, hyprland_lock_notifier_v1};

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("compositor lock monitor refused: {reason}"))
}

fn display_name(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value != b"."
        && value != b".."
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(byte))
}

fn socket_path(uid: u32, anchor_pid: u32) -> zbus::Result<PathBuf> {
    let mut bytes = Vec::new();
    std::fs::File::open(format!("/proc/{anchor_pid}/environ"))
        .and_then(|file| file.take(262_145).read_to_end(&mut bytes))
        .map_err(|_| refused("desktop environment unavailable"))?;
    if bytes.len() > 262_144 {
        return Err(refused("desktop environment exceeds bound"));
    }
    let mut displays = bytes
        .split(|byte| *byte == 0)
        .filter_map(|item| item.strip_prefix(b"WAYLAND_DISPLAY="));
    let display = displays
        .next()
        .ok_or_else(|| refused("Wayland display missing"))?;
    if !display_name(display) || displays.next().is_some() {
        return Err(refused("Wayland display name rejected"));
    }
    Ok(PathBuf::from(format!("/run/user/{uid}"))
        .join(std::str::from_utf8(display).map_err(|_| refused("invalid display name"))?))
}

fn connect(path: &Path, uid: u32) -> zbus::Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(refused("invalid compositor socket path"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, byte) in address.sun_path.iter_mut().zip(bytes) {
        *target = *byte as libc::c_char;
    }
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
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    } != 0
    {
        return Err(refused("compositor socket not immediately available"));
    }
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<libc::ucred>()
        || credentials.uid != uid
        || credentials.pid <= 1
    {
        return Err(refused("compositor peer rejected"));
    }
    crate::origin::trusted_executable(credentials.pid as u32, "/usr/bin/Hyprland")?;
    Ok(UnixStream::from(fd))
}

struct State {
    locked: Option<bool>,
    registered: bool,
    synchronized: u64,
    cancel: Cancellation,
}
impl State {
    fn initial(&self) -> zbus::Result<bool> {
        if !self.registered || self.synchronized < 1 || self.cancel.is_cancelled() {
            return Err(refused("initial lock state not synchronized"));
        }
        // Hyprland sends Locked at registration if already locked; an initially
        // unlocked compositor sends no event. Only the server fence makes that
        // absence a usable snapshot, after registration has been processed.
        Ok(self.locked.unwrap_or(false))
    }
    fn update(&mut self, locked: bool) {
        if self.locked.is_some_and(|before| before != locked) {
            self.cancel.cancel();
        }
        self.locked = Some(locked);
    }
}
impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        connection: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
            && interface == "hyprland_lock_notifier_v1"
            && version >= 1
        {
            if state.registered {
                state.cancel.cancel();
                return;
            }
            let manager: hyprland_lock_notifier_v1::HyprlandLockNotifierV1 =
                registry.bind(name, 1, qh, ());
            manager.get_lock_notification(qh, ());
            state.registered = true;
            connection.display().sync(qh, 1_u64);
        }
    }
}
impl Dispatch<hyprland_lock_notifier_v1::HyprlandLockNotifierV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &hyprland_lock_notifier_v1::HyprlandLockNotifierV1,
        _: hyprland_lock_notifier_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
impl Dispatch<hyprland_lock_notification_v1::HyprlandLockNotificationV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &hyprland_lock_notification_v1::HyprlandLockNotificationV1,
        event: hyprland_lock_notification_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            hyprland_lock_notification_v1::Event::Locked => state.update(true),
            hyprland_lock_notification_v1::Event::Unlocked => state.update(false),
        }
    }
}
impl Dispatch<wl_callback::WlCallback, u64> for State {
    fn event(
        state: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        generation: &u64,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        state.synchronized = *generation;
    }
}

async fn pump(
    connection: &Connection,
    queue: &mut EventQueue<State>,
    state: &mut State,
    socket: &AsyncFd<OwnedFd>,
) -> zbus::Result<()> {
    let dispatched = queue
        .dispatch_pending(state)
        .map_err(|_| refused("Wayland dispatch failed"))?;
    if state.cancel.is_cancelled() {
        return Err(refused("lock state changed"));
    }
    connection
        .flush()
        .map_err(|_| refused("Wayland flush failed"))?;
    if dispatched > 0 {
        return Ok(());
    }
    let Some(read) = connection.prepare_read() else {
        return Ok(());
    };
    let mut readiness = socket
        .readable()
        .await
        .map_err(|_| refused("Wayland readiness failed"))?;
    let result = read.read();
    readiness.clear_ready();
    match result {
        Ok(_) => {}
        Err(wayland_client::backend::WaylandError::Io(error))
            if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(_) => return Err(refused("compositor disconnected")),
    }
    queue
        .dispatch_pending(state)
        .map_err(|_| refused("Wayland dispatch failed"))?;
    if state.cancel.is_cancelled() {
        return Err(refused("lock state changed"));
    }
    Ok(())
}

pub struct LockWatch {
    task: tokio::task::JoinHandle<()>,
    checkpoints: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
    cancel: Cancellation,
    pub locked: bool,
}
impl LockWatch {
    pub async fn start(uid: u32, anchor_pid: u32, cancel: Cancellation) -> zbus::Result<Self> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let stream = connect(&socket_path(uid, anchor_pid)?, uid)?;
            let connection = Connection::from_socket(stream).map_err(|_| refused("Wayland connection failed"))?;
            let fd = unsafe { libc::fcntl(connection.as_fd().as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if fd < 0 { return Err(refused("Wayland poll descriptor unavailable")); }
            let socket = AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd) }).map_err(|_| refused("Wayland monitor unavailable"))?;
            let mut queue = connection.new_event_queue();
            let qh = queue.handle();
            connection.display().get_registry(&qh, ());
            let mut state = State { locked: None, registered: false, synchronized: 0, cancel: cancel.clone() };
            while !state.registered || state.synchronized < 1 { pump(&connection, &mut queue, &mut state, &socket).await?; }
            let locked = state.initial()?;
            state.locked = Some(locked);
            let (checkpoints, mut requests) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
            let guard_cancel = cancel.clone();
            Ok(Self {
                task: tokio::spawn(async move {
                    let mut generation = 1_u64;
                    loop {
                        let result = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            result = pump(&connection, &mut queue, &mut state, &socket) => result,
                            request = requests.recv() => {
                                let Some(ack) = request else { return; };
                                generation += 1;
                                connection.display().sync(&qh, generation);
                                let result = async {
                                    while state.synchronized < generation {
                                        tokio::select! {
                                            _ = cancel.cancelled() => return Err(refused("request revoked")),
                                            result = pump(&connection, &mut queue, &mut state, &socket) => result?,
                                        }
                                    }
                                    Ok::<(), zbus::Error>(())
                                }.await;
                                if result.is_ok() && !cancel.is_cancelled() { let _ = ack.send(()); }
                                result
                            }
                        };
                        if result.is_err() { cancel.cancel(); return; }
                    }
                }),
                checkpoints,
                cancel: guard_cancel,
                locked,
            })
        }).await.map_err(|_| refused("setup timed out"))?
    }
    pub async fn checkpoint(&self) -> zbus::Result<()> {
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            if self.cancel.is_cancelled() {
                return Err(refused("request revoked"));
            }
            let (ack, received) = tokio::sync::oneshot::channel();
            self.checkpoints
                .send(ack)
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
impl Drop for LockWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initial_state_and_duplicates_do_not_revoke_transitions_latch() {
        let cancel = Cancellation::new();
        let mut state = State {
            locked: None,
            registered: false,
            synchronized: 0,
            cancel: cancel.clone(),
        };
        state.update(false);
        state.update(false);
        assert!(!cancel.is_cancelled());
        state.update(true);
        state.update(false);
        assert!(cancel.is_cancelled());
    }
    #[test]
    fn absence_of_initial_event_requires_registered_server_fence() {
        let cancel = Cancellation::new();
        let mut state = State {
            locked: None,
            registered: false,
            synchronized: 0,
            cancel,
        };
        assert!(state.initial().is_err());
        state.registered = true;
        assert!(state.initial().is_err());
        state.synchronized = 1;
        assert!(!state.initial().unwrap());
        state.update(true);
        assert!(state.initial().unwrap());
    }
    #[test]
    fn display_must_be_one_runtime_basename() {
        assert!(display_name(b"wayland-1"));
        for value in [
            b"".as_slice(),
            b"/tmp/wayland-0",
            b"../wayland-0",
            b"..",
            b"wayland-0\0x",
        ] {
            assert!(!display_name(value));
        }
    }
}
