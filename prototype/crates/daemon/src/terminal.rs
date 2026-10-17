// SPDX-License-Identifier: LGPL-2.1-or-later
//! Kernel-bound local terminal provenance; no environment or Display fallback.
// Fprintd compatibility/protocol reference: Joshua Grisham's !547 and !232.
use std::{
    collections::HashSet,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalBinding {
    pub requester_pid: u32,
    pub requester_start: u64,
    pub terminal_pid: u32,
    pub terminal_start: u64,
    pub label: &'static str,
    uid: u32,
    processes: Vec<Process>,
    master: Master,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    pid: u32,
    parent: u32,
    group: i32,
    session: u32,
    tty: i64,
    foreground: i32,
    start: u64,
    uid: u32,
    credentials: [u32; 4],
    name: String,
    executable: PathBuf,
    executable_device: u64,
    executable_inode: u64,
    mount_namespace: (u64, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Master {
    fd: u32,
    device: u64,
    inode: u64,
    index: u32,
}

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("terminal request refused: {reason}"))
}

fn bounded(path: &Path, maximum: usize) -> zbus::Result<String> {
    let mut value = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(maximum as u64 + 1).read_to_string(&mut value))
        .map_err(|_| refused("kernel process evidence unavailable"))?;
    if value.len() > maximum {
        return Err(refused("kernel process evidence exceeded bound"));
    }
    Ok(value)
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
    let field = |index: usize| {
        fields
            .get(index)
            .ok_or_else(|| refused("incomplete process stat"))
    };
    let invalid = || refused("invalid process stat fields");
    if matches!(*field(0)?, "Z" | "X" | "x") {
        return Err(refused("request process has exited"));
    }
    Ok(Process {
        pid,
        parent: field(1)?.parse().map_err(|_| invalid())?,
        group: field(2)?.parse().map_err(|_| invalid())?,
        session: field(3)?.parse().map_err(|_| invalid())?,
        tty: field(4)?.parse().map_err(|_| invalid())?,
        foreground: field(5)?.parse().map_err(|_| invalid())?,
        start: field(19)?.parse().map_err(|_| invalid())?,
        uid: 0,
        credentials: [0; 4],
        name: name.into(),
        executable: PathBuf::new(),
        executable_device: 0,
        executable_inode: 0,
        mount_namespace: (0, 0),
    })
}

fn process(root: &Path, pid: u32) -> zbus::Result<Process> {
    let path = root.join(pid.to_string());
    let mut value = parse_stat(&bounded(&path.join("stat"), 16384)?, pid)?;
    if value.start == 0 {
        return Err(refused("invalid process start time"));
    }
    let status = bounded(&path.join("status"), 16384)?;
    let mut uid_lines = status.lines().filter_map(|line| line.strip_prefix("Uid:"));
    let ids: Vec<u32> = uid_lines
        .next()
        .ok_or_else(|| refused("process UID missing"))?
        .split_whitespace()
        .map(|id| id.parse().map_err(|_| refused("invalid process UID")))
        .collect::<zbus::Result<_>>()?;
    if uid_lines.next().is_some() || ids.len() != 4 {
        return Err(refused("ambiguous process credentials"));
    }
    value.uid = ids[0];
    value.credentials.copy_from_slice(&ids);
    value.executable = std::fs::read_link(path.join("exe"))
        .map_err(|_| refused("process executable unavailable"))?;
    let metadata = std::fs::metadata(path.join("exe"))
        .map_err(|_| refused("process executable identity unavailable"))?;
    value.executable_device = metadata.dev();
    value.executable_inode = metadata.ino();
    let namespace = std::fs::metadata(path.join("ns/mnt"))
        .map_err(|_| refused("process mount namespace unavailable"))?;
    value.mount_namespace = (namespace.dev(), namespace.ino());
    Ok(value)
}

fn blocked(value: &Process) -> bool {
    // The positive tty/session/master proof is authoritative. These checks
    // additionally reject known remote/multiplexer ancestors, including SSH
    // attached to an otherwise local tmux server. No tmux client data is trusted.
    let names = [
        "ssh",
        "sshd",
        "sshd-session",
        "sshd-auth",
        "dropbear",
        "tmux",
        "screen",
    ];
    names.contains(&value.name.as_str())
        || value
            .executable
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| names.contains(&name))
}

fn pty_index(tty: i64) -> Option<u32> {
    // /proc/PID/stat uses Linux new_encode_dev, possibly printed signed.
    let encoded = u32::try_from(tty)
        .or_else(|_| i32::try_from(tty).map(|v| v as u32))
        .ok()?;
    let major = (encoded >> 8) & 0xfff;
    let minor = (encoded & 0xff) | ((encoded >> 12) & 0xfff00);
    match major {
        136 if minor < 1 << 20 => Some(minor),
        137..=143 if minor <= 255 => Some((major - 136) * 256 + minor),
        _ => None,
    }
}

fn master_index(info: &str) -> zbus::Result<Option<u32>> {
    let mut fields = info
        .lines()
        .filter_map(|line| line.strip_prefix("tty-index:"));
    let Some(value) = fields.next() else {
        return Ok(None);
    };
    let index = value
        .trim()
        .parse::<u32>()
        .map_err(|_| refused("invalid PTY master index"))?;
    if fields.next().is_some() || index >= 1 << 20 {
        return Err(refused("ambiguous PTY master index"));
    }
    Ok(Some(index))
}

fn mount_id(info: &str) -> zbus::Result<u64> {
    let mut ids = info.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let id = ids
        .next()
        .and_then(|id| id.trim().parse::<u64>().ok())
        .filter(|id| *id != 0)
        .ok_or_else(|| refused("PTY master mount ID unavailable"))?;
    if ids.next().is_some() {
        return Err(refused("ambiguous PTY master mount ID"));
    }
    Ok(id)
}

fn devtmpfs_pair(
    root: &Path,
    terminal: u32,
    requester: u32,
    (fd, index): (u32, u32),
    slave_device: u64,
    master: &std::fs::Metadata,
    info: &str,
) -> zbus::Result<bool> {
    use std::os::fd::AsRawFd;
    let path = root.join(terminal.to_string());
    let namespace = |pid| {
        std::fs::metadata(root.join(format!("{pid}/ns/mnt")))
            .map(|m| (m.dev(), m.ino()))
            .map_err(|_| refused("terminal mount namespace unavailable"))
    };
    // Only root can change the host mount topology. Do not infer an open
    // master's allocation from mutable paths in an unprivileged mount tree.
    let initial = namespace(1)?;
    if namespace(terminal)? != initial || namespace(requester)? != initial {
        return Err(refused(
            "devtmpfs PTY master is outside the host mount namespace",
        ));
    }
    let node = path.join("root/dev/ptmx");
    for directory in [path.join("root/dev"), path.join("root/dev/pts")] {
        let m = std::fs::symlink_metadata(directory)
            .map_err(|_| refused("PTY mount path unavailable"))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(refused("PTY mount path is not root protected"));
        }
    }
    let m = std::fs::symlink_metadata(&node).map_err(|_| refused("host ptmx node unavailable"))?;
    if !m.file_type().is_char_device()
        || m.uid() != 0
        || m.rdev() != master.rdev()
        || (m.dev(), m.ino()) != (master.dev(), master.ino())
        || std::fs::read_link(path.join(format!("fd/{fd}")))
            .ok()
            .as_deref()
            != Some(Path::new("/dev/ptmx"))
    {
        return Ok(false);
    }
    // O_PATH never opens the character driver or allocates another PTY.
    // Its fdinfo pins the exact vfsmount, which st_dev/inode cannot identify
    // across namespace clones. Kernel devpts_acquire resolves sibling `pts`
    // from this master file's exact f_path (Linux >= 4.7).
    let node = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(node)
        .map_err(|_| refused("host ptmx mount unavailable"))?;
    if node
        .metadata()
        .map(|m| (m.dev(), m.ino(), m.rdev()))
        .map_err(|_| refused("host ptmx identity unavailable"))?
        != (master.dev(), master.ino(), master.rdev())
    {
        return Err(refused("host ptmx node changed"));
    }
    let node_info = bounded(
        &root.join(format!("self/fdinfo/{}", node.as_raw_fd())),
        4096,
    )?;
    let info_path = path.join(format!("fdinfo/{fd}"));
    if mount_id(info)? != mount_id(&node_info)? {
        return Ok(false);
    }
    let pts = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path.join("root/dev/pts"))
        .map_err(|_| refused("host devpts unavailable"))?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live O_PATH descriptor, correctly sized output; read only on success.
    if unsafe { libc::fstatfs(pts.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(refused("host devpts filesystem unavailable"));
    }
    // SAFETY: fstatfs initialized the structure above.
    if unsafe { filesystem.assume_init() }.f_type != libc::DEVPTS_SUPER_MAGIC {
        return Ok(false);
    }
    let slave = std::fs::metadata(path.join(format!("root/dev/pts/{index}")))
        .map_err(|_| refused("paired PTY slave unavailable"))?;
    let prompt = std::fs::metadata(root.join(format!("{requester}/fd/2")))
        .map_err(|_| refused("visible prompt channel unavailable"))?;
    let identity = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.rdev());
    if pts
        .metadata()
        .map_err(|_| refused("host devpts identity unavailable"))?
        .dev()
        != slave_device
        || identity(&slave) != identity(&prompt)
        || slave.dev() != slave_device
    {
        return Ok(false);
    }
    let after = std::fs::metadata(path.join(format!("fd/{fd}")))
        .map_err(|_| refused("PTY master changed"))?;
    if identity(&after) != identity(master)
        || bounded(&info_path, 4096)? != info
        || namespace(terminal)? != initial
        || namespace(requester)? != initial
        || std::fs::read_link(path.join(format!("fd/{fd}")))
            .ok()
            .as_deref()
            != Some(Path::new("/dev/ptmx"))
    {
        return Err(refused("PTY mount evidence changed"));
    }
    Ok(true)
}

fn master(
    root: &Path,
    terminal: u32,
    index: u32,
    slave_device: u64,
    requester: u32,
) -> zbus::Result<Master> {
    master_mode(root, terminal, index, slave_device, requester, false)
}

fn master_mode(
    root: &Path,
    terminal: u32,
    index: u32,
    slave_device: u64,
    requester: u32,
    multiple: bool,
) -> zbus::Result<Master> {
    let namespace = |pid| {
        std::fs::metadata(root.join(format!("{pid}/ns/mnt")))
            .map(|m| (m.dev(), m.ino()))
            .map_err(|_| refused("terminal mount namespace unavailable"))
    };
    if namespace(terminal)? != namespace(requester)? {
        return Err(refused("terminal and requester mount namespaces differ"));
    }
    let path = root.join(terminal.to_string());
    let mut result = None;
    for (count, entry) in std::fs::read_dir(path.join("fd"))
        .map_err(|_| refused("terminal descriptor evidence unavailable"))?
        .enumerate()
    {
        if count >= 4096 {
            return Err(refused("terminal descriptor count exceeded bound"));
        }
        let entry = entry.map_err(|_| refused("terminal descriptor changed"))?;
        let fd = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .ok_or_else(|| refused("invalid terminal descriptor"))?;
        // An unrelated descriptor can be closed concurrently. A matching
        // master is validated again below and the entire binding is reread.
        let Ok(metadata) = std::fs::metadata(entry.path()) else {
            continue;
        };
        if !metadata.file_type().is_char_device()
            || libc::major(metadata.rdev()) != 5
            || libc::minor(metadata.rdev()) != 2
        {
            continue;
        }
        let info = bounded(&path.join("fdinfo").join(fd.to_string()), 4096)?;
        let paired = metadata.dev() == slave_device
            || devtmpfs_pair(
                root,
                terminal,
                requester,
                (fd, index),
                slave_device,
                &metadata,
                &info,
            )?;
        if !paired && !multiple {
            return Err(refused(
                "kitty PTY master belongs to a different devpts instance",
            ));
        }
        let actual_index =
            master_index(&info)?.ok_or_else(|| refused("PTY master index unavailable"))?;
        if actual_index != index && !multiple {
            // A compositor window PID cannot distinguish kitty's tabs or its
            // multiple windows. Refuse that ambiguity until a trusted mapping
            // binds this exact PTY to the compositor's active window.
            return Err(refused(
                "kitty owns multiple PTYs; active tab cannot be proven",
            ));
        }
        if actual_index == index && paired {
            let candidate = Master {
                fd,
                device: metadata.dev(),
                inode: metadata.ino(),
                index,
            };
            if std::fs::metadata(entry.path())
                .ok()
                .map(|m| (m.dev(), m.ino(), m.rdev()))
                != Some((metadata.dev(), metadata.ino(), metadata.rdev()))
                || bounded(&path.join("fdinfo").join(fd.to_string()), 4096)? != info
                || namespace(terminal)? != namespace(requester)?
            {
                return Err(refused("PTY master evidence changed"));
            }
            // A duplicate same-master descriptor is fine; pin the lowest FD.
            if result
                .as_ref()
                .is_none_or(|old: &Master| candidate.fd < old.fd)
            {
                result = Some(candidate);
            }
        }
    }
    result.ok_or_else(|| refused("kitty does not own the requesting PTY master"))
}

fn prompt_device(root: &Path, requester: u32, index: u32) -> zbus::Result<u64> {
    let metadata = std::fs::metadata(root.join(requester.to_string()).join("fd/2"))
        .map_err(|_| refused("visible prompt channel unavailable"))?;
    let major = libc::major(metadata.rdev());
    let minor = libc::minor(metadata.rdev());
    let encoded = (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    if !metadata.file_type().is_char_device() || pty_index(i64::from(encoded)) != Some(index) {
        return Err(refused("sudo prompt is not on the requesting terminal"));
    }
    Ok(metadata.dev())
}

fn root_executable(path: &Path) -> zbus::Result<std::fs::Metadata> {
    for entry in [Path::new("/usr"), Path::new("/usr/bin"), path] {
        let metadata = std::fs::symlink_metadata(entry)
            .map_err(|_| refused("trusted desktop executable unavailable"))?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.file_type().is_symlink()
        {
            return Err(refused("desktop executable path is not root protected"));
        }
    }
    let metadata =
        std::fs::metadata(path).map_err(|_| refused("trusted desktop executable unavailable"))?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(refused("desktop binary is not an executable file"));
    }
    Ok(metadata)
}

pub(crate) fn trusted_process(pid: u32, uid: u32, executable: &Path) -> zbus::Result<u64> {
    let binary = root_executable(executable)?;
    let value = process(Path::new("/proc"), pid)?;
    if value.executable != executable
        || value.credentials != [uid; 4]
        || value.executable_device != binary.dev()
        || value.executable_inode != binary.ino()
    {
        return Err(refused(
            "desktop process has no trusted executable identity",
        ));
    }
    Ok(value.start)
}

fn topology(processes: &[Process], uid: u32, executable: (u64, u64)) -> zbus::Result<(usize, u32)> {
    let request = processes
        .first()
        .ok_or_else(|| refused("request process missing"))?;
    let index = pty_index(request.tty).ok_or_else(|| refused("request has no kernel PTY"))?;
    if request.group <= 0 || request.group != request.foreground || request.session <= 1 {
        return Err(refused("request is not the foreground PTY operation"));
    }
    if processes
        .iter()
        .any(|value| blocked(value) || value.credentials.iter().any(|id| *id != uid && *id != 0))
    {
        return Err(refused("remote, multiplexer or foreign process ancestry"));
    }
    let leader = processes
        .iter()
        .position(|value| value.pid == request.session)
        .ok_or_else(|| refused("PTY session leader is outside request ancestry"))?;
    let session = &processes[leader];
    if session.credentials != [uid; 4]
        || session.session != session.pid
        || session.tty != request.tty
    {
        return Err(refused("PTY session leader identity differs"));
    }
    if processes[..=leader]
        .iter()
        .any(|value| value.session != request.session || value.tty != request.tty)
    {
        return Err(refused("request crossed a terminal/session boundary"));
    }
    let terminal = processes
        .iter()
        .enumerate()
        .skip(leader + 1)
        .find(|(_, value)| {
            value.executable == Path::new("/usr/bin/kitty")
                && (value.executable_device, value.executable_inode) == executable
                && value.uid == uid
                && value.credentials == [uid; 4]
        })
        .map(|(position, _)| position)
        .ok_or_else(|| refused("no trusted kitty ancestor owns this request"))?;
    // Shell session leaders are direct children of their PTY-owning emulator.
    // Unknown relays cannot borrow a kitty ancestor elsewhere in the tree.
    if terminal != leader + 1 {
        return Err(refused("PTY session leader is not a direct kitty child"));
    }
    Ok((terminal, index))
}

fn read_binding(pid: u32, uid: u32) -> zbus::Result<TerminalBinding> {
    if pid <= 1 {
        return Err(refused("invalid requester PID"));
    }
    let kitty = root_executable(Path::new("/usr/bin/kitty"))?;
    let root = Path::new("/proc");
    let mut current = pid;
    let mut seen = HashSet::new();
    let mut processes = Vec::new();
    while current != 1 {
        if current <= 1 || !seen.insert(current) || processes.len() >= 64 {
            return Err(refused("process ancestry unavailable or exceeded bound"));
        }
        let value = process(root, current)?;
        current = value.parent;
        processes.push(value);
    }
    let (terminal, index) = topology(&processes, uid, (kitty.dev(), kitty.ino()))?;
    let request = &processes[0];
    let terminal = &processes[terminal];
    Ok(TerminalBinding {
        requester_pid: request.pid,
        requester_start: request.start,
        terminal_pid: terminal.pid,
        terminal_start: terminal.start,
        label: "kitty",
        uid,
        master: master(
            root,
            terminal.pid,
            index,
            prompt_device(root, request.pid, index)?,
            request.pid,
        )?,
        processes,
    })
}

/// PID comes only from kernel D-Bus credentials. Caller must additionally bind
/// `terminal_pid` to its exact active, unlocked, local graphical logind session.
/// The trusted PAM conversation must show the resulting request before arming.
pub fn bind(pid: u32, uid: u32) -> zbus::Result<TerminalBinding> {
    let binding = read_binding(pid, uid)?;
    if read_binding(pid, uid)? != binding {
        return Err(refused("terminal process binding raced"));
    }
    Ok(binding)
}

pub fn recheck(binding: &TerminalBinding) -> zbus::Result<()> {
    if bind(binding.requester_pid, binding.uid)? != *binding {
        return Err(refused("original terminal requester changed"));
    }
    Ok(())
}

/// An actual kernel process the caller must bind to an active local logind seat.
/// UWSM may omit PID membership: the origin policy owns that explicit fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalAnchor {
    pub pid: u32,
    pub start: u64,
    pub uid: u32,
    pub tty: i64,
}

/// One classification for the stock PAM path. No compositor IPC or caller
/// environment participates. A match is committed only after check_identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTerminal {
    pub requester_pid: u32,
    pub requester_start: u64,
    pub label: &'static str,
    /// Actual trusted kitty, independent of PID ordering or tmux server env.
    pub desktop_pid: u32,
    pub anchors: Vec<TerminalAnchor>,
    identities: Vec<Process>,
    tmux: Option<TmuxBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TmuxClient {
    pid: u32,
    uid: u32,
    tty: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TmuxBinding {
    server: Process,
    socket: PathBuf,
    socket_device: u64,
    socket_inode: u64,
    clients: Vec<TmuxClient>,
}

fn remote(value: &Process) -> bool {
    let names = [
        "ssh",
        "sshd",
        "sshd-session",
        "sshd-auth",
        "dropbear",
        "screen",
    ];
    names.contains(&value.name.as_str())
        || value
            .executable
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| names.contains(&n))
}

fn ancestry(root: &Path, pid: u32, uid: u32) -> zbus::Result<Vec<Process>> {
    let mut current = pid;
    let mut seen = HashSet::new();
    let mut values = Vec::new();
    while current != 1 {
        if current <= 1 || !seen.insert(current) || values.len() >= 64 {
            return Err(refused("process ancestry unavailable or exceeded bound"));
        }
        let value = process(root, current)?;
        if remote(&value) || value.credentials.iter().any(|id| *id != uid && *id != 0) {
            return Err(refused(
                "SSH, remote multiplexer or foreign process ancestry",
            ));
        }
        current = value.parent;
        values.push(value);
    }
    if values.is_empty() {
        return Err(refused("request process missing"));
    }
    Ok(values)
}

fn same_binary(value: &Process, path: &Path, binary: &std::fs::Metadata, uid: u32) -> bool {
    value.executable == path
        && value.credentials == [uid; 4]
        && value.executable_device == binary.dev()
        && value.executable_inode == binary.ino()
}

fn foreground_leader(values: &[Process], uid: u32) -> zbus::Result<(usize, u32)> {
    let request = values
        .first()
        .ok_or_else(|| refused("request process missing"))?;
    let index = pty_index(request.tty).ok_or_else(|| refused("request has no kernel PTY"))?;
    if request.group <= 0 || request.group != request.foreground || request.session <= 1 {
        return Err(refused("request is not the foreground PTY operation"));
    }
    let leader = values
        .iter()
        .position(|p| p.pid == request.session)
        .ok_or_else(|| refused("PTY session leader is outside request ancestry"))?;
    let value = &values[leader];
    if value.credentials != [uid; 4]
        || value.session != value.pid
        || values[..=leader]
            .iter()
            .any(|p| p.session != request.session || p.tty != request.tty)
    {
        return Err(refused("request crossed a terminal/session boundary"));
    }
    Ok((leader, index))
}

fn local_kitty(root: &Path, values: &[Process], uid: u32) -> zbus::Result<usize> {
    let (leader, index) = foreground_leader(values, uid)?;
    let position = leader + 1;
    let terminal = values
        .get(position)
        .ok_or_else(|| refused("PTY leader has no emulator"))?;
    let binary = root_executable(Path::new("/usr/bin/kitty"))?;
    if !same_binary(terminal, Path::new("/usr/bin/kitty"), &binary, uid) {
        return Err(refused("PTY leader is not a direct trusted kitty child"));
    }
    master_mode(
        root,
        terminal.pid,
        index,
        prompt_device(root, values[0].pid, index)?,
        values[0].pid,
        true,
    )?;
    Ok(position)
}

fn anchor(value: &Process) -> TerminalAnchor {
    TerminalAnchor {
        pid: value.pid,
        start: value.start,
        uid: value.uid,
        tty: value.tty,
    }
}

fn socket_inodes(root: &Path, pid: u32) -> zbus::Result<HashSet<u64>> {
    let entries = std::fs::read_dir(root.join(pid.to_string()).join("fd"))
        .map_err(|_| refused("tmux descriptors unavailable"))?;
    let mut result = HashSet::new();
    for (count, entry) in entries.enumerate() {
        if count >= 4096 {
            return Err(refused("tmux descriptor count exceeded bound"));
        }
        let entry = entry.map_err(|_| refused("tmux descriptor changed"))?;
        let Ok(link) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let Some(link) = link.to_str() else {
            continue;
        };
        if let Some(number) = link
            .strip_prefix("socket:[")
            .and_then(|n| n.strip_suffix(']'))
        {
            result.insert(
                number
                    .parse()
                    .map_err(|_| refused("invalid tmux socket inode"))?,
            );
        }
    }
    Ok(result)
}

fn listening_path(table: &str, inodes: &HashSet<u64>) -> zbus::Result<PathBuf> {
    let mut result = None;
    for line in table.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 7 {
            return Err(refused("invalid kernel UNIX socket table"));
        }
        let inode = fields[6]
            .parse()
            .map_err(|_| refused("invalid UNIX socket inode"))?;
        if !inodes.contains(&inode) {
            continue;
        }
        let flags =
            u32::from_str_radix(fields[3], 16).map_err(|_| refused("invalid UNIX socket flags"))?;
        if fields[4] != "0001" || flags & 0x10000 == 0 {
            continue;
        }
        if fields.len() != 8 || !fields[7].starts_with('/') || fields[7].len() >= 108 {
            return Err(refused("tmux listening socket path is ambiguous"));
        }
        if result.replace(PathBuf::from(fields[7])).is_some() {
            return Err(refused("tmux has multiple listening sockets"));
        }
    }
    result.ok_or_else(|| refused("tmux listening socket is unavailable"))
}

fn socket_metadata(path: &Path, uid: u32) -> zbus::Result<(u64, u64)> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| refused("tmux socket identity unavailable"))?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid {
        return Err(refused("tmux socket has a foreign owner or type"));
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn tmux_peer(path: &Path, server: &Process) -> zbus::Result<()> {
    use std::os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    };
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: initialized family and bounded, NUL-free pathname for AF_UNIX.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(refused("invalid tmux socket path"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, byte) in address.sun_path.iter_mut().zip(bytes) {
        *target = *byte as libc::c_char;
    }
    // SAFETY: fresh descriptor, owned on success; nonblocking connect cannot wait
    // on a malicious or overloaded user-owned listening backlog.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(refused("tmux peer descriptor unavailable"));
    }
    let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: address covers length initialized bytes.
    if unsafe {
        libc::connect(
            descriptor.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    } != 0
    {
        return Err(refused("tmux server not immediately available"));
    }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: correctly sized writable SO_PEERCRED buffer for a live AF_UNIX FD.
    if unsafe {
        libc::getsockopt(
            descriptor.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut size,
        )
    } != 0
        || size as usize != std::mem::size_of::<libc::ucred>()
        || peer.pid <= 1
        || peer.pid as u32 != server.pid
        || peer.uid != server.uid
    {
        return Err(refused("tmux socket peer differs from original server"));
    }
    Ok(())
}

fn parse_clients(reply: &str, uid: u32) -> zbus::Result<Vec<TmuxClient>> {
    let mut clients = Vec::new();
    let mut pids = HashSet::new();
    for line in reply.lines() {
        if clients.len() >= 64 {
            return Err(refused("tmux client count exceeded bound"));
        }
        let fields: Vec<_> = line.split('|').collect();
        if fields.len() != 4 || fields[3] != "0" {
            return Err(refused(
                "tmux client is malformed or has no physical terminal",
            ));
        }
        let pid = fields[0]
            .parse()
            .map_err(|_| refused("invalid tmux client PID"))?;
        let actual_uid = fields[1]
            .parse()
            .map_err(|_| refused("invalid tmux client UID"))?;
        let index = fields[2]
            .strip_prefix("/dev/pts/")
            .and_then(|v| v.parse::<u32>().ok());
        if pid <= 1
            || actual_uid != uid
            || index.is_none_or(|v| v >= 1 << 20)
            || !pids.insert(pid)
            || fields[2] != format!("/dev/pts/{}", index.unwrap())
        {
            return Err(refused("tmux client has no exact local PTY identity"));
        }
        clients.push(TmuxClient {
            pid,
            uid: actual_uid,
            tty: fields[2].into(),
        });
    }
    if clients.is_empty() {
        return Err(refused("tmux session has no attached local clients"));
    }
    clients.sort_by_key(|client| client.pid);
    Ok(clients)
}

fn list_clients(binding: &TmuxBinding) -> zbus::Result<Vec<TmuxClient>> {
    use std::{
        io::ErrorKind,
        os::fd::AsRawFd,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    if socket_metadata(&binding.socket, binding.server.uid)?
        != (binding.socket_device, binding.socket_inode)
    {
        return Err(refused("tmux listening socket changed"));
    }
    tmux_peer(&binding.socket, &binding.server)?;
    root_executable(Path::new("/usr/bin/tmux"))?;
    let mut command = Command::new("/usr/bin/tmux");
    command
        .args(["-N", "-S"])
        .arg(&binding.socket)
        .args([
            "list-clients",
            "-F",
            "#{client_pid}|#{client_uid}|#{client_tty}|#{?client_control_mode,1,0}",
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::query_child::credentials(&mut command, binding.server.uid)
        .map_err(|_| refused("tmux query cannot assume target account"))?;
    let mut child = command
        .spawn()
        .map_err(|_| refused("tmux client query unavailable"))?;
    let result = (|| {
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| refused("tmux query pipe unavailable"))?;
        // SAFETY: fcntl updates only this newly created owned pipe descriptor.
        if unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(refused("tmux query pipe mode unavailable"));
        }
        let deadline = Instant::now() + crate::query_child::STATUS_TIMEOUT;
        let mut bytes = Vec::new();
        let mut exited = None;
        let mut eof = false;
        loop {
            let mut buffer = [0_u8; 4096];
            loop {
                match output.read(&mut buffer) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(count) => {
                        if bytes.len() + count > 16384 {
                            return Err(refused("tmux client query exceeded bound"));
                        }
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return Err(refused("tmux client query failed")),
                }
            }
            if exited.is_none() {
                exited = child
                    .try_wait()
                    .map_err(|_| refused("tmux query status unavailable"))?;
            }
            if let Some(status) = exited
                && eof
            {
                if !status.success() {
                    return Err(refused("tmux client query was refused"));
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err(refused("tmux client query timed out"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| refused("invalid tmux client query encoding"))?;
        parse_clients(text, binding.server.uid)
    })();
    // Reap on every path. A stopped or malicious server cannot leave a child.
    let _ = child.kill();
    let _ = child.wait();
    if socket_metadata(&binding.socket, binding.server.uid)?
        != (binding.socket_device, binding.socket_inode)
    {
        return Err(refused("tmux listening socket changed during query"));
    }
    result
}

/// Classify a direct kitty request, or a tmux pane whose EVERY attached client
/// is a foreground local kitty process. Multiple kitty tabs/PTYS are supported.
/// No TMUX, DISPLAY, SSH_* or other caller environment is read.
pub fn classify(pid: u32, uid: u32) -> zbus::Result<LocalTerminal> {
    classify_at(Path::new("/proc"), pid, uid)
}

fn classify_at(root: &Path, pid: u32, uid: u32) -> zbus::Result<LocalTerminal> {
    let values = ancestry(root, pid, uid)?;
    let request = values[0].clone();
    let mut result = LocalTerminal {
        requester_pid: pid,
        requester_start: request.start,
        label: "kitty",
        desktop_pid: 0,
        anchors: Vec::new(),
        identities: values.clone(),
        tmux: None,
    };
    let (leader, index) = foreground_leader(&values, uid)?;
    let owner = values
        .get(leader + 1)
        .ok_or_else(|| refused("PTY owner unavailable"))?;
    if owner.executable == Path::new("/usr/bin/tmux") {
        let binary = root_executable(Path::new("/usr/bin/tmux"))?;
        if !same_binary(owner, Path::new("/usr/bin/tmux"), &binary, uid) {
            return Err(refused("tmux server executable identity differs"));
        }
        master_mode(
            root,
            owner.pid,
            index,
            prompt_device(root, pid, index)?,
            pid,
            true,
        )?;
        let socket = listening_path(
            &bounded(&root.join("net/unix"), 1 << 20)?,
            &socket_inodes(root, owner.pid)?,
        )?;
        // The daemon has PrivateTmp/ProtectHome. Resolve the listening name in
        // the authenticated server's own mount namespace, never its environment.
        // PID/start and SO_PEERCRED are pinned before and after the query.
        let socket = root.join(owner.pid.to_string()).join("root").join(
            socket
                .strip_prefix("/")
                .map_err(|_| refused("tmux socket is not absolute"))?,
        );
        let (socket_device, socket_inode) = socket_metadata(&socket, uid)?;
        let mut tmux = TmuxBinding {
            server: owner.clone(),
            socket,
            socket_device,
            socket_inode,
            clients: Vec::new(),
        };
        tmux.clients = list_clients(&tmux)?;
        for client in &tmux.clients {
            let chain = ancestry(root, client.pid, uid)?;
            let actual = &chain[0];
            if !same_binary(actual, Path::new("/usr/bin/tmux"), &binary, uid)
                || pty_index(actual.tty).map(|v| format!("/dev/pts/{v}"))
                    != Some(client.tty.clone())
            {
                return Err(refused("tmux client report differs from kernel identity"));
            }
            let kitty = local_kitty(root, &chain, uid)?;
            if result.desktop_pid == 0 {
                result.desktop_pid = chain[kitty].pid;
            }
            result.anchors.push(anchor(actual));
            result.anchors.push(anchor(&chain[kitty]));
            for value in chain {
                if !result.identities.iter().any(|p| p.pid == value.pid) {
                    result.identities.push(value);
                }
            }
        }
        result.label = "kitty via local tmux";
        result.tmux = Some(tmux);
    } else {
        let terminal = local_kitty(root, &values, uid)?;
        result.desktop_pid = values[terminal].pid;
        result.anchors.push(anchor(&values[terminal]));
    }
    result.anchors.sort_by_key(|p| p.pid);
    result.anchors.dedup_by_key(|p| p.pid);
    // Close PID/exec/PTY races after the single complete classification. Tmux
    // list itself is queried once here and once at the final match boundary.
    check_processes_at(root, &result)?;
    Ok(result)
}

fn check_processes(binding: &LocalTerminal) -> zbus::Result<()> {
    check_processes_at(Path::new("/proc"), binding)
}

fn check_processes_at(root: &Path, binding: &LocalTerminal) -> zbus::Result<()> {
    for expected in &binding.identities {
        let actual = process(root, expected.pid)?;
        if actual != *expected {
            return Err(refused("original terminal process identity changed"));
        }
    }
    Ok(())
}

/// Final cheap identity check, without ancestry classification or compositor
/// exchanges. A tmux attachment change cancels this operation; start a new one.
pub fn check_identity(binding: &LocalTerminal) -> zbus::Result<()> {
    check_processes(binding)?;
    if let Some(tmux) = &binding.tmux {
        if list_clients(tmux)? != tmux.clients {
            return Err(refused("tmux attached clients changed during request"));
        }
        // Catch client exit/reuse while the bounded final list was returned.
        check_processes(binding)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::fs::symlink};

    // Real PTYs belong to this whole test process. The legacy strict master
    // check must not observe a concurrent fixture's unrelated descriptor.
    static PTY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn local() -> Vec<Process> {
        let mut request = parse_stat(
            "30 (sudo) S 20 30 20 34817 30 0 0 0 0 0 0 0 0 0 0 0 0 0 130",
            30,
        )
        .unwrap();
        request.executable = "/usr/bin/sudo".into();
        request.credentials = [1000, 0, 0, 0]; // setuid sudo before authentication.
        let mut shell = request.clone();
        shell.pid = 20;
        shell.parent = 10;
        shell.group = 20;
        shell.uid = 1000;
        shell.credentials = [1000; 4];
        shell.name = "bash".into();
        shell.executable = "/usr/bin/bash".into();
        let mut kitty = shell.clone();
        kitty.pid = 10;
        kitty.parent = 1;
        kitty.session = 10;
        kitty.tty = 0;
        kitty.name = "kitty".into();
        kitty.executable = "/usr/bin/kitty".into();
        kitty.executable_device = 33;
        kitty.executable_inode = 5;
        vec![request, shell, kitty]
    }

    #[test]
    fn mount_ids_are_unique_bounded_kernel_evidence() {
        assert_eq!(mount_id("pos: 0\nmnt_id: 42\n").unwrap(), 42);
        for bad in [
            "",
            "mnt_id: 0",
            "mnt_id: x",
            "mnt_id: 1\nmnt_id: 1",
            "mnt_id: 18446744073709551616",
        ] {
            assert!(mount_id(bad).is_err());
        }
    }

    #[test]
    #[ignore = "fresh PTY on host devtmpfs node; no root, buses or USB; run alone"]
    fn kernel_devtmpfs_master_pairing_and_refusals() {
        let _pty_guard = PTY_TEST_LOCK.lock().unwrap();
        assert!(!std::fs::symlink_metadata("/dev/ptmx").unwrap().is_symlink());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let mut index: libc::c_uint = 0;
        let unlock: libc::c_int = 0;
        // SAFETY: newly allocated test PTY and correctly sized ioctl buffers.
        assert_eq!(
            unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGPTN, &mut index) },
            0
        );
        assert_eq!(
            unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCSPTLCK, &unlock) },
            0
        );
        let slave = std::fs::metadata(format!("/dev/pts/{index}")).unwrap();
        assert_ne!(file.metadata().unwrap().dev(), slave.dev());
        let root = std::env::temp_dir().join(format!("egis-devtmpfs-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        symlink("/proc/self", root.join("self")).unwrap();
        for pid in [1, 10, 30] {
            let path = root.join(pid.to_string());
            std::fs::create_dir_all(path.join("ns")).unwrap();
            std::fs::create_dir_all(path.join("fdinfo")).unwrap();
            std::fs::create_dir_all(path.join("fd")).unwrap();
            symlink("/proc/self/ns/mnt", path.join("ns/mnt")).unwrap();
            symlink("/", path.join("root")).unwrap();
        }
        symlink("/dev/ptmx", root.join("10/fd/5")).unwrap();
        symlink(format!("/dev/pts/{index}"), root.join("30/fd/2")).unwrap();
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).unwrap();
        std::fs::write(root.join("10/fdinfo/5"), &info).unwrap();
        let check = |index, device, multiple| master_mode(&root, 10, index, device, 30, multiple);
        assert!(check(index, slave.dev(), false).is_ok());
        assert!(check(index, slave.dev(), true).is_ok());
        assert!(check(index, slave.dev().wrapping_add(1), false).is_err());
        assert!(check(index + 1, slave.dev(), false).is_err());
        assert!(check(index + 1, slave.dev(), true).is_err());
        // A foreign namespace mount can have the same node device/inode.
        let wrong_mount = info
            .lines()
            .map(|line| {
                if line.starts_with("mnt_id:") {
                    format!("mnt_id: {}", mount_id(&info).unwrap() + 1)
                } else {
                    line.into()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(root.join("10/fdinfo/5"), wrong_mount).unwrap();
        assert!(check(index, slave.dev(), false).is_err());
        // A replaced FD with the same node/index must not borrow an earlier
        // successful pairing snapshot when only its mount ID has changed.
        assert!(
            devtmpfs_pair(
                &root,
                10,
                30,
                (5, index),
                slave.dev(),
                &file.metadata().unwrap(),
                &info
            )
            .is_err()
        );
        std::fs::write(root.join("10/fdinfo/5"), &info).unwrap();
        std::fs::remove_file(root.join("30/ns/mnt")).unwrap();
        symlink("/proc/self/ns/user", root.join("30/ns/mnt")).unwrap();
        assert!(check(index, slave.dev(), false).is_err());
        std::fs::remove_file(root.join("30/ns/mnt")).unwrap();
        symlink("/proc/self/ns/mnt", root.join("30/ns/mnt")).unwrap();
        symlink("/dev/ptmx", root.join("10/fd/6")).unwrap();
        std::fs::write(
            root.join("10/fdinfo/6"),
            info.replace(
                &format!("tty-index:\t{index}"),
                &format!("tty-index:\t{}", index + 1),
            ),
        )
        .unwrap();
        assert!(check(index, slave.dev(), false).is_err());
        // The stock classifier deliberately permits other tabs, but must find
        // this exact paired PTY; the legacy strict classifier rejects ambiguity.
        assert!(check(index, slave.dev(), true).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stock_client_list_requires_every_attached_physical_client() {
        let value = parse_clients("30|1000|/dev/pts/1|0\n20|1000|/dev/pts/2|0\n", 1000).unwrap();
        assert_eq!(value.iter().map(|p| p.pid).collect::<Vec<_>>(), [20, 30]);
        for bad in [
            "",
            "30|1000|/dev/pts/1|1\n",
            "30|2000|/dev/pts/1|0\n",
            "1|1000|/dev/pts/1|0\n",
            "30|1000|/dev/pts/01|0\n",
            "30|1000|/dev/tty1|0\n",
            "30|1000|/dev/pts/1|0|extra\n",
            "30|1000|/dev/pts/1|0\n30|1000|/dev/pts/1|0\n",
            "30|1000|/dev/pts/1048576|0\n",
            "x|1000|/dev/pts/1|0\n",
        ] {
            assert!(parse_clients(bad, 1000).is_err(), "{bad:?}");
        }
        assert!(parse_clients(&"30|1000|/dev/pts/1|0\n".repeat(65), 1000).is_err());
    }

    #[test]
    fn stock_tmux_final_list_detects_attach_detach_reorder_and_remote_client() {
        let initial = parse_clients("30|1000|/dev/pts/1|0\n20|1000|/dev/pts/2|0\n", 1000).unwrap();
        // Ordering is not an identity change; every added, dropped or retargeted
        // client changes the final sorted snapshot and cancels the operation.
        assert_eq!(
            initial,
            parse_clients("20|1000|/dev/pts/2|0\n30|1000|/dev/pts/1|0\n", 1000).unwrap()
        );
        for changed in [
            "20|1000|/dev/pts/2|0\n",
            "30|1000|/dev/pts/1|0\n20|1000|/dev/pts/2|0\n40|1000|/dev/pts/3|0\n",
            "30|1000|/dev/pts/3|0\n20|1000|/dev/pts/2|0\n",
        ] {
            assert_ne!(initial, parse_clients(changed, 1000).unwrap());
        }
    }

    #[test]
    fn stock_tmux_socket_selection_uses_server_inode_not_caller_environment() {
        let table = "Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 00010000 0001 01 20 /tmp/private-tmux\n1: 2 0 00000000 0001 03 30\n";
        assert_eq!(
            listening_path(table, &HashSet::from([20, 30])).unwrap(),
            Path::new("/tmp/private-tmux")
        );
        assert!(listening_path(table, &HashSet::from([30])).is_err());
        for bad in [
            "0: 2 0 00010000 0001 01 20 @abstract",
            "0: 2 0 00010000 0001 01 20 /tmp/with space",
            "0: 2 0 00010000 0001 01 20 /tmp/a\n0: 2 0 00010000 0001 01 21 /tmp/b",
        ] {
            assert!(listening_path(&format!("HEADER\n{bad}\n"), &HashSet::from([20, 21])).is_err());
        }
    }

    #[test]
    fn stock_tmux_clients_use_remote_ancestry_even_when_server_is_detached() {
        // The client's full kernel chain, not the detached server's cgroup,
        // decides locality. A harmless renamed process still has an sshd exe.
        let mut remote_client = local();
        remote_client[0].name = "tmux: client".into();
        remote_client[0].executable = "/usr/bin/tmux".into();
        assert!(!remote(&remote_client[0]));
        remote_client[1].name = "renamed".into();
        remote_client[1].executable = "/usr/bin/sshd-session".into();
        assert!(remote_client.iter().any(remote));
        // No global blanket remote-session refusal is imposed here: an
        // unrelated SSH connection does not mutate this local client chain.
        assert!(!local().iter().any(remote));
    }

    #[test]
    fn stock_request_boundary_refuses_background_headless_and_nested_relays() {
        assert_eq!(foreground_leader(&local(), 1000).unwrap(), (1, 1));
        for change in 0..4 {
            let mut values = local();
            match change {
                0 => values[0].foreground = 999,
                1 => values[0].tty = 0,
                2 => values[0].session = 999,
                _ => values[1].credentials[2] = 2000,
            }
            assert!(foreground_leader(&values, 1000).is_err());
        }
    }

    #[test]
    fn stock_multiple_kitty_tabs_keep_exact_requesting_master() {
        let _pty_guard = PTY_TEST_LOCK.lock().unwrap();
        // Real fresh kernel PTYs, with no display or sensor access.
        let first = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let second = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let mut index: libc::c_uint = 0;
        // SAFETY: valid buffer and fresh PTY descriptor live through ioctl.
        assert_eq!(
            unsafe { libc::ioctl(first.as_raw_fd(), libc::TIOCGPTN, &mut index) },
            0
        );
        let filesystem = first.metadata().unwrap().dev();
        assert!(
            master_mode(
                Path::new("/proc"),
                std::process::id(),
                index,
                filesystem,
                std::process::id(),
                true
            )
            .is_ok()
        );
        assert!(
            master_mode(
                Path::new("/proc"),
                std::process::id(),
                index,
                filesystem + 1,
                std::process::id(),
                true
            )
            .is_err()
        );
        assert!(
            master(
                Path::new("/proc"),
                std::process::id(),
                index,
                filesystem,
                std::process::id()
            )
            .is_err()
        );
        drop(first);
        assert!(
            master_mode(
                Path::new("/proc"),
                std::process::id(),
                index,
                filesystem,
                std::process::id(),
                true
            )
            .is_err()
        );
        drop(second);
    }

    #[test]
    fn stock_socket_peer_is_exact_kernel_server_not_a_borrowed_path() {
        let path = std::env::temp_dir().join(format!("egis-tmux-peer-{}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut server = process(Path::new("/proc"), std::process::id()).unwrap();
        let metadata = socket_metadata(&path, server.uid).unwrap();
        assert_eq!(metadata.1, std::fs::symlink_metadata(&path).unwrap().ino());
        assert!(tmux_peer(&path, &server).is_ok());
        // Drain that probe so the bounded listener's backlog stays available.
        drop(listener.accept().unwrap());
        server.pid += 1;
        assert!(tmux_peer(&path, &server).is_err());
        drop(listener);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    #[ignore = "root-protected executable positive fixture; run in private root namespace"]
    fn stock_full_fake_kitty_classification_and_final_identity() {
        let _pty_guard = PTY_TEST_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!("egis-stock-terminal-{}", std::process::id()));
        let master = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let mut index: libc::c_uint = 0;
        let unlock: libc::c_int = 0;
        // SAFETY: correctly sized scalar buffers for our fresh PTY only.
        assert_eq!(
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut index) },
            0
        );
        assert_eq!(
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) },
            0
        );
        let tty = ((136 << 8) | (index & 0xff) | ((index & !0xff) << 12)) as i64;
        for (pid, parent, group, session, device, foreground, exe) in [
            (30, 20, 30, 20, tty, 30, "/usr/bin/sudo"),
            (20, 10, 20, 20, tty, 30, "/usr/bin/bash"),
            (10, 1, 10, 10, 0, -1, "/usr/bin/kitty"),
        ] {
            let path = root.join(pid.to_string());
            std::fs::create_dir_all(path.join("fd")).unwrap();
            std::fs::create_dir_all(path.join("fdinfo")).unwrap();
            std::fs::create_dir_all(path.join("ns")).unwrap();
            symlink("/proc/self/ns/mnt", path.join("ns/mnt")).unwrap();
            std::fs::write(path.join("stat"), format!("{pid} (fixture) S {parent} {group} {session} {device} {foreground} 0 0 0 0 0 0 0 0 0 0 0 0 0 {}", pid + 100)).unwrap();
            std::fs::write(
                path.join("status"),
                if pid == 30 {
                    "Uid: 1000 0 0 0"
                } else {
                    "Uid: 1000 1000 1000 1000"
                },
            )
            .unwrap();
            symlink(exe, path.join("exe")).unwrap();
            if pid == 10 {
                symlink(
                    format!("/proc/self/fd/{}", master.as_raw_fd()),
                    path.join("fd/5"),
                )
                .unwrap();
                std::fs::write(path.join("fdinfo/5"), format!("tty-index: {index}\n")).unwrap();
            } else {
                symlink(format!("/dev/pts/{index}"), path.join("fd/2")).unwrap();
            }
        }
        let value = classify_at(&root, 30, 1000).unwrap();
        assert_eq!(value.anchors.len(), 1);
        assert_eq!(value.anchors[0].pid, 10);
        assert_eq!(value.label, "kitty");
        assert_eq!(value.desktop_pid, 10);
        check_processes_at(&root, &value).unwrap();
        let value = classify_at(&root, 30, 1000).unwrap();
        // Exec or PID reuse after the original classification must fail.
        std::fs::write(
            root.join("30/stat"),
            format!("30 (fixture) S 20 30 20 {tty} 30 0 0 0 0 0 0 0 0 0 0 0 0 0 999"),
        )
        .unwrap();
        assert!(check_processes_at(&root, &value).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "launches only private tmux and synthetic PTY; run inside Phase7 bwrap"]
    fn stock_private_tmux_query_and_attachment_changes() {
        let _pty_guard = PTY_TEST_LOCK.lock().unwrap();
        use std::{
            os::unix::{net::UnixStream, process::CommandExt},
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let socket =
            std::env::temp_dir().join(format!("egis-tmux-fixture-{}.sock", std::process::id()));
        let master = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let mut index: libc::c_uint = 0;
        let unlock: libc::c_int = 0;
        // SAFETY: only our newly created private PTY is touched.
        assert_eq!(
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut index) },
            0
        );
        assert_eq!(
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) },
            0
        );
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/dev/pts/{index}"))
            .unwrap();
        let fd = slave.as_raw_fd();
        let mut command = Command::new("/usr/bin/tmux");
        command
            .args(["-f", "/dev/null", "-S"])
            .arg(&socket)
            .args(["new-session", "-s", "fixture", "/usr/bin/sleep", "60"])
            .env_clear()
            .env("TERM", "xterm")
            .env("LC_ALL", "C")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        // SAFETY: this forked child acquires only its synthetic controlling PTY;
        // setsid/ioctl are async-signal-safe and fd remains inherited until exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 || libc::ioctl(fd, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut client = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let stream = UnixStream::connect(&socket).unwrap();
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: correctly sized SO_PEERCRED output for our fixture connection.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut size,
                )
            },
            0
        );
        drop(stream);
        let server = process(Path::new("/proc"), peer.pid as u32).unwrap();
        let (socket_device, socket_inode) = socket_metadata(&socket, peer.uid).unwrap();
        let mut binding = TmuxBinding {
            server,
            socket: socket.clone(),
            socket_device,
            socket_inode,
            clients: Vec::new(),
        };
        let diagnostic = Command::new("/usr/bin/tmux")
            .args(["-N", "-S"])
            .arg(&socket)
            .args([
                "list-clients",
                "-F",
                "#{client_pid}|#{client_uid}|#{client_tty}|#{?client_control_mode,1,0}",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        println!(
            "PRIVATE_TMUX_CLIENT_FORMAT={:?}",
            String::from_utf8_lossy(&diagnostic.stdout)
        );
        // Fixture launch completion has no ready protocol; wait for the first
        // attached client, bounded and only inside this isolated integration.
        loop {
            match list_clients(&binding) {
                Ok(value) => {
                    binding.clients = value;
                    break;
                }
                Err(error) => assert!(
                    Instant::now() < deadline,
                    "private tmux failed to attach: {error}"
                ),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(binding.clients.len(), 1);
        assert_eq!(binding.clients[0].pid, client.id());
        assert_eq!(binding.clients[0].tty, format!("/dev/pts/{index}"));
        let path = listening_path(
            &bounded(Path::new("/proc/net/unix"), 1 << 20).unwrap(),
            &socket_inodes(Path::new("/proc"), binding.server.pid).unwrap(),
        )
        .unwrap();
        assert_eq!(path, socket);
        binding.socket = Path::new("/proc")
            .join(binding.server.pid.to_string())
            .join("root")
            .join(socket.strip_prefix("/").unwrap());
        // Reproduce PrivateTmp without a host service: the ordinary path must
        // disappear while the authenticated server's namespace remains usable.
        let private_tmp = Command::new("/usr/bin/bwrap")
            .args(["--ro-bind", "/", "/", "--tmpfs", "/tmp", "--", "/usr/bin/sh", "-c",
                "test ! -e \"$1\" || exit 2; exec /usr/bin/tmux -N -S \"$2\" list-clients -F '#{client_pid}|#{client_uid}|#{client_tty}|#{?client_control_mode,1,0}'", "sh"])
            .arg(&socket)
            .arg(&binding.socket)
            .output()
            .unwrap();
        assert!(private_tmp.status.success(), "{:?}", private_tmp);
        assert_eq!(
            parse_clients(
                std::str::from_utf8(&private_tmp.stdout).unwrap(),
                binding.server.uid
            )
            .unwrap(),
            binding.clients
        );
        assert_eq!(list_clients(&binding).unwrap(), binding.clients);

        let terminal = LocalTerminal {
            requester_pid: client.id(),
            requester_start: 1,
            label: "fixture",
            desktop_pid: client.id(),
            anchors: vec![],
            identities: vec![process(Path::new("/proc"), client.id()).unwrap()],
            tmux: Some(binding.clone()),
        };
        check_identity(&terminal).unwrap();
        // A changed server-provided list must be rejected by the production
        // final check, not just by the comparison helper used by unit tests.
        let mut changed = terminal.clone();
        changed.tmux.as_mut().unwrap().clients[0].tty = "/dev/pts/999".into();
        assert!(check_identity(&changed).is_err());
        client.kill().unwrap();
        client.wait().unwrap();
        let _ = Command::new("/usr/bin/tmux")
            .args(["-N", "-S"])
            .arg(&socket)
            .arg("kill-server")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        // No pid search, host tmux, display, sensor, root or system bus involved.
    }

    #[test]
    fn local_foreground_kitty_sudo_has_exact_leader_and_executable() {
        assert_eq!(topology(&local(), 1000, (33, 5)).unwrap(), (2, 1));
        for (device, inode) in [(34, 5), (33, 6)] {
            assert!(topology(&local(), 1000, (device, inode)).is_err());
        }
        let mut forged = local();
        forged[2].executable = "/home/user/kitty".into();
        assert!(topology(&forged, 1000, (33, 5)).is_err());
    }

    #[test]
    fn ssh_tmux_screen_and_user_service_routes_cannot_borrow_kitty() {
        for name in [
            "sshd",
            "sshd-session",
            "sshd-auth",
            "ssh",
            "dropbear",
            "tmux",
            "screen",
        ] {
            let mut processes = local();
            processes[1].name = name.into();
            assert!(topology(&processes, 1000, (33, 5)).is_err());
            processes[1].name = "renamed".into();
            processes[1].executable = Path::new("/usr/bin").join(name);
            assert!(topology(&processes, 1000, (33, 5)).is_err());
        }
        let mut processes = local();
        processes[0].tty = 0; // systemd-run --user has no controlling terminal.
        assert!(topology(&processes, 1000, (33, 5)).is_err());
        processes = local();
        processes[0].session = 99; // detached SSH-created session.
        assert!(topology(&processes, 1000, (33, 5)).is_err());
    }

    #[test]
    fn background_cross_session_foreign_uid_and_relay_are_denied() {
        for mutation in 0..6 {
            let mut processes = local();
            match mutation {
                0 => processes[0].foreground = 20,
                1 => processes[1].tty = 34818,
                2 => processes[1].credentials[0] = 2000,
                3 => processes[1].session = 19,
                4 => processes[2].uid = 0,
                _ => {
                    let mut relay = processes[1].clone();
                    relay.pid = 15;
                    processes.insert(2, relay);
                }
            }
            assert!(topology(&processes, 1000, (33, 5)).is_err());
        }
    }

    #[test]
    fn kernel_pty_encoding_and_master_fdinfo_are_strict() {
        assert_eq!(pty_index(34817), Some(1));
        assert_eq!(pty_index((136 << 8) | (1 << 20) | 5), Some(261));
        for encoded in [0, 1025, -1, i64::MAX, 5 << 8 | 2] {
            assert_eq!(pty_index(encoded), None);
        }
        assert_eq!(master_index("pos:\t0\ntty-index:\t1\n").unwrap(), Some(1));
        assert_eq!(master_index("pos:\t0\n").unwrap(), None);
        for info in [
            "tty-index: 1\ntty-index: 1",
            "tty-index: -1",
            "tty-index: 1048576",
            "tty-index: remote",
        ] {
            assert!(master_index(info).is_err());
        }
    }

    #[test]
    fn stat_parser_handles_hostile_comm_and_pid_reuse() {
        let stat = "30 (name ) with spaces) S 20 30 20 34817 30 0 0 0 0 0 0 0 0 0 0 0 0 0 130";
        let value = parse_stat(stat, 30).unwrap();
        assert_eq!(value.name, "name ) with spaces");
        assert_eq!(value.start, 130);
        assert!(parse_stat(stat, 31).is_err());
        assert!(parse_stat(&stat.replacen(") S ", ") Z ", 1), 30).is_err());
        assert!(bind(0, 1000).is_err());
        assert!(bind(1, 1000).is_err());
        assert!(bind(u32::MAX, 1000).is_err());
    }

    #[test]
    fn synthetic_proc_preserves_setuid_sudo_and_rejects_malformed_credentials() {
        let root = std::env::temp_dir().join(format!("egis-terminal-proc-{}", std::process::id()));
        let path = root.join("30");
        std::fs::create_dir_all(&path).unwrap();
        let stat = "30 (sudo) S 20 30 20 34817 30 0 0 0 0 0 0 0 0 0 0 0 0 0 130";
        std::fs::write(path.join("stat"), stat).unwrap();
        std::fs::write(path.join("status"), "Name:\tsudo\nUid:\t1000 0 0 0\n").unwrap();
        std::fs::create_dir_all(path.join("ns")).unwrap();
        symlink("/proc/self/ns/mnt", path.join("ns/mnt")).unwrap();
        symlink("/usr/bin/true", path.join("exe")).unwrap();
        let value = process(&root, 30).unwrap();
        std::fs::create_dir_all(path.join("fd")).unwrap();
        symlink("/dev/null", path.join("fd/2")).unwrap();
        assert!(prompt_device(&root, 30, 1).is_err());
        assert_eq!(value.credentials, [1000, 0, 0, 0]);
        assert_eq!(value.start, 130);
        assert_eq!(
            value.executable_inode,
            std::fs::metadata("/usr/bin/true").unwrap().ino()
        );
        for status in [
            "",
            "Uid: 1 2 3",
            "Uid: 1 2 3 4 5",
            "Uid: 1 2 3 4\nUid: 1 2 3 4",
            "Uid: 1 two 3 4",
        ] {
            std::fs::write(path.join("status"), status).unwrap();
            assert!(process(&root, 30).is_err());
        }
        std::fs::write(path.join("status"), "Uid: 1000 0 0 0").unwrap();
        std::fs::write(path.join("stat"), stat.replacen("30 (", "31 (", 1)).unwrap();
        assert!(process(&root, 30).is_err());
        std::fs::write(path.join("stat"), "x".repeat(16385)).unwrap();
        assert!(process(&root, 30).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn kernel_master_ownership_requires_exact_live_pty_index() {
        let _pty_guard = PTY_TEST_LOCK.lock().unwrap();
        // This is a fresh synthetic terminal, never the sensor. Offline build
        // receipts run it with bwrap's private /dev and private /proc.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        let mut index: libc::c_uint = 0;
        // SAFETY: TIOCGPTN writes one c_uint to the provided live buffer; the
        // descriptor belongs to this fresh PTY and lives across the ioctl.
        assert_eq!(
            unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGPTN, &mut index) },
            0
        );
        let pid = std::process::id();
        let filesystem = file.metadata().unwrap().dev();
        let binding = master(Path::new("/proc"), pid, index, filesystem, pid).unwrap();
        assert_eq!(binding.fd, file.as_raw_fd() as u32);
        assert_eq!(binding.index, index);
        assert!(master(Path::new("/proc"), pid, index + 1, filesystem, pid).is_err());
        assert!(
            master(
                Path::new("/proc"),
                pid,
                index,
                filesystem.wrapping_add(1),
                pid
            )
            .is_err()
        );
        let another = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .unwrap();
        assert!(master(Path::new("/proc"), pid, index, filesystem, pid).is_err());
        drop(another);
        assert!(master(Path::new("/proc"), pid, index, filesystem, pid).is_ok());
        drop(file);
        assert!(master(Path::new("/proc"), pid, index, filesystem, pid).is_err());
    }
}
