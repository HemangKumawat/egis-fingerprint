// SPDX-License-Identifier: LGPL-2.1-or-later
//! An attended root assertion binds one physical compositor to one logind session.
//!
//! This is deliberately not session discovery: the administrator must first
//! authenticate logind's active/local/seat0 Wayland session and visually confirm
//! this compositor. Consumers additionally need their own PTY/window/lock proof.
use egis_store::Account;
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
use zbus::zvariant::OwnedObjectPath;

pub const PATH: &str = "/run/egis-fingerprint/desktop-session.json";
const DIRECTORY: &str = "/run/egis-fingerprint";
const NAME: &str = "desktop-session.json";
const LIMIT: u64 = 4096;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    version: u32,
    boot_id: String,
    account: Account,
    session_id: String,
    session: OwnedObjectPath,
    compositor_pid: u32,
    compositor_start: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    size: u64,
    modified: i64,
    modified_ns: i64,
}
impl From<&Metadata> for Identity {
    fn from(value: &Metadata) -> Self {
        Self {
            device: value.dev(),
            inode: value.ino(),
            size: value.size(),
            modified: value.mtime(),
            modified_ns: value.mtime_nsec(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBinding {
    pub account: Account,
    pub session_id: String,
    pub session: OwnedObjectPath,
    pub compositor_pid: u32,
    pub compositor_start: u64,
    pin: Pin,
    directory: Identity,
    file: Identity,
}

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("attended desktop binding refused: {reason}"))
}
fn syscall_file(raw: libc::c_int) -> zbus::Result<File> {
    if raw < 0 {
        Err(refused("protected runtime file unavailable"))
    } else {
        Ok(unsafe { File::from_raw_fd(raw) })
    }
}
fn secure(metadata: &Metadata, uid: u32, directory: bool) -> zbus::Result<()> {
    let valid_type = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file() && metadata.nlink() == 1
    };
    if !valid_type
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
    {
        return Err(refused(
            "runtime ownership, permissions or file type rejected",
        ));
    }
    Ok(())
}
fn open_directory(path: &Path, uid: u32) -> zbus::Result<File> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| refused("invalid runtime directory"))?;
    // SAFETY: CString outlives open; successful fresh descriptor has one owner.
    let file = syscall_file(unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    secure(
        &file
            .metadata()
            .map_err(|_| refused("runtime metadata unavailable"))?,
        uid,
        true,
    )?;
    Ok(file)
}
fn open_at(directory: &File, name: &str, flags: libc::c_int) -> zbus::Result<File> {
    let name = CString::new(name).map_err(|_| refused("invalid runtime filename"))?;
    // SAFETY: valid dirfd/CString; fixed flags and creation mode, fresh FD owned.
    syscall_file(unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600,
        )
    })
}
fn read_pin(directory: &File, uid: u32) -> zbus::Result<(Pin, Identity)> {
    let file = open_at(directory, NAME, libc::O_RDONLY)?;
    let before = file
        .metadata()
        .map_err(|_| refused("pin metadata unavailable"))?;
    secure(&before, uid, false)?;
    if before.len() > LIMIT {
        return Err(refused("pin exceeded size bound"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused("pin read failed"))?;
    if bytes.len() as u64 > LIMIT
        || Identity::from(&before)
            != Identity::from(&file.metadata().map_err(|_| refused("pin changed"))?)
    {
        return Err(refused("pin changed during read"));
    }
    let pin: Pin = serde_json::from_slice(&bytes).map_err(|_| refused("invalid pin JSON"))?;
    validate(&pin)?;
    Ok((pin, Identity::from(&before)))
}
fn boot_id() -> zbus::Result<String> {
    let mut bytes = String::new();
    File::open("/proc/sys/kernel/random/boot_id")
        .and_then(|file| file.take(64).read_to_string(&mut bytes))
        .map_err(|_| refused("kernel boot identity unavailable"))?;
    let value = bytes.trim_end_matches('\n');
    if !uuid(value) {
        return Err(refused("invalid kernel boot identity"));
    }
    Ok(value.to_owned())
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn validate(pin: &Pin) -> zbus::Result<()> {
    if pin.version != 1
        || !uuid(&pin.boot_id)
        || pin.account.uid == 0
        || Account::new(pin.account.uid, &pin.account.name).is_err()
        || pin.session_id.is_empty()
        || pin.session_id.len() > 128
        || !pin
            .session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !pin
            .session
            .as_str()
            .starts_with("/org/freedesktop/login1/session/")
        || pin.session.as_str().len() > 256
        || pin.compositor_pid <= 1
        || pin.compositor_start == 0
    {
        return Err(refused("invalid pin identity"));
    }
    let suffix = pin
        .session
        .as_str()
        .strip_prefix("/org/freedesktop/login1/session/")
        .unwrap();
    if suffix.is_empty() || suffix.contains('/') {
        return Err(refused("invalid session object path"));
    }
    Ok(())
}
fn check_process(pin: &Pin) -> zbus::Result<()> {
    if boot_id()? != pin.boot_id
        || crate::terminal::trusted_process(
            pin.compositor_pid,
            pin.account.uid,
            Path::new("/usr/bin/Hyprland"),
        )? != pin.compositor_start
    {
        return Err(refused(
            "boot or attended compositor changed; rebind visibly",
        ));
    }
    Ok(())
}
fn matches(pin: &Pin, account: &Account, pid: u32, start: u64) -> bool {
    &pin.account == account && pin.compositor_pid == pid && pin.compositor_start == start
}

/// Load only for an independently authenticated compositor (IPC or Wayland FD).
pub fn load(
    account: &Account,
    compositor_pid: u32,
    compositor_start: u64,
) -> zbus::Result<SessionBinding> {
    let directory = open_directory(Path::new(DIRECTORY), 0)?;
    let (pin, file) = read_pin(&directory, 0)?;
    if !matches(&pin, account, compositor_pid, compositor_start) {
        return Err(refused("pin belongs to another account or compositor"));
    }
    check_process(&pin)?;
    let binding = SessionBinding {
        account: pin.account.clone(),
        session_id: pin.session_id.clone(),
        session: pin.session.clone(),
        compositor_pid,
        compositor_start,
        pin,
        directory: Identity::from(
            &directory
                .metadata()
                .map_err(|_| refused("runtime directory changed"))?,
        ),
        file,
    };
    recheck(&binding)?;
    Ok(binding)
}

/// A replacement pin, even with identical contents, revokes the prior attempt.
pub fn recheck(binding: &SessionBinding) -> zbus::Result<()> {
    let directory = open_directory(Path::new(DIRECTORY), 0)?;
    let (pin, file) = read_pin(&directory, 0)?;
    if pin != binding.pin
        || file != binding.file
        || Identity::from(
            &directory
                .metadata()
                .map_err(|_| refused("runtime directory changed"))?,
        ) != binding.directory
    {
        return Err(refused("attended pin changed"));
    }
    check_process(&pin)
}

fn require_root() -> zbus::Result<()> {
    // SAFETY: reads effective kernel UID; no pointer arguments.
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("administrative binding requires root"));
    }
    Ok(())
}

/// Caller must verify current logind Active/local/seat0 Wayland properties and
/// get the owner's visual confirmation of this physical compositor first.
pub fn create(
    account: &Account,
    session_id: &str,
    session: &OwnedObjectPath,
    compositor_pid: u32,
    compositor_start: u64,
) -> zbus::Result<SessionBinding> {
    require_root()?;
    let pin = Pin {
        version: 1,
        boot_id: boot_id()?,
        account: account.clone(),
        session_id: session_id.to_owned(),
        session: session.clone(),
        compositor_pid,
        compositor_start,
    };
    validate(&pin)?;
    check_process(&pin)?;
    let directory_name = CString::new(DIRECTORY).unwrap();
    // /run is the root-owned kernel runtime directory; no user-controlled prefix.
    let runtime =
        std::fs::symlink_metadata("/run").map_err(|_| refused("runtime root unavailable"))?;
    if !runtime.is_dir() || runtime.uid() != 0 || runtime.mode() & 0o022 != 0 {
        return Err(refused("runtime root not protected"));
    }
    // SAFETY: fixed CString, mode grants access only to root. Existing paths
    // are independently opened with O_NOFOLLOW and checked below.
    let made = unsafe { libc::mkdir(directory_name.as_ptr(), 0o700) };
    if made != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
        return Err(refused("runtime directory creation failed"));
    }
    let directory = open_directory(Path::new(DIRECTORY), 0)?;
    let temporary = format!(
        ".desktop-session-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let mut file = open_at(
        &directory,
        &temporary,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    )?;
    let result = (|| {
        secure(
            &file
                .metadata()
                .map_err(|_| refused("temporary pin metadata unavailable"))?,
            0,
            false,
        )?;
        serde_json::to_writer(&mut file, &pin).map_err(|_| refused("pin serialization failed"))?;
        file.write_all(b"\n")
            .and_then(|()| file.sync_all())
            .map_err(|_| refused("pin durability failed"))?;
        check_process(&pin)?;
        let from = CString::new(temporary.as_str()).unwrap();
        let to = CString::new(NAME).unwrap();
        // SAFETY: same protected dirfd and valid fixed/bounded names; rename
        // never follows a destination symlink and atomically replaces old pins.
        if unsafe {
            libc::renameat(
                directory.as_raw_fd(),
                from.as_ptr(),
                directory.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(refused("pin commit failed"));
        }
        directory
            .sync_all()
            .map_err(|_| refused("pin directory durability failed"))?;
        load(account, compositor_pid, compositor_start)
    })();
    if result.is_err() {
        let name = CString::new(temporary).unwrap();
        unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
    }
    result
}

/// Root may revoke the adapter without touching the sensor or stored prints.
pub fn remove() -> zbus::Result<()> {
    require_root()?;
    if !Path::new(DIRECTORY)
        .try_exists()
        .map_err(|_| refused("runtime directory unavailable"))?
    {
        return Ok(());
    }
    let directory = open_directory(Path::new(DIRECTORY), 0)?;
    let name = CString::new(NAME).unwrap();
    // SAFETY: unlinkat removes a directory entry, never follows a symlink.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0
        && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
    {
        return Err(refused("pin revocation failed"));
    }
    directory
        .sync_all()
        .map_err(|_| refused("pin revocation durability failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    fn sample() -> Pin {
        Pin {
            version: 1,
            boot_id: "12345678-1234-1234-1234-123456789abc".into(),
            account: Account::new(1000, "alice").unwrap(),
            session_id: "c1".into(),
            session: "/org/freedesktop/login1/session/c1".try_into().unwrap(),
            compositor_pid: 42,
            compositor_start: 123,
        }
    }
    #[test]
    fn strict_pin_identity_and_json_reject_ambiguous_fields() {
        let pin = sample();
        validate(&pin).unwrap();
        let bytes = serde_json::to_vec(&pin).unwrap();
        assert_eq!(serde_json::from_slice::<Pin>(&bytes).unwrap(), pin);
        let text = String::from_utf8(bytes).unwrap();
        for extra in [",\"unknown\":1}", ",\"version\":1}"] {
            let ambiguous = format!("{}{}", text.trim_end_matches('}'), extra);
            assert!(serde_json::from_str::<Pin>(&ambiguous).is_err());
        }
        for change in 0..8 {
            let mut bad = pin.clone();
            match change {
                0 => bad.version = 2,
                1 => bad.boot_id = "not-a-boot".into(),
                2 => bad.account.uid = 0,
                3 => bad.session_id = "../session".into(),
                4 => bad.session = "/org/freedesktop/login1/session".try_into().unwrap(),
                5 => bad.compositor_pid = 1,
                6 => bad.compositor_start = 0,
                _ => bad.session = "/org/freedesktop/login1/session/a/b".try_into().unwrap(),
            }
            assert!(validate(&bad).is_err());
        }
    }
    #[test]
    fn account_compositor_and_generation_must_all_match_the_pin() {
        let pin = sample();
        assert!(matches(&pin, &pin.account, 42, 123));
        assert!(!matches(
            &pin,
            &Account::new(1001, "alice").unwrap(),
            42,
            123
        ));
        assert!(!matches(
            &pin,
            &Account::new(1000, "another").unwrap(),
            42,
            123
        ));
        assert!(!matches(&pin, &pin.account, 43, 123));
        assert!(!matches(&pin, &pin.account, 42, 124));
    }
    #[test]
    fn runtime_file_checks_owner_permissions_symlink_size_and_replacement() {
        let path = std::env::temp_dir().join(format!("egis-desktop-pin-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = unsafe { libc::getuid() };
        let directory = open_directory(&path, uid).unwrap();
        assert!(open_directory(&path, uid.wrapping_add(1)).is_err());
        let pin = sample();
        let mut file = open_at(
            &directory,
            NAME,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )
        .unwrap();
        serde_json::to_writer(&mut file, &pin).unwrap();
        let (read, identity) = read_pin(&directory, uid).unwrap();
        assert_eq!(read, pin);
        std::fs::set_permissions(path.join(NAME), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_pin(&directory, uid).is_err());
        std::fs::remove_file(path.join(NAME)).unwrap();
        symlink("/dev/null", path.join(NAME)).unwrap();
        assert!(read_pin(&directory, uid).is_err());
        std::fs::remove_file(path.join(NAME)).unwrap();
        let mut replacement = open_at(
            &directory,
            NAME,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )
        .unwrap();
        serde_json::to_writer(&mut replacement, &pin).unwrap();
        assert_ne!(read_pin(&directory, uid).unwrap().1, identity);
        std::fs::hard_link(path.join(NAME), path.join("second-link")).unwrap();
        assert!(read_pin(&directory, uid).is_err());
        std::fs::remove_file(path.join("second-link")).unwrap();
        replacement
            .write_all(&vec![b' '; LIMIT as usize + 1])
            .unwrap();
        assert!(read_pin(&directory, uid).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn symlink_and_unprotected_directory_are_rejected() {
        let path =
            std::env::temp_dir().join(format!("egis-desktop-pin-dir-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = unsafe { libc::getuid() };
        assert!(open_directory(&path, uid).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = path.with_extension("link");
        symlink(&path, &alias).unwrap();
        assert!(open_directory(&alias, uid).is_err());
        std::fs::remove_file(alias).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
}
