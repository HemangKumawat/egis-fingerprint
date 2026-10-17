// SPDX-License-Identifier: LGPL-2.1-or-later
//! Credentials and hang bound for local desktop status queries.
use std::{io, os::unix::process::CommandExt, process::Command};

// Allow loaded desktop processes to answer; this grants no trust or freshness.
pub(crate) const STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1000);

fn check_credentials(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: these credential queries take no owned pointers or mutate state.
    if unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
            && libc::getgroups(0, std::ptr::null_mut()) == 0
    } {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

pub(crate) fn credentials(command: &mut Command, uid: u32) -> io::Result<()> {
    let gid = crate::accounts::primary_gid(uid)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))?;
    if unsafe { libc::geteuid() } == 0 {
        // Rust clears supplementary groups before setuid when no explicit groups
        // are supplied. pre_exec runs AFTER that drop: only verify here. Rust can
        // ignore setgroups EPERM; the check must refuse any retained groups.
        command.gid(gid).uid(uid);
        // SAFETY: only async-signal-safe credential queries run after fork.
        unsafe { command.pre_exec(move || check_credentials(uid, gid)) };
    } else if unsafe { libc::geteuid() } != uid || unsafe { libc::getegid() } != gid {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    // SAFETY: close_range is async-signal-safe on supported Linux kernels;
    // only the child's descriptors above stderr are marked close-on-exec.
    // Keep Rust's exec-error pipe open until exec reports success or failure.
    unsafe {
        command.pre_exec(|| {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as _) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        })
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_drop_check_refuses_wrong_ids_and_retained_groups() {
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        assert!(check_credentials(uid.wrapping_add(1), gid).is_err());
        assert!(check_credentials(uid, gid.wrapping_add(1)).is_err());
        let groups = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        assert!(groups >= 0);
        assert_eq!(check_credentials(uid, gid).is_ok(), groups == 0);
    }

    #[test]
    fn query_child_closes_inherited_descriptors_but_preserves_stdout() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let file = std::fs::File::open("/dev/null").unwrap();
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 100) };
        assert!(raw >= 100);
        let _held = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-c", &format!("import os,errno;\ntry: os.fstat({raw})\nexcept OSError as e: assert e.errno == errno.EBADF\nelse: raise AssertionError('inherited fd')\nprint('stdout preserved')")]);
        credentials(&mut command, unsafe { libc::getuid() }).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"stdout preserved\n");
    }
    #[test]
    fn missing_query_executable_reports_exec_error_instead_of_child_signal() {
        let mut command = Command::new("/nonexistent-egis-query-executable");
        credentials(&mut command, unsafe { libc::getuid() }).unwrap();
        assert_eq!(
            command.spawn().unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    }
    #[test]
    fn helper_reports_actual_query_credentials() {
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-c", "import os,json; print(json.dumps([os.getuid(),os.geteuid(),os.getgid(),os.getegid(),os.getgroups()]))"]);
        credentials(&mut command, uid).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value[0], uid);
        assert_eq!(value[1], uid);
        assert_eq!(value[2], gid);
        assert_eq!(value[3], gid);
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        let mut groups = vec![0 as libc::gid_t; count as usize];
        assert_eq!(
            unsafe { libc::getgroups(count, groups.as_mut_ptr()) },
            count
        );
        if uid == 0 {
            assert_eq!(value[4], serde_json::json!([]));
        } else {
            // Unprivileged fixtures cannot clear groups. Production is User=root.
            assert_eq!(value[4], serde_json::json!(groups));
        }
    }
}
