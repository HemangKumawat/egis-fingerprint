// SPDX-License-Identifier: LGPL-2.1-or-later
//! Bounded NSS resolution through the existing operating-system ABI.
use egis_store::Account;
use std::{
    ffi::{CStr, CString},
    mem::MaybeUninit,
};
pub fn resolve(uid: Option<u32>, name: Option<&str>) -> Option<Account> {
    record(uid, name).map(|(account, _)| account)
}
pub(crate) fn primary_gid(uid: u32) -> Option<u32> {
    record(Some(uid), None)
        .map(|(_, gid)| gid)
        .filter(|gid| *gid != 0)
}
fn record(uid: Option<u32>, name: Option<&str>) -> Option<(Account, u32)> {
    let name = name.map(CString::new).transpose().ok()?;
    let mut record = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut storage = vec![0u8; 65536];
    // SAFETY: NSS receives bounded writable storage and a valid passwd slot;
    // its pointers are copied into owned Rust data before that storage expires.
    let status = unsafe {
        if let Some(uid) = uid {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                storage.as_mut_ptr().cast(),
                storage.len(),
                &mut result,
            )
        } else {
            libc::getpwnam_r(
                name.as_ref()?.as_ptr(),
                record.as_mut_ptr(),
                storage.as_mut_ptr().cast(),
                storage.len(),
                &mut result,
            )
        }
    };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: successful NSS result points to the initialized slot and username.
    let record = unsafe { record.assume_init() };
    if record.pw_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(record.pw_name) }
        .to_str()
        .ok()?
        .to_owned();
    Some((Account::new(record.pw_uid, name).ok()?, record.pw_gid))
}

#[cfg(test)]
mod tests {
    #[test]
    fn primary_group_is_from_passwd_and_root_group_is_refused() {
        assert!(super::primary_gid(0).is_none());
        assert!(super::primary_gid(u32::MAX).is_none());
        let uid = unsafe { libc::getuid() };
        let (_, gid) = super::record(Some(uid), None).unwrap();
        assert_eq!(super::primary_gid(uid), (gid != 0).then_some(gid));
    }
}
