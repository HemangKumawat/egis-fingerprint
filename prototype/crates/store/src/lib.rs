// SPDX-License-Identifier: LGPL-2.1-or-later
// Egis protocol and SDCP research: Joshua Grisham, libfprint egismoc and MR !547.
// This is a Rust implementation; no libfprint implementation is linked.
#![forbid(unsafe_code)]

use egis_offline_core::{protocol::MAX_SLOTS, sdcp::AuthorizedEnrollment};
use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

pub type EnrollmentId = [u8; 32];
const SCHEMA: u32 = 1;
const MAX_RECORDS: usize = 160;
const MAX_METADATA: usize = 128 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Permissions,
    InvalidPath,
    InvalidMetadata,
    InvalidInventory,
    AccountChanged,
    DuplicateFinger,
    DuplicateId,
    Full,
    UnknownEnrollment,
    UnconfirmedMutation,
    StaleOperation,
    StorageUnavailable,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No paths, template IDs or secret material appear in errors.
        f.write_str(match self {
            Self::Io(_) => "fingerprint storage I/O failed",
            Self::Permissions => "fingerprint storage ownership or permissions rejected",
            Self::InvalidPath => "fingerprint storage path rejected",
            Self::InvalidMetadata => "fingerprint metadata rejected",
            Self::InvalidInventory => "fingerprint inventory rejected",
            Self::AccountChanged => "fingerprint account identity changed",
            Self::DuplicateFinger => "finger already enrolled",
            Self::DuplicateId => "template ID already present",
            Self::Full => "all fingerprint slots are occupied",
            Self::UnknownEnrollment => "selected fingerprint is not authorized",
            Self::UnconfirmedMutation => "chip change was not confirmed",
            Self::StaleOperation => "fingerprint operation became stale",
            Self::StorageUnavailable => {
                "fingerprint storage requires reopening after a failed commit"
            }
        })
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<rustix::io::Errno> for Error {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(value.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub uid: u32,
    pub name: String,
}
impl Account {
    pub fn new(uid: u32, name: impl Into<String>) -> Result<Self, Error> {
        let account = Self {
            uid,
            name: name.into(),
        };
        account.validate()?;
        Ok(account)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.name.is_empty()
            || self.name.len() > 128
            || !self
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.$".contains(&c))
        {
            return Err(Error::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Finger {
    LeftThumb,
    LeftIndexFinger,
    LeftMiddleFinger,
    LeftRingFinger,
    LeftLittleFinger,
    RightThumb,
    RightIndexFinger,
    RightMiddleFinger,
    RightRingFinger,
    RightLittleFinger,
}
impl Finger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeftThumb => "left-thumb",
            Self::LeftIndexFinger => "left-index-finger",
            Self::LeftMiddleFinger => "left-middle-finger",
            Self::LeftRingFinger => "left-ring-finger",
            Self::LeftLittleFinger => "left-little-finger",
            Self::RightThumb => "right-thumb",
            Self::RightIndexFinger => "right-index-finger",
            Self::RightMiddleFinger => "right-middle-finger",
            Self::RightRingFinger => "right-ring-finger",
            Self::RightLittleFinger => "right-little-finger",
        }
    }
}
impl std::str::FromStr for Finger {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        serde_json::from_value(serde_json::Value::String(value.to_owned()))
            .map_err(|_| Error::InvalidMetadata)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentity {
    #[serde(with = "key65")]
    pub device_key: [u8; 65],
    pub firmware_hash: [u8; 32],
}
impl DeviceIdentity {
    fn validate(&self) -> Result<(), Error> {
        // The SDCP layer validates curve membership and attestation before use.
        if self.device_key[0] != 4 {
            return Err(Error::InvalidMetadata);
        }
        Ok(())
    }
}
mod key65 {
    use serde::{Deserialize, Deserializer, Serializer, ser::SerializeSeq};
    pub fn serialize<S: Serializer>(key: &[u8; 65], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(65))?;
        for byte in key {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 65], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("invalid device key length"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub account: Account,
    pub finger: Finger,
    pub device: DeviceIdentity,
    pub id: EnrollmentId,
}

/// A successful, complete, strictly parsed chip list. Errors/partial lists must
/// never be converted into this value by a transport caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventorySnapshot(Vec<EnrollmentId>);
impl InventorySnapshot {
    pub fn new(ids: Vec<EnrollmentId>) -> Result<Self, Error> {
        if ids.len() > MAX_SLOTS || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
            return Err(Error::InvalidInventory);
        }
        Ok(Self(ids))
    }
    pub fn ids(&self) -> &[EnrollmentId] {
        &self.0
    }
    fn same_ids(&self, ids: &[EnrollmentId]) -> bool {
        self.0.len() == ids.len() && self.0.iter().all(|id| ids.contains(id))
    }
}

#[derive(Clone, Debug)]
pub struct Inventory {
    pub known: Vec<Enrollment>,
    /// Includes Windows/other-user IDs. Preserved, never adopted or garbage-collected.
    pub foreign: Vec<EnrollmentId>,
    /// Retained host metadata: absence is diagnostic, not permission to erase it.
    pub missing: Vec<Enrollment>,
    pub used_slots: usize,
}

/// Cleanup protects IDs bound by *any* metadata record, including records
/// whose device or firmware binding no longer matches. It never mutates storage.
#[derive(Clone, Debug)]
pub struct CleanupInventory {
    pub protected: Vec<Enrollment>,
    pub foreign: Vec<EnrollmentId>,
    pub safe_to_clear: bool,
}

pub struct EnrollPlan {
    store_id: u64,
    revision: u64,
    account: Account,
    finger: Finger,
    device: DeviceIdentity,
    before: InventorySnapshot,
}
pub struct DeletePlan {
    store_id: u64,
    revision: u64,
    enrollment: Enrollment,
    before: InventorySnapshot,
}
impl DeletePlan {
    pub fn id(&self) -> EnrollmentId {
        self.enrollment.id
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    schema: u32,
    records: Vec<Enrollment>,
}
impl Default for Metadata {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            records: Vec::new(),
        }
    }
}
impl Metadata {
    fn validate(&self) -> Result<(), Error> {
        if self.schema != SCHEMA || self.records.len() > MAX_RECORDS {
            return Err(Error::InvalidMetadata);
        }
        for (index, item) in self.records.iter().enumerate() {
            item.account.validate()?;
            item.device.validate()?;
            for previous in &self.records[..index] {
                if (item.account.uid == previous.account.uid)
                    != (item.account.name == previous.account.name)
                    || (item.device == previous.device
                        && (item.id == previous.id
                            || (item.account == previous.account
                                && item.finger == previous.finger)))
                {
                    return Err(Error::InvalidMetadata);
                }
            }
            if self
                .records
                .iter()
                .filter(|r| r.device == item.device)
                .count()
                > MAX_SLOTS
            {
                return Err(Error::InvalidMetadata);
            }
        }
        Ok(())
    }
}

struct Directory {
    fd: OwnedFd,
    owner: u32,
    // Held for the store lifetime: independent processes cannot lose updates.
    _lock: OwnedFd,
}
impl Directory {
    fn open(path: &Path, owner: u32) -> Result<Self, Error> {
        if !path.is_absolute() || path == Path::new("/") {
            return Err(Error::InvalidPath);
        }
        let parts: Vec<_> = path.components().collect();
        if parts
            .iter()
            .skip(1)
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(Error::InvalidPath);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir = fs::open("/", flags, Mode::empty())?;
        for (index, part) in parts.iter().enumerate().skip(1) {
            let Component::Normal(name) = part else {
                return Err(Error::InvalidPath);
            };
            let last = index + 1 == parts.len();
            let next = match fs::openat(&dir, *name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) if last => {
                    fs::mkdirat(&dir, *name, Mode::from_raw_mode(0o700))?;
                    let fd = fs::openat(&dir, *name, flags, Mode::empty())?;
                    fs::fchmod(&fd, Mode::from_raw_mode(0o700))?;
                    fs::fsync(&dir)?;
                    fd
                }
                Err(error) => return Err(error.into()),
            };
            let stat = fs::fstat(&next)?;
            let mode = stat.st_mode & 0o7777;
            // Root-owned sticky /tmp is safe for a newly-created private child;
            // all other ancestors must have trustworthy ownership and no writes.
            let sticky_root = stat.st_uid == 0 && mode & 0o1000 != 0;
            if (stat.st_uid != owner && stat.st_uid != 0)
                || (!last && mode & 0o022 != 0 && !sticky_root)
                || (last && (stat.st_uid != owner || mode != 0o700))
            {
                return Err(Error::Permissions);
            }
            dir = next;
        }
        let lock = fs::openat(
            &dir,
            "store.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )?;
        Self::check_file(&lock, owner)?;
        fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self {
            fd: dir,
            owner,
            _lock: lock,
        })
    }
    fn check_file(fd: &OwnedFd, owner: u32) -> Result<(), Error> {
        let stat = fs::fstat(fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_uid != owner
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_nlink != 1
        {
            return Err(Error::Permissions);
        }
        Ok(())
    }
    fn read(&self, name: &str, maximum: usize) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let fd = match fs::openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Self::check_file(&fd, self.owner)?;
        let mut bytes = Zeroizing::new(Vec::new());
        File::from(fd)
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > maximum {
            return Err(Error::InvalidMetadata);
        }
        Ok(Some(bytes))
    }
    fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        // Never replace an untrusted existing file, even though rename does not
        // follow a destination symlink. The private directory excludes races.
        match fs::openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Self::check_file(&fd, self.owner)?,
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        let temporary = format!(
            ".replace-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let fd = fs::openat(
            &self.fd,
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let result = (|| {
            fs::fchmod(&fd, Mode::from_raw_mode(0o600))?;
            Self::check_file(&fd, self.owner)?;
            let mut file = File::from(fd);
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::renameat(&self.fd, temporary.as_str(), &self.fd, name)?;
            fs::fsync(&self.fd)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&self.fd, temporary.as_str(), AtFlags::empty());
        }
        result
    }
}

/// One privileged writer, deliberately bounded to small fingerprint inventories.
/// Authentication and inventory inspection are read-only; only confirmed plans
/// can change enrolled metadata. No method deletes unknown on-chip templates.
pub struct Store {
    store_id: u64,
    healthy: bool,
    directory: Option<Directory>,
    metadata: Metadata,
    revision: u64,
}
impl Store {
    /// Production persistence requires root; there is no unprivileged disk mode.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::open_for_owner(path, 0)
    }
    /// Explicit owner for isolated replay tests. The effective UID must equal
    /// the requested owner; production daemon paths must always request UID 0.
    pub fn open_for_owner(path: &Path, owner: u32) -> Result<Self, Error> {
        if rustix::process::geteuid().as_raw() != owner {
            return Err(Error::Permissions);
        }
        Self::open_owned(path, owner)
    }
    fn open_owned(path: &Path, owner: u32) -> Result<Self, Error> {
        let directory = Directory::open(path, owner)?;
        let metadata = match directory.read("metadata.json", MAX_METADATA)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::InvalidMetadata)?,
            None => Metadata::default(),
        };
        metadata.validate()?;
        Ok(Self {
            store_id: TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            healthy: true,
            directory: Some(directory),
            metadata,
            revision: 0,
        })
    }
    /// Ephemeral replay-only state. Never reads or writes real host metadata.
    pub fn memory() -> Self {
        Self {
            store_id: TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            healthy: true,
            directory: None,
            metadata: Metadata::default(),
            revision: 0,
        }
    }
    fn validate_account(&self, account: &Account) -> Result<(), Error> {
        self.ensure_healthy()?;
        account.validate()?;
        if self
            .metadata
            .records
            .iter()
            .any(|r| (r.account.uid == account.uid) != (r.account.name == account.name))
        {
            return Err(Error::AccountChanged);
        }
        Ok(())
    }
    fn ensure_healthy(&self) -> Result<(), Error> {
        if self.healthy {
            Ok(())
        } else {
            Err(Error::StorageUnavailable)
        }
    }
    pub fn inventory(
        &self,
        device: &DeviceIdentity,
        snapshot: &InventorySnapshot,
    ) -> Result<Inventory, Error> {
        self.ensure_healthy()?;
        device.validate()?;
        let records: Vec<_> = self
            .metadata
            .records
            .iter()
            .filter(|r| &r.device == device)
            .cloned()
            .collect();
        Ok(Inventory {
            known: records
                .iter()
                .filter(|r| snapshot.0.contains(&r.id))
                .cloned()
                .collect(),
            foreign: snapshot
                .0
                .iter()
                .filter(|id| !records.iter().any(|r| &r.id == *id))
                .copied()
                .collect(),
            missing: records
                .iter()
                .filter(|r| !snapshot.0.contains(&r.id))
                .cloned()
                .collect(),
            used_slots: snapshot.0.len(),
        })
    }
    pub fn cleanup_inventory(
        &self,
        device: &DeviceIdentity,
        snapshot: &InventorySnapshot,
    ) -> Result<CleanupInventory, Error> {
        self.ensure_healthy()?;
        device.validate()?;
        Ok(CleanupInventory {
            protected: self
                .metadata
                .records
                .iter()
                .filter(|r| snapshot.0.contains(&r.id))
                .cloned()
                .collect(),
            foreign: snapshot
                .0
                .iter()
                .filter(|id| !self.metadata.records.iter().any(|r| &r.id == *id))
                .copied()
                .collect(),
            // Missing IDs and changed device/firmware require attended review,
            // never interpreting an old binding as permission to erase an ID.
            safe_to_clear: self
                .metadata
                .records
                .iter()
                .all(|r| &r.device == device && snapshot.0.contains(&r.id)),
        })
    }
    /// Absence is an early-exit hint only; presence never authorizes a match.
    /// It deliberately needs neither a device session nor USB inventory.
    pub fn has_enrollments(&self, account: &Account) -> Result<bool, Error> {
        self.validate_account(account)?;
        Ok(self.metadata.records.iter().any(|r| &r.account == account))
    }
    pub fn list_fingers(
        &self,
        account: &Account,
        device: &DeviceIdentity,
    ) -> Result<Vec<Finger>, Error> {
        self.validate_account(account)?;
        device.validate()?;
        Ok(self
            .metadata
            .records
            .iter()
            .filter(|r| &r.account == account && &r.device == device)
            .map(|r| r.finger)
            .collect())
    }
    pub fn enrollments(
        &self,
        account: &Account,
        device: &DeviceIdentity,
    ) -> Result<Vec<Enrollment>, Error> {
        self.validate_account(account)?;
        device.validate()?;
        Ok(self
            .metadata
            .records
            .iter()
            .filter(|r| &r.account == account && &r.device == device)
            .cloned()
            .collect())
    }
    pub fn authorized(
        &self,
        account: &Account,
        device: &DeviceIdentity,
        snapshot: &InventorySnapshot,
    ) -> Result<Vec<AuthorizedEnrollment>, Error> {
        self.validate_account(account)?;
        device.validate()?;
        Ok(self
            .metadata
            .records
            .iter()
            .filter(|r| &r.account == account && &r.device == device && snapshot.0.contains(&r.id))
            .map(|r| AuthorizedEnrollment {
                id: r.id,
                device_key: r.device.device_key,
                firmware_hash: r.device.firmware_hash,
            })
            .collect())
    }
    pub fn prepare_enroll(
        &self,
        account: &Account,
        finger: Finger,
        device: &DeviceIdentity,
        before: &InventorySnapshot,
    ) -> Result<EnrollPlan, Error> {
        self.validate_account(account)?;
        device.validate()?;
        if before.0.len() >= MAX_SLOTS {
            return Err(Error::Full);
        }
        if self.metadata.records.len() >= MAX_RECORDS {
            return Err(Error::Full);
        }
        if self
            .metadata
            .records
            .iter()
            .any(|r| &r.account == account && &r.device == device && r.finger == finger)
        {
            return Err(Error::DuplicateFinger);
        }
        Ok(EnrollPlan {
            store_id: self.store_id,
            revision: self.revision,
            account: account.clone(),
            finger,
            device: device.clone(),
            before: before.clone(),
        })
    }
    pub fn commit_enroll(
        &mut self,
        plan: EnrollPlan,
        id: EnrollmentId,
        after: &InventorySnapshot,
    ) -> Result<(), Error> {
        if plan.store_id != self.store_id || plan.revision != self.revision {
            return Err(Error::StaleOperation);
        }
        if plan.before.0.contains(&id)
            || self
                .metadata
                .records
                .iter()
                .any(|r| r.device == plan.device && r.id == id)
        {
            return Err(Error::DuplicateId);
        }
        let mut expected = plan.before.0.clone();
        expected.push(id);
        if !after.same_ids(&expected) {
            return Err(Error::UnconfirmedMutation);
        }
        let mut metadata = self.metadata.clone();
        metadata.records.push(Enrollment {
            account: plan.account,
            finger: plan.finger,
            device: plan.device,
            id,
        });
        self.commit(metadata)
    }
    pub fn prepare_delete(
        &self,
        account: &Account,
        finger: Finger,
        device: &DeviceIdentity,
        before: &InventorySnapshot,
    ) -> Result<DeletePlan, Error> {
        self.validate_account(account)?;
        device.validate()?;
        let enrollment = self
            .metadata
            .records
            .iter()
            .find(|r| &r.account == account && &r.device == device && r.finger == finger)
            .ok_or(Error::UnknownEnrollment)?
            .clone();
        Ok(DeletePlan {
            store_id: self.store_id,
            revision: self.revision,
            enrollment,
            before: before.clone(),
        })
    }
    pub fn commit_delete(
        &mut self,
        plan: DeletePlan,
        after: &InventorySnapshot,
    ) -> Result<(), Error> {
        if plan.store_id != self.store_id || plan.revision != self.revision {
            return Err(Error::StaleOperation);
        }
        let expected: Vec<_> = plan
            .before
            .0
            .iter()
            .filter(|id| **id != plan.enrollment.id)
            .copied()
            .collect();
        if !after.same_ids(&expected) {
            return Err(Error::UnconfirmedMutation);
        }
        let mut metadata = self.metadata.clone();
        let index = metadata
            .records
            .iter()
            .position(|r| r == &plan.enrollment)
            .ok_or(Error::UnknownEnrollment)?;
        metadata.records.remove(index);
        self.commit(metadata)
    }
    fn commit(&mut self, metadata: Metadata) -> Result<(), Error> {
        self.ensure_healthy()?;
        let next_revision = self.revision.checked_add(1).ok_or(Error::StaleOperation)?;
        metadata.validate()?;
        let bytes = serde_json::to_vec(&metadata).map_err(|_| Error::InvalidMetadata)?;
        if bytes.len() > MAX_METADATA {
            return Err(Error::InvalidMetadata);
        }
        if let Some(directory) = &self.directory
            && let Err(error) = directory.replace("metadata.json", &bytes)
        {
            // A rename followed by failed directory fsync has an ambiguous
            // persistence result. Reopening reconciles it; do not keep using
            // a possibly stale in-memory view for authentication or writes.
            self.healthy = false;
            return Err(error);
        }
        self.metadata = metadata;
        self.revision = next_revision;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "egis-store-test-{}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn vault(&self) -> std::path::PathBuf {
            self.0.join("vault")
        }
        fn open(&self) -> Store {
            Store::open_for_owner(&self.vault(), rustix::process::geteuid().as_raw()).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn account() -> Account {
        Account::new(1000, "alice").unwrap()
    }
    fn device() -> DeviceIdentity {
        let mut key = [2; 65];
        key[0] = 4;
        DeviceIdentity {
            device_key: key,
            firmware_hash: [3; 32],
        }
    }
    fn list(ids: &[EnrollmentId]) -> InventorySnapshot {
        InventorySnapshot::new(ids.to_vec()).unwrap()
    }
    fn enroll(store: &mut Store, finger: Finger, id: EnrollmentId, before: &[EnrollmentId]) {
        let plan = store
            .prepare_enroll(&account(), finger, &device(), &list(before))
            .unwrap();
        let mut after = before.to_vec();
        after.push(id);
        store.commit_enroll(plan, id, &list(&after)).unwrap();
    }

    #[test]
    fn binary_ids_and_persistent_account_metadata_survive_reopen() {
        let fixture = Fixture::new();
        let id = [0; 32];
        {
            let mut store = fixture.open();
            enroll(&mut store, Finger::RightThumb, id, &[]);
            let info = store.inventory(&device(), &list(&[id, [8; 32]])).unwrap();
            assert_eq!(info.known.len(), 1);
            assert_eq!(info.foreign, vec![[8; 32]]);
            assert_eq!(info.used_slots, 2);
        }
        let store = fixture.open();
        assert_eq!(
            store.list_fingers(&account(), &device()).unwrap(),
            vec![Finger::RightThumb]
        );
        let approved = store
            .authorized(&account(), &device(), &list(&[id]))
            .unwrap();
        assert_eq!(approved[0].id, id);
        assert_eq!(approved[0].device_key, device().device_key);
        assert_eq!(approved[0].firmware_hash, device().firmware_hash);
        assert_eq!(
            std::fs::metadata(fixture.vault())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(fixture.vault().join("metadata.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }

    #[test]
    fn absent_bad_partial_or_foreign_inventory_never_erases_or_adopts() {
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [1; 32], &[]);
        let info = store.inventory(&device(), &list(&[[9; 32]])).unwrap();
        assert_eq!(info.missing.len(), 1);
        assert_eq!(info.foreign, vec![[9; 32]]);
        assert!(
            store
                .authorized(&account(), &device(), &list(&[[9; 32]]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.list_fingers(&account(), &device()).unwrap(),
            vec![Finger::RightThumb]
        );
        assert!(InventorySnapshot::new(vec![[1; 32]; 2]).is_err());
        assert!(
            store
                .prepare_delete(&account(), Finger::RightThumb, &device(), &list(&[]))
                .is_ok()
        );
        assert_eq!(store.metadata.records.len(), 1);
    }
    #[test]
    fn cleanup_protects_every_binding_and_refuses_missing_or_changed_identity() {
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [1; 32], &[]);
        let before = serde_json::to_vec(&store.metadata).unwrap();
        let good = store
            .cleanup_inventory(&device(), &list(&[[1; 32], [9; 32]]))
            .unwrap();
        assert!(good.safe_to_clear);
        assert_eq!(good.protected[0].id, [1; 32]);
        assert_eq!(good.foreign, vec![[9; 32]]);
        for mutate_key in [false, true] {
            let mut different = device();
            if mutate_key {
                different.device_key[1] ^= 1;
            } else {
                different.firmware_hash[0] ^= 1;
            }
            let report = store
                .cleanup_inventory(&different, &list(&[[1; 32], [9; 32]]))
                .unwrap();
            assert!(!report.safe_to_clear);
            assert_eq!(report.protected[0].id, [1; 32]);
            assert_eq!(report.foreign, vec![[9; 32]]);
        }
        assert!(
            !store
                .cleanup_inventory(&device(), &list(&[[9; 32]]))
                .unwrap()
                .safe_to_clear
        );
        assert_eq!(serde_json::to_vec(&store.metadata).unwrap(), before);
    }

    #[test]
    fn foreign_slots_count_toward_capacity_and_fingers_are_unique() {
        let mut store = Store::memory();
        let foreign: Vec<_> = (1..=10).map(|i| [i; 32]).collect();
        assert!(matches!(
            store.prepare_enroll(&account(), Finger::RightThumb, &device(), &list(&foreign)),
            Err(Error::Full)
        ));
        assert!(InventorySnapshot::new((0..11).map(|i| [i; 32]).collect()).is_err());
        enroll(&mut store, Finger::RightThumb, [11; 32], &foreign[..9]);
        assert!(matches!(
            store.prepare_enroll(&account(), Finger::RightThumb, &device(), &list(&[])),
            Err(Error::DuplicateFinger)
        ));
    }

    #[test]
    fn enrollment_requires_complete_exact_addition_without_foreign_adoption() {
        let mut store = Store::memory();
        let foreign = [9; 32];
        let plan = store
            .prepare_enroll(&account(), Finger::RightThumb, &device(), &list(&[foreign]))
            .unwrap();
        assert!(matches!(
            store.commit_enroll(plan, foreign, &list(&[foreign])),
            Err(Error::DuplicateId)
        ));
        let plan = store
            .prepare_enroll(&account(), Finger::RightThumb, &device(), &list(&[foreign]))
            .unwrap();
        assert!(matches!(
            store.commit_enroll(plan, [1; 32], &list(&[[1; 32]])),
            Err(Error::UnconfirmedMutation)
        ));
        assert!(store.metadata.records.is_empty());
    }

    #[test]
    fn explicit_delete_retires_only_the_exact_missing_binding() {
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [1; 32], &[]);
        let before = list(&[[9; 32]]);
        let other = Account::new(1001, "bob").unwrap();
        assert!(
            store
                .prepare_delete(&other, Finger::RightThumb, &device(), &before)
                .is_err()
        );
        let mut foreign_device = device();
        foreign_device.firmware_hash[0] ^= 1;
        assert!(
            store
                .prepare_delete(&account(), Finger::RightThumb, &foreign_device, &before)
                .is_err()
        );
        let plan = store
            .prepare_delete(&account(), Finger::RightThumb, &device(), &before)
            .unwrap();
        assert!(matches!(
            store.commit_delete(plan, &list(&[])),
            Err(Error::UnconfirmedMutation)
        ));
        let plan = store
            .prepare_delete(&account(), Finger::RightThumb, &device(), &before)
            .unwrap();
        store.commit_delete(plan, &before).unwrap();
        assert!(
            store
                .list_fingers(&account(), &device())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.inventory(&device(), &before).unwrap().foreign,
            vec![[9; 32]]
        );
    }
    #[test]
    fn selected_delete_commits_only_after_exact_verified_chip_change() {
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [1; 32], &[[9; 32]]);
        let before = list(&[[1; 32], [9; 32]]);
        let plan = store
            .prepare_delete(&account(), Finger::RightThumb, &device(), &before)
            .unwrap();
        assert_eq!(plan.id(), [1; 32]);
        assert!(matches!(
            store.commit_delete(plan, &before),
            Err(Error::UnconfirmedMutation)
        ));
        let plan = store
            .prepare_delete(&account(), Finger::RightThumb, &device(), &before)
            .unwrap();
        assert!(matches!(
            store.commit_delete(plan, &list(&[])),
            Err(Error::UnconfirmedMutation)
        ));
        assert_eq!(store.metadata.records.len(), 1);
        let plan = store
            .prepare_delete(&account(), Finger::RightThumb, &device(), &before)
            .unwrap();
        store.commit_delete(plan, &list(&[[9; 32]])).unwrap();
        assert!(store.metadata.records.is_empty());
        assert_eq!(
            store
                .inventory(&device(), &list(&[[9; 32]]))
                .unwrap()
                .foreign,
            vec![[9; 32]]
        );
    }

    #[test]
    fn account_uid_name_binding_and_device_firmware_binding_are_enforced() {
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [1; 32], &[]);
        for other in [
            Account::new(1001, "alice").unwrap(),
            Account::new(1000, "replacement").unwrap(),
        ] {
            assert!(matches!(
                store.authorized(&other, &device(), &list(&[[1; 32]])),
                Err(Error::AccountChanged)
            ));
        }
        let other_user = Account::new(1001, "guest").unwrap();
        assert!(
            store
                .authorized(&other_user, &device(), &list(&[[1; 32]]))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .prepare_delete(
                    &other_user,
                    Finger::RightThumb,
                    &device(),
                    &list(&[[1; 32]])
                )
                .is_err()
        );
        let mut other_device = device();
        other_device.device_key[1] ^= 1;
        assert!(
            store
                .authorized(&account(), &other_device, &list(&[[1; 32]]))
                .unwrap()
                .is_empty()
        );
        let mut other_firmware = device();
        other_firmware.firmware_hash[0] ^= 1;
        assert!(
            store
                .authorized(&account(), &other_firmware, &list(&[[1; 32]]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn metadata_absence_is_a_read_only_early_exit_hint() {
        let mut store = Store::memory();
        assert!(!store.has_enrollments(&account()).unwrap());
        enroll(&mut store, Finger::RightThumb, [1; 32], &[]);
        assert!(store.has_enrollments(&account()).unwrap());
        assert!(
            !store
                .has_enrollments(&Account::new(1001, "other").unwrap())
                .unwrap()
        );
        assert!(
            store
                .has_enrollments(&Account::new(account().uid, "renamed").unwrap())
                .is_err()
        );
    }

    #[test]
    fn plans_are_bound_to_one_store_revision() {
        let mut store = Store::memory();
        let mut another = Store::memory();
        let plan = store
            .prepare_enroll(&account(), Finger::LeftThumb, &device(), &list(&[]))
            .unwrap();
        assert!(matches!(
            another.commit_enroll(plan, [1; 32], &list(&[[1; 32]])),
            Err(Error::StaleOperation)
        ));
        let plan = store
            .prepare_enroll(&account(), Finger::LeftThumb, &device(), &list(&[]))
            .unwrap();
        enroll(&mut store, Finger::RightThumb, [2; 32], &[]);
        assert!(matches!(
            store.commit_enroll(plan, [1; 32], &list(&[[1; 32]])),
            Err(Error::StaleOperation)
        ));
    }

    #[test]
    fn root_only_production_store_and_exclusive_disk_lock() {
        let fixture = Fixture::new();
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(matches!(
                Store::open(&fixture.vault()),
                Err(Error::Permissions)
            ));
        }
        let store = fixture.open();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
        drop(store);
        fixture.open();
    }

    #[test]
    fn symlinks_hardlinks_and_loose_permissions_are_rejected() {
        let fixture = Fixture::new();
        std::fs::create_dir(fixture.vault()).unwrap();
        std::fs::set_permissions(fixture.vault(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
        std::fs::set_permissions(fixture.vault(), std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(fixture.vault(), fixture.0.join("alias")).unwrap();
        assert!(
            Store::open_for_owner(
                &fixture.0.join("alias"),
                rustix::process::geteuid().as_raw()
            )
            .is_err()
        );
        let metadata = fixture.vault().join("metadata.json");
        symlink("/dev/null", &metadata).unwrap();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
        std::fs::remove_file(&metadata).unwrap();
        std::fs::write(&metadata, b"{\"schema\":1,\"records\":[]}").unwrap();
        std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&metadata, fixture.0.join("hardlink")).unwrap();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
        std::fs::remove_file(fixture.0.join("hardlink")).unwrap();
        std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
    }

    #[test]
    fn malformed_oversized_unknown_schema_and_truncated_binary_ids_rejected() {
        let fixture = Fixture::new();
        fixture.open();
        let metadata = fixture.vault().join("metadata.json");
        for bytes in [
            b"{".to_vec(),
            b"{\"schema\":2,\"records\":[]}".to_vec(),
            b"{\"schema\":1,\"records\":[],\"unknown\":true}".to_vec(),
            vec![b' '; MAX_METADATA + 1],
        ] {
            std::fs::write(&metadata, bytes).unwrap();
            std::fs::set_permissions(&metadata, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw())
                    .is_err()
            );
        }
        let mut store = Store::memory();
        enroll(&mut store, Finger::RightThumb, [0; 32], &[]);
        let mut value = serde_json::to_value(&store.metadata).unwrap();
        value["records"][0]["id"] = serde_json::json!([0, 0]);
        std::fs::write(&metadata, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(
            Store::open_for_owner(&fixture.vault(), rustix::process::geteuid().as_raw()).is_err()
        );
    }

    #[test]
    fn failed_disk_commit_preserves_in_memory_metadata_and_other_files() {
        let fixture = Fixture::new();
        let mut store = fixture.open();
        let target = fixture.0.join("untouched");
        std::fs::write(&target, b"untouched").unwrap();
        symlink(&target, fixture.vault().join("metadata.json")).unwrap();
        let plan = store
            .prepare_enroll(&account(), Finger::RightThumb, &device(), &list(&[]))
            .unwrap();
        assert!(
            store
                .commit_enroll(plan, [1; 32], &list(&[[1; 32]]))
                .is_err()
        );
        assert!(store.metadata.records.is_empty());
        assert_eq!(std::fs::read(target).unwrap(), b"untouched");
        assert!(matches!(
            store.authorized(&account(), &device(), &list(&[])),
            Err(Error::StorageUnavailable)
        ));
    }
}
