// SPDX-License-Identifier: LGPL-2.1-or-later
// Protocol reference: Joshua Grisham, libfprint egismoc / !547 (LGPL-2.1+).
//! One bounded command queue owns the device and privileged metadata together.
use crate::Error;
use egis_driver::{
    Cancellation, Driver, EnrollProgress, VerifyOutcome,
    transport::{Transport, UsbTransport},
};
use egis_offline_core::policy::RuntimePolicy;
use egis_store::{Account, DeviceIdentity, Finger, InventorySnapshot, Store};
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, watch};

pub const DEFAULT_POLICY: &str = "/etc/egis-fingerprint/policy.json";
pub(crate) const QUEUE_CAPACITY: usize = 16;

/// Evaluated by the device actor immediately before metadata commit, never
/// after Backend::call has already made the enrollment authoritative.
pub type EnrollmentCheck = futures_util::future::BoxFuture<'static, Result<(), Error>>;

pub enum Operation {
    Ensure,
    Inspect,
    Inventory,
    ClearForeign(u32),
    Selftest,
    Policy,
    List(Account),
    Verify(Account, String),
    Enroll(
        Account,
        Finger,
        mpsc::UnboundedSender<EnrollProgress>,
        EnrollmentCheck,
    ),
    Delete(Account, Option<Finger>),
    Suspend,
    Resume,
    Barrier,
}
#[derive(Debug)]
pub enum Output {
    Ready,
    Attestation(egis_driver::AttestationInfo),
    Policy(String, String),
    Fingers(Vec<String>),
    Verified(bool),
    VerifiedFinger(Option<Finger>),
    Enrolled,
    Deleted,
    Inventory(Vec<(u32, String, String)>, bool),
    Cleared(Vec<String>),
    Selftest(
        egis_driver::AttestationInfo,
        Vec<(u32, String, String)>,
        bool,
    ),
}
pub struct Request {
    pub operation: Operation,
    pub cancel: Cancellation,
    pub reply: oneshot::Sender<Result<Output, Error>>,
}
#[derive(Clone)]
pub struct Backend {
    queue: mpsc::Sender<Request>,
    sleeping: Arc<AtomicBool>,
    active: Arc<Mutex<Option<Cancellation>>>,
    failed: watch::Receiver<bool>,
    failure: watch::Sender<bool>,
}
impl Backend {
    /// Injection is used only by offline tests; production constructs a USB actor.
    pub fn channel() -> (Self, mpsc::Receiver<Request>) {
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let (failure, failed) = watch::channel(false);
        (
            Self {
                queue: tx,
                sleeping: Arc::new(AtomicBool::new(false)),
                active: Arc::new(Mutex::new(None)),
                failed,
                failure,
            },
            rx,
        )
    }
    pub fn suspend_pending(&self) {
        self.sleeping.store(true, Ordering::Release);
        if let Some(active) = self.active.lock().unwrap().as_ref() {
            active.cancel();
        }
    }
    pub async fn call(&self, operation: Operation, cancel: Cancellation) -> Result<Output, Error> {
        let (tx, rx) = oneshot::channel();
        let cancellation = cancel.clone();
        let resume = matches!(operation, Operation::Resume);
        if self.sleeping.load(Ordering::Acquire)
            && !matches!(
                operation,
                Operation::Suspend | Operation::Resume | Operation::Barrier
            )
        {
            return Err(Error::NotReady("device sleeping".into()));
        }
        let control = matches!(
            operation,
            Operation::Barrier | Operation::Suspend | Operation::Resume
        );
        let request = Request {
            operation,
            cancel,
            reply: tx,
        };
        if control {
            // mpsc's awaited reservation is FIFO: incoming ordinary requests
            // cannot steal capacity from an already waiting settle/sleep call.
            tokio::select! { biased;
                _ = cancellation.cancelled() => return Err(Error::NotReady("device control cancelled before queueing".into())),
                result = self.queue.send(request) => result.map_err(|_| Error::NotReady("device actor unavailable".into()))?,
            }
        } else {
            self.queue
                .try_send(request)
                .map_err(|_| Error::AlreadyInUse("device queue unavailable or full".into()))?;
        }
        // Resume is ordered ahead of subsequent work in the same actor queue.
        // Clear before awaiting it: a later suspend must remain authoritative.
        if resume {
            self.sleeping.store(false, Ordering::Release);
        }
        tokio::select! {biased;
            _=cancellation.cancelled()=>Err(Error::NotReady("device operation cancelled".into())),
            result=rx=>result.map_err(|_| Error::NotReady("device actor unavailable".into()))?,
        }
    }
    /// Panic recovery drops both session and metadata handles. A new actor must
    /// reopen the canonical store and perform a full attestation; it never reuses
    /// an object that may have been partly mutated during unwinding.
    pub fn start(policy: RuntimePolicy, store: Store) -> Self {
        let initial = Hardware {
            driver: Driver::new(UsbTransport::new()),
            policy: Arc::new(policy),
            store,
            clock: Arc::new(system_time),
        };
        Self::supervise(initial, || {
            Ok(Hardware {
                driver: Driver::new(UsbTransport::new()),
                // Validation may have unwound while holding its high-water
                // mutex. Reload the root-owned disk baseline, never that Arc.
                policy: Arc::new(
                    RuntimePolicy::load(std::path::Path::new(DEFAULT_POLICY)).map_err(|error| {
                        Error::NotReady(format!("SDCP restart policy refused: {error:?}"))
                    })?,
                ),
                store: Store::open(std::path::Path::new("/var/lib/egis-fingerprint"))
                    .map_err(storage)?,
                clock: Arc::new(system_time),
            })
        })
    }
    pub async fn failed(&self) {
        let mut failed = self.failed.clone();
        while !*failed.borrow() {
            if failed.changed().await.is_err() {
                break;
            }
        }
    }
    pub(crate) fn supervision_failed(&self, cause: &str) {
        self.suspend_pending();
        self.failure.send_replace(true);
        eprintln!("Egis supervision failed; requesting service restart: {cause}");
    }
    fn supervise<T, F>(initial: Hardware<T>, mut restart: F) -> Self
    where
        T: Transport + 'static,
        F: FnMut() -> Result<Hardware<T>, Error> + Send + 'static,
    {
        let (backend, mut requests) = Self::channel();
        let sleeping = backend.sleeping.clone();
        let active = backend.active.clone();
        let failure = backend.failure.clone();
        let worker = tokio::spawn(async move {
            let mut actor = Some(initial);
            while let Some(request) = requests.recv().await {
                if sleeping.load(Ordering::Acquire)
                    && !matches!(
                        request.operation,
                        Operation::Suspend | Operation::Resume | Operation::Barrier
                    )
                {
                    let _ = request.reply.send(Err(Error::NotReady(
                        "queued operation revoked by sleep".into(),
                    )));
                    continue;
                }
                *active.lock().unwrap() = Some(request.cancel.clone());
                let result = AssertUnwindSafe(
                    actor
                        .as_mut()
                        .unwrap()
                        .execute(request.operation, &request.cancel),
                )
                .catch_unwind()
                .await;
                *active.lock().unwrap() = None;
                match result {
                    Ok(result) => {
                        if let Err(ref error) = result {
                            eprintln!("Egis operation refused: {error}");
                        }
                        let _ = request.reply.send(result);
                    }
                    Err(_) => {
                        eprintln!(
                            "Egis device actor panicked: dropping session/store and recreating actor; current operation fails closed"
                        );
                        // Close USB and erase the session before reopening metadata.
                        actor.as_mut().unwrap().driver.suspend();
                        drop(actor.take());
                        let _ = request.reply.send(Err(Error::NotReady(
                            "device actor restarted after panic; attempt again".into(),
                        )));
                        actor = Some(restart()?);
                    }
                }
            }
            actor.as_mut().unwrap().driver.abort().await;
            Ok::<(), Error>(())
        });
        // A panic in cleanup/factory (or a failed store reopen) must not leave a
        // zombie service. main observes this and systemd restarts the process.
        let monitor_sleeping = backend.sleeping.clone();
        tokio::spawn(async move {
            let result = worker.await;
            if !matches!(result, Ok(Ok(()))) {
                eprintln!("Egis actor supervision failed: {result:?}; requesting service restart");
            }
            monitor_sleeping.store(true, Ordering::Release);
            let _ = failure.send(true);
        });
        backend
    }
}
struct Hardware<T: Transport> {
    driver: Driver<T>,
    policy: Arc<RuntimePolicy>,
    store: Store,
    clock: Arc<dyn Fn() -> Result<i64, Error> + Send + Sync>,
}
fn system_time() -> Result<i64, Error> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::NotReady("invalid system clock".into()))?
            .as_secs(),
    )
    .map_err(|_| Error::NotReady("system clock overflow".into()))
}

fn storage(error: egis_store::Error) -> Error {
    match error {
        egis_store::Error::DuplicateFinger => Error::FingerAlreadyEnrolled(error.to_string()),
        egis_store::Error::UnknownEnrollment => Error::NoEnrolledPrints(error.to_string()),
        _ => Error::Internal(error.to_string()),
    }
}
fn hardware(error: egis_driver::Error) -> Error {
    if let egis_driver::Error::Duplicate { slot, .. } = error {
        return Error::FingerAlreadyEnrolled(format!(
            "this finger is already saved on the sensor (slot {slot}); an attended root user can review egisctl inventory and egisctl clear-foreign --confirm N"
        ));
    }
    // These errors contain categories, never SDCP secret values.
    Error::NotReady(format!("device operation failed: {error}"))
}
type InventoryReport = (Vec<(u32, String, String)>, bool);

fn id_hex(id: &egis_offline_core::protocol::EnrollmentId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
impl<T: Transport> Hardware<T> {
    fn cleanup_report(
        &self,
        device: &DeviceIdentity,
        inventory: &InventorySnapshot,
    ) -> Result<InventoryReport, Error> {
        let report = self
            .store
            .cleanup_inventory(device, inventory)
            .map_err(storage)?;
        let rows = inventory
            .ids()
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let records: Vec<_> = report.protected.iter().filter(|r| &r.id == id).collect();
                let classification = if records.is_empty() {
                    "foreign".into()
                } else if records.iter().any(|r| &r.device != device) {
                    "protected: metadata device/firmware binding differs".into()
                } else {
                    format!(
                        "ours: {}",
                        records
                            .iter()
                            .map(|r| format!("{}/{}", r.account.name, r.finger.as_str()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                ((i + 1) as u32, id_hex(id), classification)
            })
            .collect();
        Ok((rows, report.safe_to_clear))
    }
    async fn selftest(&mut self, cancel: &Cancellation) -> Result<Output, Error> {
        self.driver.cancel();
        let result = async {
            let now = (self.clock)()?;
            let (trust, options) = self.policy.at(now).map_err(|error| {
                Error::NotReady(format!("SDCP selftest policy refused: {error:?}"))
            })?;
            let attestation = self
                .driver
                .inspect_attestation(&trust, &options, cancel)
                .await
                .map_err(hardware)?;
            // Arming still requires the normal approved-firmware policy gate.
            let device = self.ensure(cancel).await?;
            if device.device_key != attestation.device_key
                || device.firmware_hash != attestation.firmware_hash
            {
                return Err(Error::NotReady(
                    "selftest attested identity changed before arming".into(),
                ));
            }
            let before = self.snapshot(cancel).await?;
            let after =
                InventorySnapshot::new(self.driver.selftest(cancel).await.map_err(hardware)?)
                    .map_err(storage)?;
            if before.ids().len() != after.ids().len()
                || before.ids().iter().any(|id| !after.ids().contains(id))
            {
                return Err(Error::NotReady(
                    "selftest inventory changed; metadata preserved".into(),
                ));
            }
            let (rows, safe) = self.cleanup_report(&device, &after)?;
            Ok(Output::Selftest(attestation, rows, safe))
        }
        .await;
        // No diagnostic session is retained, on success or any refusal.
        self.driver.cancel();
        result
    }
    async fn clear_foreign(
        &mut self,
        device: &DeviceIdentity,
        count: u32,
        cancel: &Cancellation,
    ) -> Result<Output, Error> {
        let mut before = self.snapshot(cancel).await?;
        let report = self
            .store
            .cleanup_inventory(device, &before)
            .map_err(storage)?;
        if !report.safe_to_clear {
            return Err(Error::PrintsNotDeleted("metadata/device binding or missing enrolled ID needs review; all metadata IDs protected, nothing deleted".into()));
        }
        if count > 10 || count as usize != report.foreign.len() {
            return Err(Error::PrintsNotDeleted(format!(
                "confirmation count {count} does not equal foreign count {}; nothing deleted",
                report.foreign.len()
            )));
        }
        let mut deleted = Vec::new();
        for id in report.foreign {
            if cancel.is_cancelled() {
                return Err(Error::PrintsNotDeleted(format!(
                    "cleanup cancelled; verified deleted IDs: {}; metadata unchanged; no retry",
                    deleted.join(", ")
                )));
            }
            // This is the exact selected-ID wire command. Never clear-all.
            eprintln!("Attended foreign cleanup deleting ID {}", id_hex(&id));
            if let Err(error) = self.driver.delete(&id, cancel).await {
                return Err(Error::PrintsNotDeleted(format!(
                    "cleanup stopped at ID {}: {error}; its deletion is unconfirmed; verified deleted IDs: {}; metadata unchanged; inspect inventory, no retry",
                    id_hex(&id),
                    deleted.join(", ")
                )));
            }
            let after = self.snapshot(cancel).await.map_err(|error| Error::PrintsNotDeleted(format!("cleanup post-inventory failed after ID {}: {error}; verified prior deleted IDs: {}; metadata unchanged; no retry", id_hex(&id), deleted.join(", "))))?;
            let expected: Vec<_> = before
                .ids()
                .iter()
                .filter(|old| **old != id)
                .copied()
                .collect();
            if after.ids().len() != expected.len()
                || after.ids().iter().any(|item| !expected.contains(item))
            {
                return Err(Error::PrintsNotDeleted(format!(
                    "cleanup post-inventory mismatch at ID {}; metadata unchanged; no retry",
                    id_hex(&id)
                )));
            }
            let hex = id_hex(&id);
            eprintln!(
                "Attended foreign cleanup verified deleted ID {hex}; host metadata unchanged"
            );
            deleted.push(hex);
            before = after;
        }
        let final_inventory = self.snapshot(cancel).await.map_err(|error| Error::PrintsNotDeleted(format!("cleanup final inventory failed: {error}; verified deleted IDs: {}; metadata unchanged; no retry", deleted.join(", "))))?;
        if final_inventory.ids().len() != before.ids().len()
            || final_inventory
                .ids()
                .iter()
                .any(|id| !before.ids().contains(id))
        {
            return Err(Error::PrintsNotDeleted(
                "cleanup final inventory differs; metadata unchanged; no retry".into(),
            ));
        }
        Ok(Output::Cleared(deleted))
    }
    async fn ensure(&mut self, cancel: &Cancellation) -> Result<DeviceIdentity, Error> {
        let now = (self.clock)()?;
        let (trust, options) = match self.policy.at(now) {
            Ok(policy) => policy,
            Err(error) => {
                self.driver.renew_session();
                return Err(Error::NotReady(format!("SDCP policy refused: {error:?}")));
            }
        };
        let identity = self
            .driver
            .connect(&trust, &options, cancel)
            .await
            .map_err(hardware)?;
        let device = DeviceIdentity {
            device_key: identity.device_key,
            firmware_hash: identity.firmware_hash,
        };
        Ok(device)
    }
    async fn snapshot(&mut self, cancel: &Cancellation) -> Result<InventorySnapshot, Error> {
        InventorySnapshot::new(self.driver.inventory(cancel).await.map_err(hardware)?)
            .map_err(storage)
    }
    async fn execute(
        &mut self,
        operation: Operation,
        cancel: &Cancellation,
    ) -> Result<Output, Error> {
        if matches!(operation, Operation::Selftest) {
            return self.selftest(cancel).await;
        }
        if matches!(operation, Operation::Policy) {
            let mode = match self.policy.nonce_mode() {
                egis_offline_core::sdcp::NonceMode::Fresh => "fresh",
                egis_offline_core::sdcp::NonceMode::ZeroFirmwareRequired => {
                    "zero-firmware-required"
                }
            };
            return Ok(Output::Policy(
                mode.into(),
                self.policy
                    .nonce_fallback_reason()
                    .unwrap_or("fresh challenge default")
                    .into(),
            ));
        }
        // Metadata absence cannot authenticate anyone and requires no USB arming.
        if let Operation::List(ref account) = operation
            && !self.store.has_enrollments(account).map_err(storage)?
        {
            return Ok(Output::Fingers(Vec::new()));
        }
        if matches!(operation, Operation::Inspect) {
            // Diagnostic paths must close any previous session even if clock
            // or operation-time policy validation refuses the inspection.
            self.driver.cancel();
            let now = (self.clock)()?;
            let (trust, options) = self.policy.at(now).map_err(|error| {
                Error::NotReady(format!("SDCP inspection policy refused: {error:?}"))
            })?;
            return self
                .driver
                .inspect_attestation(&trust, &options, cancel)
                .await
                .map(Output::Attestation)
                .map_err(hardware);
        }
        match operation {
            Operation::Suspend => {
                self.driver.abort().await;
                self.driver.suspend();
                return Ok(Output::Ready);
            }
            Operation::Resume => self.driver.resume(),
            Operation::Barrier => return Ok(Output::Ready),
            _ => {}
        }
        if cancel.is_cancelled() {
            return Err(Error::NotReady("operation cancelled".into()));
        }
        // Explicit firmware fallback uses at most one zero identify nonce per
        // freshly attested application secret. Ordinary fresh-nonce mode stays warm.
        if self.policy.nonce_mode() == egis_offline_core::sdcp::NonceMode::ZeroFirmwareRequired
            && matches!(operation, Operation::Verify(..) | Operation::Enroll(..))
        {
            eprintln!(
                "SECURITY POLICY: zero-challenge identify: renewing attested session; reason: {}",
                self.policy
                    .nonce_fallback_reason()
                    .unwrap_or("missing fallback reason")
            );
            self.driver.renew_session();
        }
        let device = self.ensure(cancel).await?;
        match operation {
            Operation::Ensure | Operation::Resume => Ok(Output::Ready),
            Operation::Inventory => {
                let inventory = self.snapshot(cancel).await?;
                let (rows, safe) = self.cleanup_report(&device, &inventory)?;
                Ok(Output::Inventory(rows, safe))
            }
            Operation::ClearForeign(count) => self.clear_foreign(&device, count, cancel).await,
            Operation::List(account) => {
                let inventory = self.snapshot(cancel).await?;
                let report = self.store.inventory(&device, &inventory).map_err(storage)?;
                // Missing entries are retained and reported as unavailable; never GC.
                if report.missing.iter().any(|item| item.account == account) {
                    return Err(Error::NotReady(
                        "host fingerprint missing on chip; metadata preserved".into(),
                    ));
                }
                let fingers = self
                    .store
                    .list_fingers(&account, &device)
                    .map_err(storage)?;
                Ok(Output::Fingers(
                    fingers.into_iter().map(|f| f.as_str().to_owned()).collect(),
                ))
            }
            Operation::Verify(account, finger) => {
                let inventory = self.snapshot(cancel).await?;
                let mut enrollments = self
                    .store
                    .authorized(&account, &device, &inventory)
                    .map_err(storage)?;
                if finger != "any" {
                    let selected: Finger = finger.parse().map_err(storage)?;
                    let report = self.store.inventory(&device, &inventory).map_err(storage)?;
                    let ids = report
                        .known
                        .iter()
                        .filter(|e| e.account == account && e.finger == selected)
                        .map(|e| e.id)
                        .collect::<Vec<_>>();
                    enrollments.retain(|e| ids.contains(&e.id));
                }
                if enrollments.is_empty() {
                    return Err(Error::NoEnrolledPrints(
                        "no authorized present fingerprint".into(),
                    ));
                }
                let result = self
                    .driver
                    .verify(&enrollments, self.policy.nonce_mode(), cancel)
                    .await
                    .map_err(hardware)?;
                let matched = match result {
                    VerifyOutcome::Match(id) => {
                        let report = self.store.inventory(&device, &inventory).map_err(storage)?;
                        Some(
                            report
                                .known
                                .iter()
                                .find(|entry| entry.account == account && entry.id == id)
                                .ok_or_else(|| {
                                    Error::Internal("matched print has no authorized finger".into())
                                })?
                                .finger,
                        )
                    }
                    VerifyOutcome::NoMatch => None,
                };
                Ok(Output::VerifiedFinger(matched))
            }
            Operation::Enroll(account, finger, progress, authorize) => {
                let before = self.snapshot(cancel).await?;
                let plan = self
                    .store
                    .prepare_enroll(&account, finger, &device, &before)
                    .map_err(storage)?;
                let enrollment = self
                    .driver
                    .enroll(self.policy.nonce_mode(), cancel, move |p| {
                        let _ = progress.send(p);
                    })
                    .await
                    .map_err(hardware)?;
                let after = self.snapshot(cancel).await?;
                if cancel.is_cancelled() {
                    return Err(Error::NotReady(
                        "enrollment cancelled; chip inventory requires review".into(),
                    ));
                }
                authorize.await.map_err(|error| Error::PermissionDenied(format!(
                    "enrollment authorization revoked; committed chip ID remains foreign: {error}"
                )))?;
                if cancel.is_cancelled() {
                    return Err(Error::PermissionDenied(
                        "enrollment cancelled before metadata commit; chip ID remains foreign"
                            .into(),
                    ));
                }
                self.store
                    .commit_enroll(plan, enrollment.id, &after)
                    .map_err(storage)?;
                Ok(Output::Enrolled)
            }
            Operation::Delete(account, selected) => {
                let fingers = if let Some(finger) = selected {
                    vec![finger]
                } else {
                    self.store
                        .list_fingers(&account, &device)
                        .map_err(storage)?
                };
                if fingers.is_empty() {
                    return Err(Error::NoEnrolledPrints("no authorized fingerprint".into()));
                }
                for finger in fingers {
                    let before = self.snapshot(cancel).await?;
                    let plan = self
                        .store
                        .prepare_delete(&account, finger, &device, &before)
                        .map_err(storage)?;
                    if !before.ids().contains(&plan.id()) {
                        // Explicit deletion of a provably missing binding needs no
                        // chip mutation. Foreign IDs in this inventory stay intact.
                        self.store.commit_delete(plan, &before).map_err(storage)?;
                        continue;
                    }
                    let deletion = self.driver.delete(&plan.id(), cancel).await;
                    // Once deletion was attempted, cancellation cannot discard a
                    // confirmed mutation. A fresh token also repairs lost replies.
                    let reconciliation = Cancellation::new();
                    if deletion.is_err() && self.ensure(&reconciliation).await? != device {
                        return Err(Error::PrintsNotDeleted(
                            "device identity changed during delete reconciliation".into(),
                        ));
                    }
                    let after = self.snapshot(&reconciliation).await?;
                    if after.ids().contains(&plan.id()) {
                        deletion.map_err(hardware)?;
                        return Err(Error::PrintsNotDeleted(
                            "selected ID remains on chip".into(),
                        ));
                    }
                    self.store.commit_delete(plan, &after).map_err(storage)?;
                }
                Ok(Output::Deleted)
            }
            Operation::Suspend
            | Operation::Barrier
            | Operation::Inspect
            | Operation::Policy
            | Operation::Selftest => {
                unreachable!()
            }
        }
    }
}

#[cfg(test)]
#[path = "../../driver/tests/support/fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[cfg(test)]
#[path = "../../driver/tests/support/mock.rs"]
#[allow(dead_code)]
mod mock;
#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "current_thread")]
    async fn full_queue_reserves_fifo_capacity_for_each_control_operation() {
        use super::*;
        for operation in [Operation::Barrier, Operation::Suspend, Operation::Resume] {
            let (backend, mut requests) = Backend::channel();
            let mut replies = Vec::new();
            for _ in 0..QUEUE_CAPACITY {
                let (reply, response) = oneshot::channel();
                backend
                    .queue
                    .try_send(Request {
                        operation: Operation::Ensure,
                        cancel: Cancellation::new(),
                        reply,
                    })
                    .unwrap();
                replies.push(response);
            }
            let mut control = Box::pin(backend.call(operation, Cancellation::new()));
            assert!(futures_util::poll!(control.as_mut()).is_pending());
            requests
                .recv()
                .await
                .unwrap()
                .reply
                .send(Ok(Output::Ready))
                .unwrap();
            // The queued control reservation owns the newly freed capacity.
            assert!(matches!(
                backend.call(Operation::Ensure, Cancellation::new()).await,
                Err(Error::AlreadyInUse(_))
            ));
            let drain = async {
                let mut controls = 0;
                for _ in 0..QUEUE_CAPACITY {
                    let request = requests.recv().await.unwrap();
                    if matches!(
                        request.operation,
                        Operation::Barrier | Operation::Suspend | Operation::Resume
                    ) {
                        controls += 1;
                    }
                    request.reply.send(Ok(Output::Ready)).unwrap();
                }
                assert_eq!(controls, 1);
            };
            let (result, ()) = tokio::join!(control, drain);
            assert!(matches!(result, Ok(Output::Ready)));
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn waiting_control_cancels_without_leaving_a_queued_request() {
        use super::*;
        let (backend, mut requests) = Backend::channel();
        for _ in 0..QUEUE_CAPACITY {
            let (reply, _) = oneshot::channel();
            backend
                .queue
                .try_send(Request {
                    operation: Operation::Ensure,
                    cancel: Cancellation::new(),
                    reply,
                })
                .unwrap();
        }
        let cancel = Cancellation::new();
        let mut control = Box::pin(backend.call(Operation::Barrier, cancel.clone()));
        assert!(futures_util::poll!(control.as_mut()).is_pending());
        cancel.cancel();
        assert!(matches!(control.await, Err(Error::NotReady(_))));
        for _ in 0..QUEUE_CAPACITY {
            assert!(matches!(
                requests.recv().await.unwrap().operation,
                Operation::Ensure
            ));
        }
        assert!(requests.try_recv().is_err());
    }
    use super::*;
    use mock::{Mock, Trace};
    use std::sync::atomic::AtomicI64;
    fn account() -> Account {
        Account::new(1000, "test-user").unwrap()
    }
    fn new_actor(zero: bool, enrolled: bool) -> (Hardware<Mock>, Arc<Trace>, Arc<AtomicI64>) {
        let fixture = fixture::Fixture::new();
        actor_with_fixture(fixture, zero, enrolled)
    }
    fn actor_with_fixture(
        fixture: fixture::Fixture,
        zero: bool,
        enrolled: bool,
    ) -> (Hardware<Mock>, Arc<Trace>, Arc<AtomicI64>) {
        let policy = Arc::new(fixture.runtime_policy(zero));
        let identity = fixture.identity();
        let device = DeviceIdentity {
            device_key: identity.device_key,
            firmware_hash: identity.firmware_hash,
        };
        let id = [9; 32];
        let (transport, _, trace) =
            Mock::with_fixture(fixture, if enrolled { vec![id] } else { vec![] });
        let mut store = Store::memory();
        if enrolled {
            let plan = store
                .prepare_enroll(
                    &account(),
                    Finger::RightThumb,
                    &device,
                    &InventorySnapshot::new(vec![]).unwrap(),
                )
                .unwrap();
            store
                .commit_enroll(plan, id, &InventorySnapshot::new(vec![id]).unwrap())
                .unwrap();
        }
        let clock = Arc::new(AtomicI64::new(fixture::NOW));
        let now = clock.clone();
        (
            Hardware {
                driver: Driver::new(transport),
                policy,
                store,
                clock: Arc::new(move || Ok(now.load(Ordering::Relaxed))),
            },
            trace,
            clock,
        )
    }
    fn connects(trace: &Trace) -> usize {
        trace
            .frames
            .lock()
            .unwrap()
            .iter()
            .filter(|frame| frame[14..].starts_with(&[0x50, 0x57]))
            .count()
    }
    struct CleanupMock {
        inner: Mock,
        mode: u8,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl Transport for CleanupMock {
        async fn open(
            &mut self,
            deadline: tokio::time::Instant,
            cancel: &Cancellation,
        ) -> egis_driver::Result<()> {
            self.inner.open(deadline, cancel).await
        }
        async fn control(
            &mut self,
            setup: egis_driver::transport::Control,
            deadline: tokio::time::Instant,
            cancel: &Cancellation,
        ) -> egis_driver::Result<Vec<u8>> {
            self.inner.control(setup, deadline, cancel).await
        }
        async fn interrupt(
            &mut self,
            deadline: tokio::time::Instant,
            cancel: &Cancellation,
        ) -> egis_driver::Result<Vec<u8>> {
            self.inner.interrupt(deadline, cancel).await
        }
        fn close(&mut self) {
            self.inner.close();
        }
        async fn exchange(
            &mut self,
            frame: &[u8],
            deadline: tokio::time::Instant,
            cancel: &Cancellation,
        ) -> egis_driver::Result<Vec<u8>> {
            let body = &frame[14..];
            if body.starts_with(&[0x50, 0x18, 4]) {
                let n = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
                if self.mode == 2 && n == 2 {
                    return Err(egis_driver::Error::Usb(
                        "synthetic second selected-delete failure".into(),
                    ));
                }
                let result = self.inner.exchange(frame, deadline, cancel).await;
                if self.mode == 3 {
                    cancel.cancel();
                }
                return result;
            }
            if body == egis_driver::wire::LIST
                && self.mode == 1
                && self.attempts.load(Ordering::Relaxed) > 0
            {
                return Ok(fixture::response(&[0xee; 32], 0x9000));
            }
            self.inner.exchange(frame, deadline, cancel).await
        }
    }
    fn cleanup_actor(
        ids: Vec<[u8; 32]>,
        mode: u8,
    ) -> (
        Hardware<CleanupMock>,
        Arc<Trace>,
        Arc<std::sync::atomic::AtomicUsize>,
        DeviceIdentity,
    ) {
        let f = fixture::Fixture::new();
        let identity = f.identity();
        let device = DeviceIdentity {
            device_key: identity.device_key,
            firmware_hash: identity.firmware_hash,
        };
        let policy = Arc::new(f.runtime_policy(false));
        let (inner, _, trace) = Mock::with_fixture(f, ids);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut store = Store::memory();
        let plan = store
            .prepare_enroll(
                &account(),
                Finger::RightThumb,
                &device,
                &InventorySnapshot::new(vec![]).unwrap(),
            )
            .unwrap();
        store
            .commit_enroll(
                plan,
                [9; 32],
                &InventorySnapshot::new(vec![[9; 32]]).unwrap(),
            )
            .unwrap();
        (
            Hardware {
                driver: Driver::new(CleanupMock {
                    inner,
                    mode,
                    attempts: attempts.clone(),
                }),
                policy,
                store,
                clock: Arc::new(|| Ok(fixture::NOW)),
            },
            trace,
            attempts,
            device,
        )
    }
    #[tokio::test(flavor = "current_thread")]
    async fn selected_delete_reconciles_cancel_and_prior_loss_without_foreign_mutation() {
        for (ids, mode, expected_attempts) in [
            (vec![[7; 32]], 0, 0),
            (vec![[9; 32], [7; 32]], 3, 1),
            (vec![[9; 32], [7; 32]], 0, 1),
        ] {
            let (mut actor, _, attempts, device) = cleanup_actor(ids, mode);
            let cancel = Cancellation::new();
            actor
                .execute(
                    Operation::Delete(account(), Some(Finger::RightThumb)),
                    &cancel,
                )
                .await
                .unwrap();
            assert_eq!(attempts.load(Ordering::Relaxed), expected_attempts);
            assert!(
                actor
                    .store
                    .enrollments(&account(), &device)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                actor.snapshot(&Cancellation::new()).await.unwrap().ids(),
                &[[7; 32]]
            );
        }
        // A changed complete inventory must not retire host metadata.
        let (mut actor, _, _, device) = cleanup_actor(vec![[9; 32], [7; 32]], 1);
        assert!(
            actor
                .execute(
                    Operation::Delete(account(), Some(Finger::RightThumb)),
                    &Cancellation::new()
                )
                .await
                .is_err()
        );
        assert_eq!(
            actor.store.enrollments(&account(), &device).unwrap().len(),
            1
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn foreign_cleanup_mismatched_count_and_binding_issue_zero_deletes() {
        let (mut actor, _, attempts, device) = cleanup_actor(vec![[9; 32], [7; 32]], 0);
        let baseline = actor.store.enrollments(&account(), &device).unwrap();
        assert!(matches!(
            actor
                .execute(Operation::ClearForeign(2), &Cancellation::new())
                .await,
            Err(Error::PrintsNotDeleted(_))
        ));
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        let mut changed = device.clone();
        changed.firmware_hash[0] ^= 1;
        actor.ensure(&Cancellation::new()).await.unwrap();
        assert!(matches!(
            actor.clear_foreign(&changed, 1, &Cancellation::new()).await,
            Err(Error::PrintsNotDeleted(_))
        ));
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        assert_eq!(
            actor.store.enrollments(&account(), &device).unwrap(),
            baseline
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn foreign_cleanup_mixed_inventory_preserves_ours_and_metadata() {
        let (mut actor, _, attempts, device) = cleanup_actor(vec![[7; 32], [9; 32], [8; 32]], 0);
        let baseline = actor.store.enrollments(&account(), &device).unwrap();
        let result = actor
            .execute(Operation::ClearForeign(2), &Cancellation::new())
            .await
            .unwrap();
        let Output::Cleared(deleted) = result else {
            panic!("wrong cleanup output");
        };
        assert_eq!(deleted, vec![id_hex(&[7; 32]), id_hex(&[8; 32])]);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(
            actor.snapshot(&Cancellation::new()).await.unwrap().ids(),
            &[[9; 32]]
        );
        assert_eq!(
            actor.store.enrollments(&account(), &device).unwrap(),
            baseline
        );
        assert!(
            matches!(actor.execute(Operation::ClearForeign(0), &Cancellation::new()).await, Ok(Output::Cleared(ids)) if ids.is_empty())
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn foreign_cleanup_bad_post_inventory_partial_failure_and_cancel_never_retry() {
        for (mode, expected_attempts) in [(1, 1), (2, 2), (3, 1)] {
            let (mut actor, _, attempts, device) =
                cleanup_actor(vec![[9; 32], [7; 32], [8; 32]], mode);
            let baseline = actor.store.enrollments(&account(), &device).unwrap();
            let cancel = Cancellation::new();
            let result = actor.execute(Operation::ClearForeign(2), &cancel).await;
            assert!(
                matches!(result, Err(Error::PrintsNotDeleted(_))),
                "mode={mode} result={result:?}"
            );
            assert_eq!(attempts.load(Ordering::Relaxed), expected_attempts);
            assert_eq!(
                actor.store.enrollments(&account(), &device).unwrap(),
                baseline
            );
            if mode == 3 {
                assert!(cancel.is_cancelled());
            }
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn no_touch_selftest_attests_arms_disarms_without_touch_capture_commit_or_mutation() {
        let (mut actor, trace, attempts, device) = cleanup_actor(vec![[9; 32], [7; 32]], 0);
        let baseline = actor.store.enrollments(&account(), &device).unwrap();
        let result = actor
            .execute(Operation::Selftest, &Cancellation::new())
            .await
            .unwrap();
        assert!(matches!(result, Output::Selftest(_, rows, true) if rows.len() == 2));
        assert_eq!(trace.interrupts.load(Ordering::Relaxed), 0);
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        let frames = trace.frames.lock().unwrap();
        assert!(frames.iter().any(|f| &f[14..] == egis_driver::wire::ENROLL));
        assert!(
            !frames.iter().any(|f| &f[14..] == egis_driver::wire::CAPTURE
                || &f[14..] == egis_driver::wire::ENROLL_START
                || &f[14..] == egis_driver::wire::COMMIT_START
                || f[14..].starts_with(&[0x50, 0x16, 3]))
        );
        assert!(actor.driver.identity().is_err());
        assert_eq!(actor.driver.state(), egis_driver::State::Cold);
        assert_eq!(
            actor.store.enrollments(&account(), &device).unwrap(),
            baseline
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn operation_time_crl_expiry_revokes_warm_session_before_touch() {
        let (mut actor, trace, clock) = new_actor(false, true);
        assert!(matches!(
            actor.execute(Operation::Ensure, &Cancellation::new()).await,
            Ok(Output::Ready)
        ));
        assert_eq!(connects(&trace), 1);
        clock.store(fixture::NOW + 501, Ordering::Relaxed);
        let result = actor
            .execute(
                Operation::Verify(account(), "any".into()),
                &Cancellation::new(),
            )
            .await;
        let Err(Error::NotReady(reason)) = result else {
            panic!("stale CRL accepted");
        };
        assert!(
            reason.contains("root.crl") && reason.contains("nextUpdate"),
            "{reason}"
        );
        assert!(trace.nonces.lock().unwrap().is_empty());
        assert!(actor.driver.identity().is_err());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn authenticated_match_maps_exact_finger_and_never_crosses_selection() {
        let (mut actor, trace, _) = new_actor(false, true);
        let cancel = Cancellation::new();
        let (progress, _) = mpsc::unbounded_channel();
        actor
            .execute(
                Operation::Enroll(
                    account(),
                    Finger::LeftThumb,
                    progress,
                    Box::pin(async { Ok(()) }),
                ),
                &cancel,
            )
            .await
            .unwrap();
        trace.matched_slot.store(1, Ordering::Relaxed);
        assert!(matches!(
            actor
                .execute(Operation::Verify(account(), "any".into()), &cancel)
                .await,
            Ok(Output::VerifiedFinger(Some(Finger::LeftThumb)))
        ));
        // The full chip CHECK list does not authorize another selected finger.
        assert!(
            actor
                .execute(Operation::Verify(account(), "right-thumb".into()), &cancel)
                .await
                .is_err()
        );
        trace.matched_slot.store(0, Ordering::Relaxed);
        assert!(matches!(
            actor
                .execute(Operation::Verify(account(), "any".into()), &cancel)
                .await,
            Ok(Output::VerifiedFinger(Some(Finger::RightThumb)))
        ));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn final_enrollment_refusal_precedes_metadata_and_preserves_foreign_chip_id() {
        let (mut actor, _, _) = new_actor(false, false);
        let (tx, _) = mpsc::unbounded_channel();
        let result = actor
            .execute(
                Operation::Enroll(
                    account(),
                    Finger::LeftThumb,
                    tx,
                    Box::pin(async {
                        Err(Error::PermissionDenied("synthetic requester exit".into()))
                    }),
                ),
                &Cancellation::new(),
            )
            .await;
        assert!(
            matches!(result, Err(Error::PermissionDenied(reason)) if reason.contains("remains foreign"))
        );
        let device = actor.ensure(&Cancellation::new()).await.unwrap();
        let ids = actor.snapshot(&Cancellation::new()).await.unwrap();
        assert_eq!(ids.ids().len(), 1);
        assert!(
            actor
                .store
                .list_fingers(&account(), &device)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            actor.store.inventory(&device, &ids).unwrap().foreign.len(),
            1
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn zero_policy_glue_reconnects_before_every_verify_and_enroll() {
        let (mut actor, trace, _) = new_actor(true, true);
        for _ in 0..2 {
            assert!(matches!(
                actor
                    .execute(
                        Operation::Verify(account(), "any".into()),
                        &Cancellation::new()
                    )
                    .await,
                Ok(Output::VerifiedFinger(Some(Finger::RightThumb)))
            ));
        }
        let (tx, _rx) = mpsc::unbounded_channel();
        assert!(matches!(
            actor
                .execute(
                    Operation::Enroll(account(), Finger::LeftThumb, tx, Box::pin(async { Ok(()) })),
                    &Cancellation::new()
                )
                .await,
            Ok(Output::Enrolled)
        ));
        assert_eq!(connects(&trace), 3);
        assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
        let nonces = trace.nonces.lock().unwrap();
        assert_eq!(&nonces[..2], &[[0; 32]; 2]);
        // Enrollment duplicate diagnostics are fresh even under an explicitly
        // reviewed zero-nonce authentication fallback.
        assert_ne!(nonces[2], [0; 32]);
        // No application secret file or persistence API exists in Store.
        assert!(actor.store.has_enrollments(&account()).unwrap());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn inspect_production_glue_closes_session_and_does_not_enroll() {
        let (mut actor, trace, _) = new_actor(false, false);
        assert!(matches!(
            actor
                .execute(Operation::Inspect, &Cancellation::new())
                .await,
            Ok(Output::Attestation(_))
        ));
        assert!(actor.driver.identity().is_err());
        assert_eq!(actor.driver.state(), egis_driver::State::Cold);
        assert!(!actor.store.has_enrollments(&account()).unwrap());
        assert!(trace.closes.load(Ordering::Relaxed) >= 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn inspection_policy_and_clock_errors_close_warm_session_before_return() {
        let (mut actor, trace, clock) = new_actor(false, false);
        actor
            .execute(Operation::Ensure, &Cancellation::new())
            .await
            .unwrap();
        assert!(actor.driver.identity().is_ok());
        let frames_before = trace.frames.lock().unwrap().len();
        clock.store(fixture::NOW + 501, Ordering::Relaxed);
        let Err(Error::NotReady(reason)) = actor
            .execute(Operation::Inspect, &Cancellation::new())
            .await
        else {
            panic!("stale CRL inspection accepted");
        };
        assert!(
            reason.contains("root.crl") && reason.contains("nextUpdate"),
            "{reason}"
        );
        assert!(actor.driver.identity().is_err());
        assert_eq!(actor.driver.state(), egis_driver::State::Cold);
        assert_eq!(trace.frames.lock().unwrap().len(), frames_before);
        assert_eq!(trace.closes.load(Ordering::Relaxed), 1);

        clock.store(fixture::NOW, Ordering::Relaxed);
        actor
            .execute(Operation::Ensure, &Cancellation::new())
            .await
            .unwrap();
        assert!(actor.driver.identity().is_ok());
        actor.clock = Arc::new(|| Err(Error::NotReady("injected clock failure".into())));
        assert!(
            actor
                .execute(Operation::Inspect, &Cancellation::new())
                .await
                .is_err()
        );
        assert!(actor.driver.identity().is_err());
        assert_eq!(actor.driver.state(), egis_driver::State::Cold);
        assert_eq!(trace.closes.load(Ordering::Relaxed), 2);
        assert!(trace.nonces.lock().unwrap().is_empty());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn production_glue_requires_leaf_crl_coverage_before_connect() {
        let mut fixture = fixture::Fixture::new();
        fixture.add_intermediate_without_leaf_crl();
        let (mut actor, trace, _) = actor_with_fixture(fixture, false, false);
        assert!(actor.policy.at(fixture::NOW).unwrap().1.require_crl);
        assert!(
            actor
                .execute(Operation::Ensure, &Cancellation::new())
                .await
                .is_err()
        );
        assert!(actor.driver.identity().is_err());
        assert!(trace.nonces.lock().unwrap().is_empty());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn unregistered_account_list_exits_without_usb_or_session() {
        let (mut actor, trace, _) = new_actor(false, false);
        assert!(
            matches!(actor.execute(Operation::List(account()), &Cancellation::new()).await, Ok(Output::Fingers(fingers)) if fingers.is_empty())
        );
        assert_eq!(trace.opens.load(Ordering::Relaxed), 0);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn panic_discards_actor_and_restart_reopens_metadata_before_new_work() {
        let (actor, trace, _) = new_actor(false, false);
        trace.fault.store(11, Ordering::Relaxed);
        let restarted = Arc::new(AtomicBool::new(false));
        let new_actor_created = restarted.clone();
        let backend = Backend::supervise(actor, move || {
            new_actor_created.store(true, Ordering::Release);
            Ok(new_actor(false, false).0)
        });
        assert!(
            backend
                .call(Operation::Ensure, Cancellation::new())
                .await
                .is_err()
        );
        assert!(matches!(
            backend.call(Operation::Ensure, Cancellation::new()).await,
            Ok(Output::Ready)
        ));
        assert!(restarted.load(Ordering::Acquire));
        assert!(trace.closes.load(Ordering::Relaxed) >= 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn panic_reopens_disk_metadata_with_same_device_before_next_match() {
        use std::os::unix::fs::PermissionsExt;
        static SEQUENCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "egis-runtime-reopen-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("store");
        let uid = rustix::process::geteuid().as_raw();
        let fixture = fixture::Fixture::new();
        let policy = Arc::new(fixture.runtime_policy(false));
        let old_policy = Arc::downgrade(&policy);
        let identity = fixture.identity();
        let device = DeviceIdentity {
            device_key: identity.device_key,
            firmware_hash: identity.firmware_hash,
        };
        let id = [9; 32];
        let mut store = Store::open_for_owner(&path, uid).unwrap();
        let plan = store
            .prepare_enroll(
                &account(),
                Finger::RightThumb,
                &device,
                &InventorySnapshot::new(vec![]).unwrap(),
            )
            .unwrap();
        store
            .commit_enroll(plan, id, &InventorySnapshot::new(vec![id]).unwrap())
            .unwrap();
        let original_metadata = std::fs::read(path.join("metadata.json")).unwrap();
        let (transport, _, trace) = Mock::with_fixture(fixture.clone(), vec![id]);
        trace.fault.store(11, Ordering::Relaxed);
        let actor = Hardware {
            driver: Driver::new(transport),
            policy,
            store,
            clock: Arc::new(|| Ok(fixture::NOW)),
        };
        let reopen = path.clone();
        let backend = Backend::supervise(actor, move || {
            let (transport, _, _) = Mock::with_fixture(fixture.clone(), vec![id]);
            Ok(Hardware {
                driver: Driver::new(transport),
                policy: Arc::new(fixture.runtime_policy(false)),
                store: Store::open_for_owner(&reopen, uid).map_err(storage)?,
                clock: Arc::new(|| Ok(fixture::NOW)),
            })
        });
        assert!(
            backend
                .call(
                    Operation::Verify(account(), "any".into()),
                    Cancellation::new()
                )
                .await
                .is_err()
        );
        assert!(matches!(
            backend
                .call(
                    Operation::Verify(account(), "any".into()),
                    Cancellation::new()
                )
                .await,
            Ok(Output::VerifiedFinger(Some(Finger::RightThumb)))
        ));
        assert!(
            old_policy.upgrade().is_none(),
            "policy object survived actor panic"
        );
        assert_eq!(
            std::fs::read(path.join("metadata.json")).unwrap(),
            original_metadata
        );
        assert!(!path.join("application-secret.bin").exists());
        backend
            .call(Operation::Suspend, Cancellation::new())
            .await
            .unwrap();
        drop(backend);
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn failed_actor_reopen_is_supervised_and_requests_service_restart() {
        let (actor, trace, _) = new_actor(false, false);
        trace.fault.store(11, Ordering::Relaxed);
        let backend = Backend::supervise(actor, || {
            Err(Error::Internal("injected store reopen failure".into()))
        });
        assert!(
            backend
                .call(Operation::Ensure, Cancellation::new())
                .await
                .is_err()
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), backend.failed())
            .await
            .unwrap();
        assert!(
            backend
                .call(Operation::Ensure, Cancellation::new())
                .await
                .is_err()
        );
    }
}
