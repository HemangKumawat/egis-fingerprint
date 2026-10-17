// SPDX-License-Identifier: LGPL-2.1-or-later
// Device protocol and phase ordering derived from Joshua Grisham's egismoc
// driver (libfprint !547), Copyright (C) 2023-2025 Joshua Grisham.
// Copyright (C) 2026 Hemang Kumawat. This library is free software under the
// GNU Lesser General Public License 2.1 or later; WITHOUT ANY WARRANTY.
#![forbid(unsafe_code)]
pub mod transport;
pub mod wire;
use egis_offline_core::{
    protocol::{self, ConnectResponse, EnrollmentId, MAX_SLOTS},
    sdcp::{AuthorizedEnrollment, NonceMode, PendingConnect, Session, TrustPolicy},
    trust::ValidationOptions,
};
use std::{future::Future, time::Duration};
use tokio::{sync::watch, time::Instant};
use transport::{Control, Transport};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Core(egis_offline_core::Error),
    Usb(String),
    Protocol(&'static str),
    /// A well-framed reply belongs to a different command, or its declared
    /// frame/type/length cannot belong to this command. Never an auth result.
    ReplyShape(&'static str),
    Cancelled,
    TimedOut,
    Suspended,
    NotReady,
    NoDevice,
    AmbiguousDevice,
    NoEnrollment,
    Full,
    Duplicate {
        id: EnrollmentId,
        slot: usize,
    },
    Missing,
    Hot,
    RetryLimit,
}
impl From<egis_offline_core::Error> for Error {
    fn from(value: egis_offline_core::Error) -> Self {
        Self::Core(value)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone)]
pub struct Cancellation(watch::Sender<bool>);
impl Default for Cancellation {
    fn default() -> Self {
        Self::new()
    }
}
impl Cancellation {
    pub fn new() -> Self {
        Self(watch::channel(false).0)
    }
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    pub async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}
pub(crate) async fn bounded<T>(
    cancel: &Cancellation,
    deadline: Instant,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! { biased;
        _=cancel.cancelled()=>Err(Error::Cancelled),
        _=tokio::time::sleep_until(deadline)=>Err(Error::TimedOut),
        result=future=>result,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Cold,
    Ready,
    Suspended,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    Match(EnrollmentId),
    NoMatch,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollProgress {
    Stage(u8, u8),
    WholeFinger,
    CenterFinger,
    CleanSensor,
    Retry,
    /// Public firmware status only; never an SDCP secret or authentication.
    SensorStatus(u16),
    /// Authenticated duplicate; slot is the 1-based complete inventory index.
    Duplicate {
        id: EnrollmentId,
        slot: usize,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub device_key: [u8; 65],
    pub firmware_hash: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationInfo {
    pub model_certificate_hash: [u8; 32],
    pub device_key: [u8; 65],
    pub firmware_hash: [u8; 32],
    pub firmware_version: String,
}

/// A conservative time-based heat budget until attended measurements yield a
/// sensor-specific profile. It accounts for all armed time and allows cooling
/// through a single timer; idle performs no periodic work. This is a model, not
/// a claim that the laptop's sensor temperature is known.
pub struct HeatBudget {
    debt: f64,
    last: Instant,
    hot_after: Duration,
    cold_after: Duration,
}
impl Default for HeatBudget {
    fn default() -> Self {
        Self {
            debt: 0.,
            last: Instant::now(),
            hot_after: Duration::from_secs(30),
            cold_after: Duration::from_secs(90),
        }
    }
}
impl HeatBudget {
    pub fn new(hot_after: Duration, cold_after: Duration) -> Result<Self> {
        if hot_after.is_zero() || cold_after.is_zero() {
            return Err(Error::Protocol("invalid heat profile"));
        }
        Ok(Self {
            debt: 0.,
            last: Instant::now(),
            hot_after,
            cold_after,
        })
    }
    fn cooling(&mut self) {
        let now = Instant::now();
        self.debt = (self.debt
            - now.duration_since(self.last).as_secs_f64() / self.cold_after.as_secs_f64())
        .max(0.);
        self.last = now;
    }
    fn require(&mut self) -> Result<()> {
        self.cooling();
        if self.debt >= 1. {
            Err(Error::Hot)
        } else {
            Ok(())
        }
    }
    fn active(&mut self, duration: Duration) {
        let now = Instant::now();
        // Only time outside the active window counts as cooling.
        let idle = now.duration_since(self.last).saturating_sub(duration);
        self.debt = (self.debt - idle.as_secs_f64() / self.cold_after.as_secs_f64()).max(0.)
            + duration.as_secs_f64() / self.hot_after.as_secs_f64();
        self.last = now;
    }
    pub fn cooling_remaining(&mut self) -> Duration {
        self.cooling();
        if self.debt >= 1. {
            self.cold_after.mul_f64((self.debt - 0.5).max(0.))
        } else {
            Duration::ZERO
        }
    }
}

pub struct Driver<T: Transport> {
    transport: T,
    session: Option<Session>,
    claim: Option<ConnectResponse>,
    state: State,
    initialized: bool,
    heat: HeatBudget,
    firmware: Option<String>,
}
impl<T: Transport> Driver<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            session: None,
            claim: None,
            state: State::Cold,
            initialized: false,
            heat: HeatBudget::default(),
            firmware: None,
        }
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn firmware(&self) -> Option<&str> {
        self.firmware.as_deref()
    }
    pub fn identity(&self) -> Result<Identity> {
        let (device_key, firmware_hash) = self
            .session
            .as_ref()
            .ok_or(Error::NotReady)?
            .device_identity();
        Ok(Identity {
            device_key,
            firmware_hash,
        })
    }
    /// The opaque return value is the core's Zeroizing secret wrapper. It does
    /// not implement Debug here and is never emitted in logs or wire traces.
    pub fn application_secret(&self) -> Result<impl std::ops::Deref<Target = [u8; 32]>> {
        Ok(self
            .session
            .as_ref()
            .ok_or(Error::NotReady)?
            .application_secret()?)
    }
    pub fn set_heat_profile(&mut self, hot_after: Duration, cold_after: Duration) -> Result<()> {
        self.heat = HeatBudget::new(hot_after, cold_after)?;
        Ok(())
    }
    pub fn cooling_remaining(&mut self) -> Duration {
        self.heat.cooling_remaining()
    }
    pub fn suspend(&mut self) {
        self.invalidate();
        self.state = State::Suspended;
    }
    pub fn resume(&mut self) {
        if self.state == State::Suspended {
            self.state = State::Cold;
        }
    }
    pub fn cancel(&mut self) {
        self.invalidate();
    }
    /// Rekey before an explicitly authorized zero-nonce operation. The old
    /// secret is wiped; a full fresh connect is required while USB stays warm.
    pub fn renew_session(&mut self) {
        if let Some(session) = &mut self.session {
            session.suspend();
        }
        self.session = None;
        self.claim = None;
        if self.state != State::Suspended {
            self.state = State::Cold;
        }
    }
    fn invalidate(&mut self) {
        if let Some(session) = &mut self.session {
            session.suspend();
        }
        self.session = None;
        self.claim = None;
        self.initialized = false;
        self.transport.close();
        if self.state != State::Suspended {
            self.state = State::Cold;
        }
    }
    fn ready(&mut self) -> Result<()> {
        if self.state == State::Suspended {
            Err(Error::Suspended)
        } else if self.state != State::Ready {
            Err(Error::NotReady)
        } else {
            self.heat.require()
        }
    }
    async fn command(
        &mut self,
        body: &[u8],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<Vec<u8>> {
        let frame = protocol::command(body)?;
        // Match the working driver's five-second send plus five-second read
        // allowance, still bounded by the operation's overall deadline.
        let deadline = deadline.min(Instant::now() + Duration::from_secs(10));
        let reply = bounded(
            cancel,
            deadline,
            self.transport.exchange(&frame, deadline, cancel),
        )
        .await?;
        wire::reply_shape(body, &reply)?;
        Ok(reply)
    }
    async fn acknowledgement(
        &mut self,
        body: &[u8],
        statuses: &[u16],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<()> {
        wire::ack(&self.command(body, deadline, cancel).await?, statuses)
    }
    /// Parity with egismoc_task_ssm_next_state_cb: only USB/framing errors
    /// abort these control transitions. Status is not an authentication result.
    async fn transition(
        &mut self,
        body: &[u8],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<u16> {
        let frame = self.command(body, deadline, cancel).await?;
        let status = protocol::response(&frame)?.status;
        if !matches!(status, 0x9000 | 0x9100) {
            eprintln!("egis nonsecurity transition status 0x{status:04x}");
        }
        Ok(status)
    }
    fn enrollment_hint(status: u16, progress: &mut impl FnMut(EnrollProgress)) {
        progress(EnrollProgress::SensorStatus(status));
        progress(match status {
            // The live 6493 contact advisory's meaning is unconfirmed. Whole
            // finger is a reversible hint; it never changes SDCP acceptance.
            0x6493 => EnrollProgress::WholeFinger,
            0x6491 => EnrollProgress::CenterFinger,
            status if status >> 8 == 0x64 => EnrollProgress::CleanSensor,
            _ => EnrollProgress::Retry,
        });
    }
    async fn cool_for_enrollment(
        &mut self,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<()> {
        let cooling = self.heat.cooling_remaining();
        if !cooling.is_zero() {
            // Keep the conservative thermal limit. Disarm before cooling,
            // then wait on one cancellable timer instead of aborting a user
            // who needed more than 30 seconds to read the enrollment prompt.
            self.transition(wire::RESET, deadline, cancel).await?;
            bounded(cancel, deadline, async {
                tokio::time::sleep(cooling).await;
                Ok(())
            })
            .await?;
        }
        self.heat.require()
    }
    async fn initialize(&mut self, deadline: Instant, cancel: &Cancellation) -> Result<()> {
        if self.initialized {
            return Ok(());
        }
        bounded(cancel, deadline, self.transport.open(deadline, cancel)).await?;
        for setup in [
            Control {
                vendor: true,
                request: 32,
                value: 0,
                index: 4,
                length: 16,
            },
            Control {
                vendor: true,
                request: 32,
                value: 0,
                index: 4,
                length: 40,
            },
            Control {
                vendor: false,
                request: 0,
                value: 0,
                index: 0,
                length: 2,
            },
            Control {
                vendor: false,
                request: 0,
                value: 0,
                index: 0,
                length: 2,
            },
            Control {
                vendor: true,
                request: 82,
                value: 0,
                index: 0,
                length: 8,
            },
        ] {
            let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
            let reply = bounded(
                cancel,
                deadline,
                self.transport.control(setup, deadline, cancel),
            )
            .await?;
            if reply.len() != setup.length as usize {
                return Err(Error::Protocol("short initialization control"));
            }
        }
        let frame = self.command(wire::FIRMWARE, deadline, cancel).await?;
        let reply = protocol::response(&frame)?;
        if reply.status != 0x9000
            || reply.body.is_empty()
            || reply.body.len() > 64
            || !reply.body.iter().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Protocol("firmware version reply"));
        }
        self.firmware = Some(
            String::from_utf8(reply.body.to_vec())
                .map_err(|_| Error::Protocol("firmware ASCII"))?,
        );
        self.initialized = true;
        Ok(())
    }
    /// A full attested connect is used after resume: no guessed vendor reconnect.
    /// Cold USB open resets once before claim; a mismatched initial reply permits
    /// one fresh full-connect retry. Warm sessions do not reset. Chip IDs remain
    /// opaque identifiers across SDCP application-key rotation.
    pub async fn connect(
        &mut self,
        policy: &TrustPolicy,
        options: &ValidationOptions,
        cancel: &Cancellation,
    ) -> Result<Identity> {
        if self.state == State::Suspended {
            return Err(Error::Suspended);
        }
        if self.state == State::Ready {
            // Warm USB/session reuse must not freeze certificate validity or
            // revocation policy at first open. Runtime supplies current time and
            // current signed CRLs before each operation.
            let result = policy
                .validate_claim_with_options(self.claim.as_ref().ok_or(Error::NotReady)?, options)
                .map_err(Error::from);
            if let Err(error) = result {
                self.invalidate();
                return Err(error);
            }
            return self.identity();
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut retry = true;
        loop {
            let result = async {
                self.initialize(deadline, cancel).await?;
                let pending = PendingConnect::new()?;
                let (random, key) = pending.request()?;
                let frame = self
                    .command(&wire::connect(&random, &key), deadline, cancel)
                    .await?;
                let response = ConnectResponse::parse(&frame)?;
                self.session = Some(pending.finish_with_options(&response, policy, options)?);
                self.claim = Some(response);
                self.state = State::Ready;
                self.inventory_inner(deadline, cancel).await?;
                self.identity()
            }
            .await;
            if result.is_err() {
                self.invalidate();
            }
            if retry && matches!(result, Err(Error::ReplyShape(_))) {
                retry = false;
                continue;
            }
            return result;
        }
    }
    /// Read-only attended qualification. The observed firmware hash is accepted
    /// only inside this diagnostic to verify its signed claim and connect MAC.
    /// No authentication session or policy change survives this method. A
    /// caller must explicitly approve the hash in policy before connect/verify.
    /// Model authorization, current CRLs, X509 validity and all signatures stay
    /// mandatory, including the one explicitly pinned leaf-expiry exception.
    pub async fn inspect_attestation(
        &mut self,
        policy: &TrustPolicy,
        options: &ValidationOptions,
        cancel: &Cancellation,
    ) -> Result<AttestationInfo> {
        if self.state == State::Suspended {
            return Err(Error::Suspended);
        }
        self.invalidate();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut retry = true;
        loop {
            let result = async {
                self.initialize(deadline, cancel).await?;
                let pending = PendingConnect::new()?;
                let (random, key) = pending.request()?;
                let frame = self
                    .command(&wire::connect(&random, &key), deadline, cancel)
                    .await?;
                let response = ConnectResponse::parse(&frame)?;
                let diagnostic = TrustPolicy {
                    roots: policy.roots.clone(),
                    intermediates: policy.intermediates.clone(),
                    approved_models: policy.approved_models.clone(),
                    approved_firmware: vec![response.firmware_hash],
                    validation_time: policy.validation_time,
                };
                let mut session = pending.finish_with_options(&response, &diagnostic, options)?;
                session.suspend();
                Ok(AttestationInfo {
                    model_certificate_hash: egis_offline_core::sdcp::sha256(
                        &response.model_certificate,
                    ),
                    device_key: response.device_key,
                    firmware_hash: response.firmware_hash,
                    firmware_version: self.firmware.clone().ok_or(Error::NotReady)?,
                })
            }
            .await;
            self.invalidate();
            if retry && matches!(result, Err(Error::ReplyShape(_))) {
                retry = false;
                continue;
            }
            return result;
        }
    }
    async fn inventory_inner(
        &mut self,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<Vec<EnrollmentId>> {
        wire::inventory(&self.command(wire::LIST, deadline, cancel).await?)
    }
    pub async fn inventory(&mut self, cancel: &Cancellation) -> Result<Vec<EnrollmentId>> {
        self.ready()?;
        let result = self
            .inventory_inner(Instant::now() + Duration::from_secs(3), cancel)
            .await;
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    /// Exercise enrollment arming up to the first finger wait, without reading
    /// interrupts or issuing capture/commit commands. Success requires a clean
    /// acknowledged disarm and the exact same complete inventory afterward.
    pub async fn selftest(&mut self, cancel: &Cancellation) -> Result<Vec<EnrollmentId>> {
        self.ready()?;
        let started = Instant::now();
        let deadline = started + Duration::from_secs(15);
        let result = async {
            let before = self.inventory_inner(deadline, cancel).await?;
            self.transition(wire::RESET, deadline, cancel).await?;
            self.transition(wire::ENROLL, deadline, cancel).await?;
            // Deliberately stop before wait_finger. Unlike the parity control
            // transitions, this acknowledgement proves the diagnostic disarmed.
            self.acknowledgement(wire::RESET, &[0x9000], deadline, cancel)
                .await?;
            let after = self.inventory_inner(deadline, cancel).await?;
            if after.len() != before.len() || before.iter().any(|id| !after.contains(id)) {
                return Err(Error::Protocol("selftest inventory changed"));
            }
            Ok(after)
        }
        .await;
        self.heat.active(started.elapsed());
        if result.is_err() {
            self.abort().await;
        }
        result
    }
    async fn wait_finger(
        &mut self,
        timeout: Duration,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<()> {
        let deadline = deadline.min(Instant::now() + timeout);
        loop {
            let frame =
                bounded(cancel, deadline, self.transport.interrupt(deadline, cancel)).await?;
            if frame.len() > 64 {
                return Err(Error::Protocol("oversize finger interrupt"));
            }
            // egismoc_finger_on_sensor_cb accepts short USB transfers, but
            // advances only for this prefix AND suffix. Other notifications
            // are not touches and must not consume attempts or impressions.
            if wire::finger_present(&frame) {
                return Ok(());
            }
        }
    }
    /// Caller supplies only metadata-authorized, present IDs for the account
    /// and selected finger. A chip's arbitrary matching ID cannot authorize it.
    pub async fn verify(
        &mut self,
        enrollments: &[AuthorizedEnrollment],
        nonce_mode: NonceMode,
        cancel: &Cancellation,
    ) -> Result<VerifyOutcome> {
        let started = Instant::now();
        let setup_deadline = started + Duration::from_secs(15);
        let mut chip_status = None;
        let mut response_len = 0;
        let mut candidates = 0;
        let result = async {
            self.ready()?;
            if enrollments.is_empty() {
                return Err(Error::NoEnrollment);
            }
            let inventory = self.inventory_inner(setup_deadline, cancel).await?;
            candidates = inventory.len();
            if enrollments.iter().any(|e| !inventory.contains(&e.id)) {
                return Err(Error::Missing);
            }
            self.session
                .as_mut()
                .ok_or(Error::NotReady)?
                .authorize(enrollments)?;
            self.transition(wire::RESET, setup_deadline, cancel).await?;
            self.transition(wire::IDENTIFY, setup_deadline, cancel)
                .await?;
            // Stock egismoc's interrupt transfer waits 60s. Keep protocol
            // deadlines separate so setup time cannot shorten the finger wait;
            // PAM independently cancels its attempt at the stock 30s timeout.
            let finger_wait = Duration::from_secs(60);
            self.wait_finger(finger_wait, Instant::now() + finger_wait, cancel)
                .await?;
            let deadline = Instant::now() + Duration::from_secs(15);
            self.transition(wire::SENSOR_CHECK, deadline, cancel)
                .await?;
            let nonce = self
                .session
                .as_mut()
                .ok_or(Error::NotReady)?
                .begin_identify_with_mode(nonce_mode)?;
            // The chip expects its complete LIST in chip order, as in
            // egismoc_get_check_cmd. Session::authorize above independently
            // limits which authenticated IDs may authorize this account.
            let frame = self
                .command(&wire::check(&inventory, &nonce)?, deadline, cancel)
                .await?;
            let response = protocol::response(&frame)?;
            chip_status = Some(response.status);
            response_len = response.body.len();
            let outcome = match response.status {
                0x9004 if response.body.is_empty() => {
                    self.session.as_mut().unwrap().cancel_identify();
                    VerifyOutcome::NoMatch
                }
                0x9000 if response.body.len() == 64 => {
                    let mac = response.body[..32].try_into().unwrap();
                    let id = response.body[32..].try_into().unwrap();
                    VerifyOutcome::Match(self.session.as_mut().unwrap().finish_identify(&id, &mac)?)
                }
                status => return Err(Error::Core(egis_offline_core::Error::Status(status))),
            };
            self.transition(wire::RESET, deadline, cancel).await?;
            Ok(outcome)
        }
        .await;
        Self::log_identify(
            "verify",
            chip_status,
            candidates,
            response_len,
            &result,
            started,
        );
        self.heat.active(started.elapsed());
        if result.is_err() {
            self.abort().await;
        }
        result
    }
    fn log_identify(
        purpose: &str,
        status: Option<u16>,
        candidates: usize,
        response_len: usize,
        result: &Result<VerifyOutcome>,
        started: Instant,
    ) {
        let status = status.map_or_else(|| "none".into(), |s| format!("0x{s:04x}"));
        let outcome = match result {
            Ok(VerifyOutcome::Match(_)) => "match",
            Ok(VerifyOutcome::NoMatch) => "no-match",
            Err(Error::Cancelled) => "cancelled",
            Err(Error::TimedOut) => "timed-out",
            Err(_) => "error",
        };
        eprintln!(
            "egis identify purpose={purpose} chip_status={status} candidates={candidates} response_len={response_len} outcome={outcome} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
    /// Returns only after the SDCP enrollment ID was committed on-chip and the
    /// complete inventory confirms it. Caller commits host metadata afterward;
    /// an interrupted commit may leave a foreign chip ID, never a host deletion.
    pub async fn enroll(
        &mut self,
        _nonce_mode: NonceMode,
        cancel: &Cancellation,
        mut progress: impl FnMut(EnrollProgress) + Send,
    ) -> Result<AuthorizedEnrollment> {
        self.ready()?;
        let started = Instant::now();
        let deadline = started + Duration::from_secs(15 * 60);
        let mut active_window = Some(started);
        let mut commit_attempted = false;
        let mut commit_status = None;
        let mut committed_slot = None;
        let result = async {
            let inventory = self.inventory_inner(deadline, cancel).await?;
            if inventory.len() >= MAX_SLOTS {
                return Err(Error::Full);
            }
            self.transition(wire::RESET, deadline, cancel).await?;
            self.transition(wire::ENROLL, deadline, cancel).await?;
            self.wait_finger(Duration::from_secs(60), deadline, cancel)
                .await?;
            let sensor_status = self
                .transition(wire::SENSOR_CHECK, deadline, cancel)
                .await?;
            if sensor_status != 0x9000 {
                Self::enrollment_hint(sensor_status, &mut progress);
            }
            let nonce = self
                .session
                .as_mut()
                .ok_or(Error::NotReady)?
                // A foreign-ID diagnostic requires a fresh challenge even if
                // authentication policy explicitly permits zero-nonce firmware.
                .begin_identify()?;
            let check_started = Instant::now();
            let mut check_status = None;
            let mut check_len = 0;
            let duplicate = async {
                let frame = self
                    .command(&wire::check(&inventory, &nonce)?, deadline, cancel)
                    .await?;
                let reply = protocol::response(&frame)?;
                check_status = Some(reply.status);
                check_len = reply.body.len();
                match reply.status {
                    0x9004 if reply.body.is_empty() => {
                        self.session.as_mut().unwrap().cancel_identify();
                        Ok(VerifyOutcome::NoMatch)
                    }
                    0x9000 if reply.body.len() == 64 => {
                        let mac = reply.body[..32].try_into().unwrap();
                        let id = reply.body[32..].try_into().unwrap();
                        let id = self
                            .session
                            .as_mut()
                            .unwrap()
                            .finish_identify_diagnostic(&id, &mac)?;
                        Ok(VerifyOutcome::Match(id))
                    }
                    _ => Err(Error::Protocol("duplicate check reply")),
                }
            }.await;
            Self::log_identify("enroll-duplicate", check_status, inventory.len(), check_len, &duplicate, check_started);
            if let VerifyOutcome::Match(id) = duplicate? {
                    let slot = inventory
                        .iter()
                        .position(|present| *present == id)
                        .ok_or(Error::Protocol("duplicate ID absent from inventory"))?
                        + 1;
                    progress(EnrollProgress::Duplicate { id, slot });
                    return Err(Error::Duplicate { id, slot });
            }
            let frame = self.command(wire::ENROLL_START, deadline, cancel).await?;
            let reply = protocol::response(&frame)?;
            if reply.status != 0x9000 || reply.body.len() != 32 {
                return Err(Error::Protocol("enrollment nonce reply"));
            }
            let enrollment_nonce = reply.body.try_into().unwrap();
            let id = self
                .session
                .as_ref()
                .unwrap()
                .enrollment_id(&enrollment_nonce)?;
            if inventory.contains(&id) {
                return Err(Error::Protocol("enrollment ID collision"));
            }
            self.heat.active(started.elapsed());
            active_window = None;
            self.cool_for_enrollment(deadline, cancel).await?;
            let mut stage = 0;
            while stage < 10 {
                // The sensor reset/capture protocol is required for separate
                // impressions; these are Egis commands, never USB bus resets.
                self.transition(wire::RESET, deadline, cancel).await?;
                let active = Instant::now();
                active_window = Some(active);
                self.transition(wire::CAPTURE, deadline, cancel).await?;
                self.wait_finger(Duration::from_secs(30), deadline, cancel)
                    .await?;
                self.transition(wire::POST_CAPTURE, deadline, cancel)
                    .await?;
                let frame = self.command(wire::READ_CAPTURE, deadline, cancel).await?;
                let reply = protocol::response(&frame)?;
                let captured = reply.status == 0x9000 && reply.body.len() == 2;
                eprintln!(
                    "egis enroll stage={}/10 sensor_status=0x{:04x} response_len={} outcome={} elapsed_ms={}",
                    stage + 1, reply.status, reply.body.len(),
                    if captured { "captured" } else { "retry" }, active.elapsed().as_millis()
                );
                self.heat.active(active.elapsed());
                active_window = None;
                match reply.status {
                    0x9000 if reply.body.len() == 2 => {
                        stage += 1;
                        progress(EnrollProgress::Stage(stage, 10));
                    }
                    status => {
                        Self::enrollment_hint(status, &mut progress);
                    }
                }
                if stage < 10 {
                    self.cool_for_enrollment(deadline, cancel).await?;
                }
            }
            self.transition(wire::COMMIT_START, deadline, cancel)
                .await?;
            commit_attempted = true;
            let frame = self.command(&wire::commit(&id), deadline, cancel).await?;
            let commit = protocol::response(&frame)?;
            commit_status = Some(commit.status);
            if commit.status != 0x9000 {
                return Err(Error::Core(egis_offline_core::Error::Status(commit.status)));
            }
            self.transition(wire::RESET, deadline, cancel).await?;
            let after = self.inventory_inner(deadline, cancel).await?;
            if after.len() != inventory.len() + 1
                || !after.contains(&id)
                || inventory.iter().any(|i| !after.contains(i))
            {
                return Err(Error::Protocol("enrollment inventory confirmation"));
            }
            let slot = after.iter().position(|present| *present == id).unwrap() + 1;
            committed_slot = Some(slot);
            let Identity {
                device_key,
                firmware_hash,
            } = self.identity()?;
            Ok(AuthorizedEnrollment {
                id,
                device_key,
                firmware_hash,
            })
        }
        .await;
        if commit_attempted {
            let status = commit_status.map_or_else(|| "none".into(), |s| format!("0x{s:04x}"));
            let slot = committed_slot.map_or_else(|| "none".into(), |s| s.to_string());
            eprintln!(
                "egis enroll commit stages=10/10 chip_status={status} slot={slot} outcome={} elapsed_ms={}",
                if result.is_ok() { "committed" } else { "error" },
                started.elapsed().as_millis()
            );
        }
        if let Some(active) = active_window {
            self.heat.active(active.elapsed());
        }
        if result.is_err() {
            self.abort().await;
        }
        result
    }
    /// No clear-all operation or implicit garbage collection exists. A caller
    /// must authorize this exact binary ID before invoking the method.
    pub async fn delete(&mut self, id: &EnrollmentId, cancel: &Cancellation) -> Result<()> {
        self.ready()?;
        let deadline = Instant::now() + Duration::from_secs(6);
        let result = async {
            let before = self.inventory_inner(deadline, cancel).await?;
            if !before.contains(id) {
                return Err(Error::Missing);
            }
            self.acknowledgement(&wire::delete(id), &[0x9000], deadline, cancel)
                .await?;
            let after = self.inventory_inner(deadline, cancel).await?;
            if after.contains(id)
                || after.len() + 1 != before.len()
                || after.iter().any(|i| !before.contains(i))
            {
                return Err(Error::Protocol("delete inventory confirmation"));
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    /// Bounded best-effort logical sensor disarm after error/cancel, then revoke
    /// the session and drop transport. No completion can settle a later attempt.
    pub async fn abort(&mut self) {
        if self.initialized {
            let _ = self
                .transition(
                    wire::RESET,
                    Instant::now() + Duration::from_millis(250),
                    &Cancellation::new(),
                )
                .await;
        }
        self.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "current_thread")]
    async fn deadlines_and_already_cancelled_requests_fail_without_io() {
        let cancel = Cancellation::new();
        let result: Result<()> = bounded(
            &cancel,
            Instant::now() + Duration::from_millis(5),
            std::future::pending(),
        )
        .await;
        assert_eq!(result, Err(Error::TimedOut));
        cancel.cancel();
        assert_eq!(
            bounded(&cancel, Instant::now() + Duration::from_secs(1), async {
                Ok(())
            })
            .await,
            Err(Error::Cancelled)
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn heat_budget_rejects_continuous_activation_and_has_no_idle_poller() {
        let mut heat = HeatBudget::default();
        assert_eq!(heat.require(), Ok(()));
        heat.active(Duration::from_secs(31));
        assert_eq!(heat.require(), Err(Error::Hot));
        assert!(heat.cooling_remaining() > Duration::from_secs(40));
        assert!(HeatBudget::new(Duration::ZERO, Duration::from_secs(1)).is_err());
    }
}
