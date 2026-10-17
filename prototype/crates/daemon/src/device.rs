// SPDX-License-Identifier: LGPL-2.1-or-later
// D-Bus contract reference: fprintd authors and Joshua Grisham's !232.
use super::*;
use std::time::Duration;

// An authenticated bus name fixes the requester PID; no D-Bus argument can
// substitute a local process for an SSH or detached user-service requester.
struct RequestOrigin {
    binding: Option<crate::origin::OriginBinding>,
    native: Option<(String, Option<std::os::fd::OwnedFd>)>,
    sender: String,
    pid: u32,
    uid: u32,
}
impl RequestOrigin {
    async fn classify_native(
        &self,
        connection: &Connection,
        account: &Account,
        cancel: Cancellation,
    ) -> Result<Option<crate::stock_origin::Binding>, Error> {
        let Some((service, socket)) = &self.native else {
            return Ok(None);
        };
        let socket = socket
            .as_ref()
            .map(|fd| fd.try_clone())
            .transpose()
            .map_err(|_| Error::PermissionDenied("native socket unavailable".into()))?;
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            crate::stock_origin::classify(
                connection, self.pid, self.uid, account, service, socket, cancel, 0,
            ),
        )
        .await;
        eprintln!(
            "Fingerprint local policy: service={service} pid={} classifications=1 elapsed_us={}",
            self.pid,
            started.elapsed().as_micros()
        );
        result
            .map_err(|_| Error::PermissionDenied("local PAM classification timed out".into()))?
            .map(Some)
            .map_err(|error| {
                eprintln!("Fingerprint local policy refused: {error}");
                Error::PermissionDenied(error.to_string())
            })
    }
    async fn recheck(&self, connection: &Connection) -> Result<(), Error> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let bus = zbus::fdo::DBusProxy::new(connection).await?;
            let name = zbus::names::BusName::try_from(self.sender.as_str())?;
            if bus.get_connection_unix_user(name.clone()).await? != self.uid
                || bus.get_connection_unix_process_id(name).await? != self.pid
            {
                return Err(zbus::Error::Failure(
                    "requester bus credentials changed".into(),
                ));
            }
            match &self.binding {
                Some(binding) => crate::origin::recheck(connection, binding).await,
                None => Ok(()),
            }
        })
        .await
        .map_err(|_| Error::PermissionDenied("requester origin recheck timed out".into()))?
        .map_err(|error| {
            eprintln!("Fingerprint requester origin revoked: {error}");
            Error::PermissionDenied(format!("requester origin revoked: {error}"))
        })
    }
}
fn enrollment_status(event: egis_driver::EnrollProgress) -> Option<String> {
    use egis_driver::EnrollProgress;
    Some(match event {
        EnrollProgress::Stage(_, _) => "enroll-stage-passed",
        EnrollProgress::CenterFinger => "enroll-finger-not-centered",
        EnrollProgress::WholeFinger => "enroll-place-whole-finger",
        EnrollProgress::CleanSensor => "enroll-clean-sensor",
        EnrollProgress::Retry => "enroll-retry-scan",
        EnrollProgress::Duplicate { slot, .. } => {
            eprintln!("this finger is already saved on the sensor (slot {slot}); an attended root user can review egisctl inventory and egisctl clear-foreign --confirm N; our saved IDs stay protected");
            return Some(format!("enroll-duplicate-slot-{slot}"));
        }
        EnrollProgress::SensorStatus(status) => {
            eprintln!("Enrollment sensor status: 0x{status:04x}");
            return None;
        }
    }.into())
}
struct SettlingGuard(Arc<Mutex<State>>);
impl Drop for SettlingGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.settling = false;
        }
    }
}

impl Device {
    pub fn with_backend(accounts: HashMap<u32, String>, backend: Backend) -> Self {
        let mut device = Self::new(accounts);
        device.backend = Some(backend);
        device
    }
    pub fn system(backend: Backend) -> Self {
        let mut device = Self::with_backend(HashMap::new(), backend);
        device.system = true;
        device
    }
    async fn requester_origin(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        account: &Account,
        verification: bool,
    ) -> Result<Option<RequestOrigin>, Error> {
        if !self.system {
            // USB-free private consumer fixtures do not establish eligibility.
            // Production is constructed exclusively by Device::system.
            return Ok(None);
        }
        let (sender, uid) = self.caller(connection, header).await?;
        if verification && uid != 0 {
            return Err(Error::PermissionDenied(
                "verification requires the trusted root PAM client".into(),
            ));
        }
        let origin = tokio::time::timeout(Duration::from_secs(2), async {
            let bus = zbus::fdo::DBusProxy::new(connection).await?;
            let name = zbus::names::BusName::try_from(sender.as_str())?;
            let pid = bus.get_connection_unix_process_id(name).await?;
            let binding = crate::origin::bind(connection, pid, account, 0).await?;
            Ok::<_, zbus::Error>(RequestOrigin {
                binding: Some(binding),
                native: None,
                sender,
                pid,
                uid,
            })
        })
        .await
        .map_err(|_| Error::PermissionDenied("requester origin lookup timed out".into()))?
        .map_err(|error| {
            eprintln!("Fingerprint requester origin refused: {error}");
            Error::PermissionDenied(format!("requester origin refused: {error}"))
        })?;
        Ok(Some(origin))
    }
    async fn native_origin(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        service: &str,
        socket: Option<std::os::fd::OwnedFd>,
    ) -> Result<Option<RequestOrigin>, Error> {
        if !matches!(
            service,
            "sudo" | "sudo-i" | "omarchy-lock-fingerprint" | "enroll"
        ) || socket.is_some()
        {
            return Err(Error::PermissionDenied(
                "PAM service has no reviewed requester binding".into(),
            ));
        }
        if !self.system {
            return Ok(None);
        }
        let (sender, uid) = self.caller(connection, header).await?;
        let bus = zbus::fdo::DBusProxy::new(connection).await?;
        let pid = bus
            .get_connection_unix_process_id(sender.as_str().try_into().map_err(zbus::Error::from)?)
            .await
            .map_err(zbus::Error::from)?;
        Ok(Some(RequestOrigin {
            binding: None,
            native: Some((service.to_owned(), socket)),
            sender,
            pid,
            uid,
        }))
    }
    #[allow(clippy::too_many_arguments)]
    async fn launch_verify(
        &self,
        sender: String,
        account: Account,
        finger_name: &str,
        backend: Backend,
        origin: Option<RequestOrigin>,
        connection: &Connection,
        emitter: SignalEmitter<'_>,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        let (generation, cancel, finished) = self.begin(&sender, false, false)?;
        let (notifier, dispatched) = ResponseDispatchNotifier::new(());
        let emitter = emitter.to_owned();
        let state = self.state.clone();
        let finger = finger_name.to_owned();
        let connection = connection.clone();
        tokio::spawn(async move {
            dispatched.await;
            let _ = Self::verify_finger_selected(&emitter, &finger).await;
            let watch = match origin.as_ref() {
                Some(RequestOrigin {
                    binding: Some(binding),
                    ..
                }) => Some(crate::origin::watch(&connection, binding, cancel.clone()).await),
                _ => None,
            };
            let result = async {
                let native = match origin.as_ref() {
                    Some(origin) => {
                        origin
                            .classify_native(&connection, &account, cancel.clone())
                            .await?
                    }
                    None => None,
                };
                if let Some(Err(error)) = watch.as_ref() {
                    return Err(Error::PermissionDenied(format!(
                        "requester origin monitor unavailable: {error}"
                    )));
                }
                if let Some(origin) = origin.as_ref() {
                    origin.recheck(&connection).await?;
                }
                if let Some(Ok(watch)) = watch.as_ref() {
                    watch.checkpoint().await.map_err(|error| {
                        Error::PermissionDenied(format!(
                            "requester origin checkpoint refused: {error}"
                        ))
                    })?;
                }
                let result = backend
                    .call(Operation::Verify(account, finger), cancel.clone())
                    .await;
                if let Some(origin) = origin.as_ref() {
                    origin.recheck(&connection).await?;
                }
                if let Some(native) = &native {
                    native
                        .final_check()
                        .await
                        .map_err(|error| Error::PermissionDenied(error.to_string()))?;
                }
                if let Some(Ok(watch)) = watch.as_ref() {
                    watch.checkpoint().await.map_err(|error| {
                        Error::PermissionDenied(format!(
                            "requester origin checkpoint refused: {error}"
                        ))
                    })?;
                }
                result
            }
            .await;
            let current = {
                let mut state = state.lock().unwrap();
                let current = state.result_is_current(&sender, generation);
                if current
                    && !cancel.is_cancelled()
                    && let Ok(Output::VerifiedFinger(Some(finger))) = &result
                {
                    state.last_verify_finger = Some((generation, finger.as_str().to_owned()));
                }
                current
            };
            if current {
                let status = match result {
                    Ok(Output::Verified(true) | Output::VerifiedFinger(Some(_)))
                        if !cancel.is_cancelled() =>
                    {
                        "verify-match"
                    }
                    Ok(Output::Verified(false) | Output::VerifiedFinger(None))
                        if !cancel.is_cancelled() =>
                    {
                        "verify-no-match"
                    }
                    _ => "verify-disconnected",
                };
                let _ = Self::verify_status(&emitter, status, true).await;
            }
            finished.send_replace(true);
        });
        Ok(notifier)
    }
    fn resolve_uid(&self, uid: u32) -> Result<Account, Error> {
        if self.system {
            accounts::resolve(Some(uid), None)
        } else {
            self.accounts
                .get(&uid)
                .and_then(|name| Account::new(uid, name).ok())
        }
        .ok_or_else(|| Error::PermissionDenied("unknown or changed account".into()))
    }
    fn resolve_name(&self, name: &str) -> Result<Account, Error> {
        if self.system {
            accounts::resolve(None, Some(name))
        } else {
            self.accounts
                .iter()
                .find(|(_, own)| own.as_str() == name)
                .and_then(|(uid, name)| Account::new(*uid, name).ok())
        }
        .ok_or_else(|| Error::PermissionDenied("unknown or changed account".into()))
    }
    async fn permission(
        &self,
        connection: &Connection,
        sender: &str,
        uid: u32,
        action: &str,
    ) -> Result<(), Error> {
        if !self.system || uid == 0 {
            return Ok(());
        }
        let proxy = zbus::Proxy::new(
            connection,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
        )
        .await?;
        let subject = HashMap::from([("name", zbus::zvariant::Value::from(sender))]);
        let result: (bool, bool, HashMap<String, String>) = tokio::time::timeout(
            Duration::from_secs(90),
            proxy.call(
                "CheckAuthorization",
                &(
                    ("system-bus-name", subject),
                    format!("net.reactivated.fprint.device.{action}"),
                    HashMap::<String, String>::new(),
                    1u32,
                    "",
                ),
            ),
        )
        .await
        .map_err(|_| Error::PermissionDenied("authorization timed out".into()))??;
        if result.0 {
            Ok(())
        } else {
            Err(Error::PermissionDenied("authorization denied".into()))
        }
    }
    async fn target(
        &self,
        username: &str,
        connection: &Connection,
        header: &Header<'_>,
        action: &str,
    ) -> Result<Account, Error> {
        let (sender, uid) = self.caller(connection, header).await?;
        let own = self.resolve_uid(uid)?;
        let selected = if username.is_empty() {
            own.clone()
        } else {
            self.resolve_name(username)?
        };
        if selected != own {
            if !self.system {
                return Err(Error::PermissionDenied(
                    "cross-user private bus request denied".into(),
                ));
            }
            self.permission(connection, &sender, uid, "setusername")
                .await?;
        }
        self.permission(connection, &sender, uid, action).await?;
        Ok(selected)
    }
    async fn owner_account(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        action: &str,
    ) -> Result<(String, Account), Error> {
        let (sender, uid) = self.caller(connection, header).await?;
        let claim = {
            let state = self.state.lock().unwrap();
            state.require_owner(&sender)?;
            state.claim.as_ref().unwrap().clone()
        };
        self.permission(connection, &sender, uid, action).await?;
        // Recheck after policy interaction; ownership can disappear while awaiting it.
        if self.state.lock().unwrap().claim.as_ref() != Some(&claim) {
            return Err(Error::ClaimDevice(
                "claim changed during authorization".into(),
            ));
        }
        let account = self.resolve_name(&claim.username)?;
        if self.backend.is_some() && claim.account.as_ref() != Some(&account) {
            return Err(Error::PermissionDenied(
                "claimed uid/name changed; release and reclaim required".into(),
            ));
        }
        Ok((sender, account))
    }
    fn backend(&self) -> Result<Backend, Error> {
        self.backend.clone().ok_or_else(|| {
            Error::NotReady("offline backend: no SDCP-attested hardware is connected".into())
        })
    }
    async fn root_operation(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        operation: Operation,
    ) -> Result<Output, Error> {
        let (sender, uid) = self.caller(connection, header).await?;
        if !self.system || uid != 0 {
            return Err(Error::PermissionDenied(
                "sensor maintenance requires attended root client".into(),
            ));
        }
        if matches!(operation, Operation::ClearForeign(count) if count > 10) {
            return Err(Error::PrintsNotDeleted(
                "confirmation must be 0..10; nothing deleted".into(),
            ));
        }
        let reservation = {
            let mut state = self.state.lock().unwrap();
            if !state.pending_lists.is_empty() {
                return Err(Error::AlreadyInUse(
                    "inventory operation already pending".into(),
                ));
            }
            let token = state.reserve_claim(&sender)?;
            ClaimAttempt {
                state: self.state.clone(),
                sender,
                token,
            }
        };
        let cancel = Cancellation::new();
        reservation.bind_cancel(cancel.clone())?;
        let result = tokio::time::timeout(
            Duration::from_secs(150),
            self.backend()?.call(operation, cancel.clone()),
        )
        .await;
        if result.is_err() {
            cancel.cancel();
        }
        drop(reservation);
        result.map_err(|_| {
            Error::NotReady(
                "sensor maintenance timed out; inspect inventory before any retry".into(),
            )
        })?
    }
    fn begin(
        &self,
        sender: &str,
        enroll: bool,
        delete: bool,
    ) -> Result<(u64, Cancellation, tokio::sync::watch::Sender<bool>), Error> {
        let mut state = self.state.lock().unwrap();
        state.require_owner(sender)?;
        if state.suspended || state.too_hot {
            return Err(Error::NotReady("device asleep or cooling".into()));
        }
        if state.verifying
            || state.enrolling
            || state.deleting
            || state.settling
            || state
                .completion
                .as_ref()
                .is_some_and(|completion| !*completion.borrow())
        {
            return Err(Error::AlreadyInUse(
                "operation active; stop it first".into(),
            ));
        }
        state.generation = state.generation.wrapping_add(1);
        state.last_verify_finger = None;
        state.verifying = !enroll && !delete;
        state.enrolling = enroll;
        state.deleting = delete;
        let cancel = Cancellation::new();
        state.cancel = Some(cancel.clone());
        let (finished, completion) = tokio::sync::watch::channel(false);
        state.completion = Some(completion);
        Ok((state.generation, cancel, finished))
    }
    pub(crate) async fn settle(&self) -> Result<(), Error> {
        let _settling = SettlingGuard(self.state.clone());
        let completion = self.state.lock().unwrap().completion.take();
        if let Some(mut completion) = completion {
            while !*completion.borrow_and_update() {
                if completion.changed().await.is_err() {
                    break;
                }
            }
        }
        if let Some(backend) = &self.backend {
            backend
                .call(Operation::Barrier, Cancellation::new())
                .await?;
        }
        Ok(())
    }
    async fn stop(&self, sender: &str, enroll: bool) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            state.require_owner(sender)?;
            if if enroll {
                !state.enrolling
            } else {
                !state.verifying
            } {
                return Err(Error::NoActionInProgress(
                    "no matching operation active".into(),
                ));
            }
            state.settling = true;
            state.cancel_active();
            state.generation = state.generation.wrapping_add(1);
        }
        self.settle().await?;
        Ok(())
    }
}
#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn get_request_eligibility(
        &self,
        username: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (_, uid) = self.caller(connection, &header).await?;
            if !self.system || uid != 0 {
                return Err(Error::PermissionDenied(
                    "request eligibility diagnostic requires root client".into(),
                ));
            }
            let account = self.resolve_name(username)?;
            let origin = self
                .requester_origin(connection, &header, &account, true)
                .await?
                .ok_or_else(|| {
                    Error::PermissionDenied("production origin policy required".into())
                })?;
            Ok(format!(
                "eligible {} request for {} (uid {}), PID {}",
                origin
                    .binding
                    .as_ref()
                    .map(|binding| binding.location())
                    .unwrap_or("native PAM"),
                account.name,
                account.uid,
                origin.pid,
            ))
        })
        .await
        .map_err(|_| Error::PermissionDenied("request eligibility diagnostic timed out".into()))?
    }
    async fn get_inventory(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<(u32, String, String)>, bool), Error> {
        match self
            .root_operation(connection, &header, Operation::Inventory)
            .await?
        {
            Output::Inventory(rows, safe) => Ok((rows, safe)),
            _ => Err(Error::Internal(
                "invalid inventory diagnostic result".into(),
            )),
        }
    }
    async fn clear_foreign(
        &self,
        count: u32,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<String>, Error> {
        match self
            .root_operation(connection, &header, Operation::ClearForeign(count))
            .await?
        {
            Output::Cleared(ids) => Ok(ids),
            _ => Err(Error::Internal("invalid cleanup result".into())),
        }
    }
    async fn selftest(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<
        (
            String,
            String,
            String,
            String,
            Vec<(u32, String, String)>,
            bool,
        ),
        Error,
    > {
        match self
            .root_operation(connection, &header, Operation::Selftest)
            .await?
        {
            Output::Selftest(info, rows, safe) => {
                let hex =
                    |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                Ok((
                    hex(&info.model_certificate_hash),
                    hex(&info.device_key),
                    hex(&info.firmware_hash),
                    info.firmware_version,
                    rows,
                    safe,
                ))
            }
            _ => Err(Error::Internal("invalid selftest result".into())),
        }
    }
    async fn get_security_policy(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(String, String), Error> {
        let (sender, uid) = self.caller(connection, &header).await?;
        if !self.system || uid != 0 {
            return Err(Error::PermissionDenied(
                "security diagnostic requires root client".into(),
            ));
        }
        let reservation = ClaimAttempt::begin(self.state.clone(), &sender)?;
        let cancel = Cancellation::new();
        reservation.bind_cancel(cancel.clone())?;
        let result = self.backend()?.call(Operation::Policy, cancel).await?;
        drop(reservation);
        match result {
            Output::Policy(mode, reason) => Ok((mode, reason)),
            _ => Err(Error::Internal("invalid policy diagnostic result".into())),
        }
    }
    async fn get_attestation(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(String, String, String, String), Error> {
        let (sender, uid) = self.caller(connection, &header).await?;
        if !self.system || uid != 0 {
            return Err(Error::PermissionDenied(
                "attestation diagnostic requires attended root client".into(),
            ));
        }
        let reservation = ClaimAttempt::begin(self.state.clone(), &sender)?;
        let cancel = Cancellation::new();
        reservation.bind_cancel(cancel.clone())?;
        let result = self.backend()?.call(Operation::Inspect, cancel).await?;
        drop(reservation);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        match result {
            Output::Attestation(info) => Ok((
                hex(&info.model_certificate_hash),
                hex(&info.device_key),
                hex(&info.firmware_hash),
                info.firmware_version,
            )),
            _ => Err(Error::Internal("invalid diagnostic result".into())),
        }
    }
    async fn claim(
        &self,
        username: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let sender = header
            .sender()
            .ok_or_else(|| Error::PermissionDenied("missing sender".into()))?
            .as_str();
        if !self.system && self.backend.is_none() {
            return self
                .claim_with_credentials(sender, username, async {
                    self.caller(connection, &header).await.map(|(_, uid)| uid)
                })
                .await;
        }
        let attempt = ClaimAttempt::begin(self.state.clone(), sender)?;
        let account = match self.target(username, connection, &header, "verify").await {
            Ok(account) => account,
            Err(Error::PermissionDenied(_)) if self.system => {
                self.target(username, connection, &header, "enroll").await?
            }
            Err(error) => return Err(error),
        };
        let cancel = Cancellation::new();
        attempt.bind_cancel(cancel.clone())?;
        self.backend()?.call(Operation::Ensure, cancel).await?;
        attempt.complete_account(account)
    }
    async fn release(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        let sender = header
            .sender()
            .ok_or_else(|| Error::ClaimDevice("missing sender".into()))?
            .as_str();
        {
            let mut state = self.state.lock().unwrap();
            state.require_owner(sender)?;
            state.settling = true;
            state.clear();
        }
        self.settle().await?;
        Ok(())
    }
    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        let (sender, account) = self.owner_account(connection, &header, "verify").await?;
        if !valid_finger(finger_name) {
            return Err(Error::InvalidFingername("unknown finger".into()));
        }
        let backend = self.backend()?;
        let origin = self
            .requester_origin(connection, &header, &account, true)
            .await?;
        self.launch_verify(
            sender,
            account,
            finger_name,
            backend,
            origin,
            connection,
            emitter,
        )
        .await
    }
    /// One-touch own-account diagnostic. This does not authorize a PAM request;
    /// standard VerifyStart retains its trusted root-client requirement.
    async fn test_verify_start(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        let (sender, account) = self.owner_account(connection, &header, "verify").await?;
        let (_, uid) = self.caller(connection, &header).await?;
        if self.resolve_uid(uid)? != account {
            return Err(Error::PermissionDenied(
                "finger test requires the caller's own account".into(),
            ));
        }
        let backend = self.backend()?;
        // Reuse native GUI enrollment's local, unlocked, own-session proof and
        // event revocation; no extra permission, trust or authentication route.
        let origin = self
            .native_origin(connection, &header, "enroll", None)
            .await?;
        self.launch_verify(sender, account, "any", backend, origin, connection, emitter)
            .await
    }
    /// No hardware access and no template/ID data. Stop/release, cancellation,
    /// sleep, replacement operations and lost ownership invalidate the label.
    async fn get_last_verify_finger(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let (sender, uid) = self.caller(connection, &header).await?;
        let own = self.resolve_uid(uid)?;
        let state = self.state.lock().unwrap();
        state.require_owner(&sender)?;
        let claim = state.claim.as_ref().unwrap();
        if claim.username != own.name
            || (self.backend.is_some() && claim.account.as_ref() != Some(&own))
        {
            return Err(Error::PermissionDenied(
                "finger result requires the caller's own account".into(),
            ));
        }
        Ok(state
            .last_verify_finger
            .as_ref()
            .filter(|(generation, _)| {
                state.result_is_current(&sender, *generation)
                    && !state
                        .cancel
                        .as_ref()
                        .is_some_and(Cancellation::is_cancelled)
            })
            .map(|(_, finger)| finger.clone())
            .unwrap_or_default())
    }
    async fn verify_start_for_service(
        &self,
        finger_name: &str,
        service: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        if !matches!(service, "sudo" | "sudo-i" | "omarchy-lock-fingerprint") {
            return Err(Error::PermissionDenied(
                "reviewed native PAM service required".into(),
            ));
        }
        let (sender, account) = self.owner_account(connection, &header, "verify").await?;
        if !valid_finger(finger_name) {
            return Err(Error::InvalidFingername("unknown finger".into()));
        }
        let origin = self
            .native_origin(connection, &header, service, None)
            .await?;
        self.launch_verify(
            sender,
            account,
            finger_name,
            self.backend()?,
            origin,
            connection,
            emitter,
        )
        .await
    }
    // Retain the method signature for existing consumers, but never arm a
    // polkit fingerprint: native PAM cannot bind the original action subject.
    async fn verify_start_for_service_socket(
        &self,
        _finger_name: &str,
        _service: &str,
        _socket: zbus::zvariant::OwnedFd,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        Err(Error::PermissionDenied(
            "native polkit requires password authentication".into(),
        ))
    }
    async fn verify_stop(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        self.stop(
            header
                .sender()
                .ok_or_else(|| Error::ClaimDevice("missing sender".into()))?
                .as_str(),
            false,
        )
        .await
    }
    async fn enroll_start(
        &self,
        finger_name: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<ResponseDispatchNotifier<()>, Error> {
        let (sender, account) = self.owner_account(connection, &header, "enroll").await?;
        let finger: Finger = finger_name
            .parse()
            .map_err(|_| Error::InvalidFingername("enrollment needs a named finger".into()))?;
        let backend = self.backend()?;
        let (_, caller_uid) = self.caller(connection, &header).await?;
        let origin = if caller_uid == 0 {
            // Keep the attended root/VT diagnostic path; native GUI enrollment
            // is separately classified once without a terminal requirement.
            self.requester_origin(connection, &header, &account, false)
                .await?
        } else {
            self.native_origin(connection, &header, "enroll", None)
                .await?
        };
        let origin = origin.map(Arc::new);
        let (generation, cancel, finished) = self.begin(&sender, true, false)?;
        let (notifier, dispatched) = ResponseDispatchNotifier::new(());
        let emitter = emitter.to_owned();
        let state = self.state.clone();
        let connection = connection.clone();
        tokio::spawn(async move {
            dispatched.await;
            let (tx, mut progress) = tokio::sync::mpsc::unbounded_channel();
            let watch = match origin.as_deref() {
                Some(RequestOrigin {
                    binding: Some(binding),
                    ..
                }) => Some(crate::origin::watch(&connection, binding, cancel.clone()).await),
                _ => None,
            };
            let operation = async {
                let native = match origin.as_ref() {
                    Some(origin) => {
                        origin
                            .classify_native(&connection, &account, cancel.clone())
                            .await?
                    }
                    None => None,
                };
                let native = native.map(Arc::new);
                if let Some(Err(error)) = watch.as_ref() {
                    return Err(Error::PermissionDenied(format!(
                        "requester origin monitor unavailable: {error}"
                    )));
                }
                if let Some(origin) = origin.as_ref() {
                    origin.recheck(&connection).await?;
                }
                let check_connection = connection.clone();
                let check_origin = origin.clone();
                let check_native = native.clone();
                let authorize = Box::pin(async move {
                    if let Some(origin) = check_origin.as_ref() {
                        origin.recheck(&check_connection).await?;
                    }
                    if let Some(native) = &check_native {
                        native
                            .final_check()
                            .await
                            .map_err(|error| Error::PermissionDenied(error.to_string()))?;
                    }
                    Ok(())
                });
                let result = backend
                    .call(
                        Operation::Enroll(account, finger, tx, authorize),
                        cancel.clone(),
                    )
                    .await;
                // The actor checks before storing; delivery must still refuse
                // an origin revoked between that commit and this completion.
                if let Some(origin) = origin.as_ref() {
                    origin.recheck(&connection).await?;
                }
                if let Some(native) = &native {
                    native
                        .final_check()
                        .await
                        .map_err(|error| Error::PermissionDenied(error.to_string()))?;
                }
                result
            };
            tokio::pin!(operation);
            let result = loop {
                tokio::select! {
                    result=&mut operation=>break result,
                    Some(event)=progress.recv()=>{
                        let current={let s=state.lock().unwrap();!s.suspended&&s.enrolling&&s.generation==generation&&s.claim.as_ref().is_some_and(|c|c.sender==sender)};
                        if current && let Some(status)=enrollment_status(event) {let _=Self::enroll_status(&emitter,&status,false).await;}
                    }
                }
            };
            while let Ok(event) = progress.try_recv() {
                let current = {
                    let s = state.lock().unwrap();
                    !s.suspended
                        && s.enrolling
                        && s.generation == generation
                        && s.claim.as_ref().is_some_and(|c| c.sender == sender)
                };
                if current && let Some(status) = enrollment_status(event) {
                    let _ = Self::enroll_status(&emitter, &status, false).await;
                }
            }
            let current = {
                let s = state.lock().unwrap();
                !s.suspended
                    && s.enrolling
                    && s.generation == generation
                    && s.claim.as_ref().is_some_and(|c| c.sender == sender)
            };
            if current {
                let status = match result {
                    Ok(Output::Enrolled) if !cancel.is_cancelled() => "enroll-completed",
                    Err(Error::FingerAlreadyEnrolled(_)) if !cancel.is_cancelled() => {
                        "enroll-duplicate"
                    }
                    _ => "enroll-failed",
                };
                let _ = Self::enroll_status(&emitter, status, true).await;
            }
            finished.send_replace(true);
        });
        Ok(notifier)
    }
    async fn enroll_stop(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        self.stop(
            header
                .sender()
                .ok_or_else(|| Error::ClaimDevice("missing sender".into()))?
                .as_str(),
            true,
        )
        .await
    }
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<String>, Error> {
        let sender = header
            .sender()
            .ok_or_else(|| Error::PermissionDenied("missing sender".into()))?;
        let request = ListAttempt::begin(self.state.clone(), sender.as_str())?;
        let account = self.target(username, connection, &header, "verify").await?;
        {
            let state = self.state.lock().unwrap();
            if state.suspended
                || state.verifying
                || state.enrolling
                || state.deleting
                || state.pending_claim.is_some()
                || state.settling
            {
                return Err(Error::NotReady(
                    "device asleep or an operation is active".into(),
                ));
            }
        }
        match self
            .backend()?
            .call(Operation::List(account), request.cancel.clone())
            .await?
        {
            Output::Fingers(fingers) => Ok(fingers),
            _ => Err(Error::Internal("invalid actor result".into())),
        }
    }
    async fn delete_enrolled_finger(
        &self,
        finger_name: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let (sender, account) = self.owner_account(connection, &header, "enroll").await?;
        let finger: Finger = finger_name
            .parse()
            .map_err(|_| Error::InvalidFingername("deletion needs a named finger".into()))?;
        let backend = self.backend()?;
        let (generation, cancel, finished) = self.begin(&sender, false, true)?;
        let result = backend
            .call(Operation::Delete(account, Some(finger)), cancel)
            .await;
        {
            let mut s = self.state.lock().unwrap();
            if s.generation == generation {
                s.cancel_active();
            }
        }
        finished.send_replace(true);
        result.map(|_| ())
    }
    async fn delete_enrolled_fingers2(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let (sender, account) = self.owner_account(connection, &header, "enroll").await?;
        let backend = self.backend()?;
        let (generation, cancel, finished) = self.begin(&sender, false, true)?;
        let result = backend.call(Operation::Delete(account, None), cancel).await;
        {
            let mut s = self.state.lock().unwrap();
            if s.generation == generation {
                s.cancel_active();
            }
        }
        finished.send_replace(true);
        result.map(|_| ())
    }
    async fn delete_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        // Compatibility entry point still requires exclusive ownership and the
        // same resolved target, so it cannot bypass a concurrent claimed operation.
        let account = self.target(username, connection, &header, "enroll").await?;
        let (_, claimed) = self.owner_account(connection, &header, "enroll").await?;
        if account != claimed {
            return Err(Error::PermissionDenied(
                "delete target differs from claim".into(),
            ));
        }
        self.delete_enrolled_fingers2(connection, header).await
    }
    #[zbus(property, name = "name")]
    fn name(&self) -> &str {
        if self.backend.is_some() {
            "Egis ETU905A80-E (Rust SDCP)"
        } else {
            "Egis Rust prototype (offline)"
        }
    }
    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> &str {
        "press"
    }
    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        if self.backend.is_some() { 10 } else { -1 }
    }
    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }
    #[zbus(property(emits_changed_signal = "false"), name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.verifying || s.enrolling
    }
    #[zbus(signal)]
    pub async fn verify_status(
        emitter: &SignalEmitter<'_>,
        status: &str,
        done: bool,
    ) -> zbus::Result<()>;
    #[zbus(signal)]
    pub async fn verify_finger_selected(
        emitter: &SignalEmitter<'_>,
        finger_name: &str,
    ) -> zbus::Result<()>;
    #[zbus(signal)]
    pub async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        status: &str,
        done: bool,
    ) -> zbus::Result<()>;
}
