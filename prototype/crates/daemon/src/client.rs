// SPDX-License-Identifier: LGPL-2.1-or-later
//! Bounded, fail-closed fprintd verification client for the Rust PAM module.
use crate::{DEVICE_INTERFACE, DEVICE_PATH, SERVICE};
use futures_util::StreamExt;
use std::time::Duration;
use zbus::Connection;

pub const SYSTEM_BUS_ADDRESS: &str = "unix:path=/run/dbus/system_bus_socket";
pub const STARTUP_BUDGET: Duration = Duration::from_secs(3);

/// Authentication must never select a bus from caller-controlled environment.
pub async fn system_connection() -> zbus::Result<Connection> {
    zbus::connection::Builder::address(SYSTEM_BUS_ADDRESS)?
        .build()
        .await
}

/// Explicit activation is required: GetNameOwner alone cannot start a service.
pub async fn activate_service(connection: &Connection, expected_uid: u32) -> zbus::Result<String> {
    tokio::time::timeout(STARTUP_BUDGET, async {
        let bus = zbus::fdo::DBusProxy::new(connection).await?;
        bus.start_service_by_name(SERVICE.try_into()?, 0).await?;
        let owner = bus.get_name_owner(SERVICE.try_into()?).await?;
        if bus.get_connection_unix_user(owner.clone().into()).await? != expected_uid {
            return Err(zbus::Error::Failure(
                "fingerprint service owner is not trusted".into(),
            ));
        }
        Ok(owner.to_string())
    })
    .await
    .map_err(|_| zbus::Error::Failure("fingerprint service activation timed out".into()))?
}

/// Compatibility wrapper: only a positively bound local caller is eligible.
/// Remote and unknown origins return an error, never permission to borrow Display.
pub async fn session_is_remote(
    connection: &Connection,
    pid: u32,
    username: &str,
    expected_logind_uid: u32,
) -> zbus::Result<bool> {
    request_location(connection, pid, username, expected_logind_uid).await?;
    Ok(false)
}

pub async fn request_location(
    connection: &Connection,
    pid: u32,
    username: &str,
    expected_logind_uid: u32,
) -> zbus::Result<&'static str> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let account = if expected_logind_uid == 0 {
            crate::accounts::resolve(None, Some(username))
        } else {
            None
        };
        let account = match account {
            Some(account) => account,
            None => {
                let bus = zbus::fdo::DBusProxy::new(connection).await?;
                let owner = bus
                    .get_name_owner("org.freedesktop.login1".try_into()?)
                    .await?;
                if bus.get_connection_unix_user(owner.clone().into()).await? != expected_logind_uid
                {
                    return Err(zbus::Error::Failure("logind owner is not trusted".into()));
                }
                let manager = zbus::Proxy::new(
                    connection,
                    owner.as_str(),
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                )
                .await?;
                let users: Vec<(u32, String, zbus::zvariant::OwnedObjectPath)> =
                    manager.call("ListUsers", &()).await?;
                if users.len() > 256 {
                    return Err(zbus::Error::Failure("too many logind users".into()));
                }
                let mut users = users.into_iter().filter(|(_, name, _)| name == username);
                let (uid, name, _) = users.next().ok_or_else(|| {
                    zbus::Error::Failure("PAM user has no logind identity".into())
                })?;
                if users.next().is_some() {
                    return Err(zbus::Error::Failure("ambiguous PAM user".into()));
                }
                egis_store::Account::new(uid, name)
                    .map_err(|_| zbus::Error::Failure("invalid PAM account".into()))?
            }
        };
        let binding = crate::origin::bind(connection, pid, &account, expected_logind_uid).await?;
        Ok(binding.location())
    })
    .await
    .map_err(|_| zbus::Error::Failure("request origin lookup timed out".into()))?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Match,
    NoMatch,
    Rejected,
    Unavailable,
    Timeout,
    Cancelled,
}

/// A successful Start reply is the signal boundary. Old/unsolicited/foreign
/// statuses cannot authenticate; exact `verify-match` and `done=true` required.
pub struct StatusGate {
    owner: String,
    start_serial: Option<u32>,
}
impl StatusGate {
    pub fn new(owner: &str) -> Self {
        Self {
            owner: owner.into(),
            start_serial: None,
        }
    }
    pub fn arm(&mut self, reply_serial: u32) {
        self.start_serial = Some(reply_serial);
    }
    pub fn status(
        &mut self,
        sender: &str,
        serial: u32,
        status: &str,
        done: bool,
    ) -> Option<Outcome> {
        let start = self.start_serial?;
        let delta = serial.wrapping_sub(start);
        if sender != self.owner || delta == 0 || delta >= (1 << 31) {
            return None;
        }
        if status == "verify-match" && !done {
            self.start_serial = None;
            return Some(Outcome::Rejected);
        }
        if !done {
            return None;
        }
        self.start_serial = None;
        Some(match status {
            "verify-match" => Outcome::Match,
            "verify-no-match" => Outcome::NoMatch,
            "verify-disconnected" | "verify-unknown-error" => Outcome::Unavailable,
            _ => Outcome::Rejected,
        })
    }
}

pub async fn verify(
    connection: &Connection,
    username: &str,
    expected_daemon_uid: u32,
    budget: Duration,
) -> Outcome {
    verify_with_cancel(
        connection,
        username,
        expected_daemon_uid,
        budget,
        std::future::pending(),
    )
    .await
}

/// The caller must dedicate its connection to this attempt. Cancellation never
/// yields success, and cleanup remains pinned to the original unique bus owner.
pub async fn verify_with_cancel<F: std::future::Future<Output = ()>>(
    connection: &Connection,
    username: &str,
    expected_daemon_uid: u32,
    budget: Duration,
    cancellation: F,
) -> Outcome {
    verify_with_prompt_and_cancel(
        connection,
        username,
        expected_daemon_uid,
        budget,
        || true,
        cancellation,
    )
    .await
}

/// Prompt after trusted enrolled-finger discovery and Claim, before VerifyStart. The startup deadline and finger-wait deadline are independent.
pub async fn verify_with_prompt_and_cancel<F, P>(
    connection: &Connection,
    username: &str,
    expected_daemon_uid: u32,
    budget: Duration,
    prompt: P,
    cancellation: F,
) -> Outcome
where
    F: std::future::Future<Output = ()>,
    P: FnOnce() -> bool,
{
    verify_request(
        connection,
        username,
        expected_daemon_uid,
        budget,
        prompt,
        cancellation,
        Start::Caller,
    )
    .await
}

/// Native PAM path: the daemon performs the sole origin classification at start.
/// The client never supplies an agent or original-subject PID from environment.
#[allow(clippy::too_many_arguments)]
pub async fn verify_service_on<F, P>(
    connection: &Connection,
    username: &str,
    service: &str,
    expected_daemon_uid: u32,
    budget: Duration,
    prompt: P,
    cancellation: F,
) -> Outcome
where
    F: std::future::Future<Output = ()>,
    P: FnOnce() -> bool,
{
    verify_request(
        connection,
        username,
        expected_daemon_uid,
        budget,
        prompt,
        cancellation,
        Start::Service { service },
    )
    .await
}

enum Start<'a> {
    Caller,
    Service { service: &'a str },
}

#[allow(clippy::too_many_arguments)]
async fn verify_request<F, P>(
    connection: &Connection,
    username: &str,
    expected_daemon_uid: u32,
    budget: Duration,
    prompt: P,
    cancellation: F,
    start: Start<'_>,
) -> Outcome
where
    F: std::future::Future<Output = ()>,
    P: FnOnce() -> bool,
{
    if username.is_empty() || username.as_bytes().contains(&0) || budget.is_zero() {
        return Outcome::Rejected;
    }
    let mut cleanup_owner = None;
    let operation = async {
        let setup = tokio::time::Instant::now() + STARTUP_BUDGET;
        let bus = bounded(setup, zbus::fdo::DBusProxy::new(connection)).await?;
        let owner = bounded(setup, activate_service(connection, expected_daemon_uid)).await?;
        let mut ownership = bounded(
            setup,
            bus.receive_name_owner_changed_with_args(&[(0, SERVICE)]),
        )
        .await?;
        // Close lookup/subscription races before claiming or accepting any status.
        if bounded(
            setup,
            bus.get_name_owner(SERVICE.try_into().map_err(|_| ())?),
        )
        .await?
        .as_str()
            != owner.as_str()
        {
            return Err(());
        }
        let proxy = bounded(
            setup,
            zbus::Proxy::new(connection, owner.as_str(), DEVICE_PATH, DEVICE_INTERFACE),
        )
        .await?;
        let fingers: Vec<String> =
            bounded(setup, proxy.call("ListEnrolledFingers", &username)).await?;
        if fingers.is_empty()
            || fingers
                .iter()
                .any(|finger| !crate::valid_finger(finger) || finger == "any")
        {
            return Err(());
        }
        cleanup_owner = Some(owner.to_string());
        bounded(setup, proxy.call_method("Claim", &username)).await?;
        let mut statuses = bounded(setup, proxy.receive_signal("VerifyStatus")).await?;
        // The trusted consumer must present the request before hardware arm.
        // A failed or dismissed conversation never starts verification.
        if !prompt() {
            return Err(());
        }
        let reply = match start {
            Start::Caller => bounded(setup, proxy.call_method("VerifyStart", &"any")).await?,
            Start::Service { service } => {
                bounded(
                    setup,
                    proxy.call_method("VerifyStartForService", &("any", service)),
                )
                .await?
            }
        };
        let mut gate = StatusGate::new(owner.as_str());
        gate.arm(reply.primary_header().serial_num().get());
        let finger_deadline = tokio::time::Instant::now() + budget;
        loop {
            let message = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(finger_deadline) => return Ok(Outcome::Timeout),
                change = ownership.next() => {
                    let Some(change) = change else { return Err(()); };
                    let args = change.args().map_err(|_| ())?;
                    if args.new_owner().as_ref().map(|name| name.as_str()) != Some(owner.as_str()) { return Err(()); }
                    continue;
                },
                message = statuses.next() => match message { Some(message) => message, None => return Err(()) },
            };
            let header = message.header();
            let sender = header.sender().map(|s| s.as_str()).unwrap_or_default();
            let (status, done): (String, bool) = message.body().deserialize().map_err(|_| ())?;
            if let Some(outcome) = gate.status(
                sender,
                message.primary_header().serial_num().get(),
                &status,
                done,
            ) {
                return Ok(outcome);
            }
        }
    };
    let result = tokio::select! {
        biased;
        _ = cancellation => Outcome::Cancelled,
        result = operation => match result {
            Ok(outcome) => outcome, Err(()) => Outcome::Unavailable
        }
    };
    // Cleanup uses this caller's own claim; it cannot release somebody else's.
    // Unique-owner binding prevents cleanup from targeting a replacement service.
    if let Some(owner) = cleanup_owner {
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            let proxy =
                zbus::Proxy::new(connection, owner.as_str(), DEVICE_PATH, DEVICE_INTERFACE).await?;
            let _ = proxy.call_method("VerifyStop", &()).await;
            let _ = proxy.call_method("Release", &()).await;
            Ok::<(), zbus::Error>(())
        })
        .await;
    }
    result
}

async fn bounded<T, E>(
    deadline: tokio::time::Instant,
    operation: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ()> {
    tokio::time::timeout_at(deadline, operation)
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_terminal_match_only_once() {
        let mut g = StatusGate::new(":1.1");
        g.arm(10);
        assert_eq!(
            g.status(":1.1", 11, "verify-match", true),
            Some(Outcome::Match)
        );
        assert_eq!(g.status(":1.1", 12, "verify-match", true), None);
    }
    #[test]
    fn unsolicited_stale_foreign_and_nonfinal_rejected() {
        let mut g = StatusGate::new(":1.1");
        assert_eq!(g.status(":1.1", 11, "verify-match", true), None);
        g.arm(10);
        assert_eq!(g.status(":1.2", 11, "verify-match", true), None);
        assert_eq!(g.status(":1.1", 9, "verify-match", true), None);
        assert_eq!(g.status(":1.1", 10, "verify-match", true), None);
        assert_eq!(
            g.status(":1.1", 11, "verify-match", false),
            Some(Outcome::Rejected)
        );
    }
    #[test]
    fn only_exact_final_no_match_is_retryable() {
        for (status, expected) in [
            ("verify-no-match", Outcome::NoMatch),
            ("verify-disconnected", Outcome::Unavailable),
            ("verify-unknown-error", Outcome::Unavailable),
            ("verify-no-match ", Outcome::Rejected),
        ] {
            let mut gate = StatusGate::new(":1.1");
            gate.arm(10);
            assert_eq!(gate.status(":1.1", 11, status, false), None);
            assert_eq!(gate.status(":1.1", 12, status, true), Some(expected));
            assert_eq!(gate.status(":1.1", 13, "verify-match", true), None);
        }
    }
    #[test]
    fn errors_and_lookalike_matches_never_authenticate() {
        for status in ["verify-match ", "match", ""] {
            let mut g = StatusGate::new(":1.1");
            g.arm(10);
            assert_eq!(g.status(":1.1", 11, status, true), Some(Outcome::Rejected));
        }
    }
}
