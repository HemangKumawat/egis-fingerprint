// SPDX-License-Identifier: LGPL-2.1-or-later
// Independent Rust client; Joshua Grisham/fprintd D-Bus contract credited.
use egis_daemon::{DEVICE_INTERFACE, DEVICE_PATH, SERVICE};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type SelftestReport = (
    String,
    String,
    String,
    String,
    Vec<(u32, String, String)>,
    bool,
);

#[derive(Debug, PartialEq, Eq)]
enum DesktopCommand<'a> {
    Bind { session: &'a str, pid: u32 },
    Unbind,
}

fn desktop_args(args: &[String], root: bool) -> Result<Option<DesktopCommand<'_>>, &'static str> {
    if !matches!(
        args.first().map(String::as_str),
        Some("bind-desktop" | "unbind-desktop")
    ) {
        return Ok(None);
    }
    if !root {
        return Err("desktop binding requires an attended root window");
    }
    let values: Vec<_> = args.iter().map(String::as_str).collect();
    match values.as_slice() {
        ["unbind-desktop"] => Ok(Some(DesktopCommand::Unbind)),
        [
            "bind-desktop",
            session,
            pid,
            "--confirm-physical-compositor",
        ] => {
            let parsed = pid
                .parse::<u32>()
                .ok()
                .filter(|value| *value > 1)
                .ok_or("invalid compositor PID")?;
            if session.is_empty()
                || session.len() > 128
                || !session
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || parsed.to_string() != *pid
            {
                return Err("session and compositor PID must be exact literal identities");
            }
            Ok(Some(DesktopCommand::Bind {
                session,
                pid: parsed,
            }))
        }
        _ => Err(
            "usage: egisctl bind-desktop SESSION_ID COMPOSITOR_PID --confirm-physical-compositor | unbind-desktop",
        ),
    }
}

fn compositor_start(pid: u32) -> Result<u64, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut stat = String::new();
    std::fs::File::open(format!("/proc/{pid}/stat"))?
        .take(16_385)
        .read_to_string(&mut stat)?;
    if stat.len() > 16_384 {
        return Err("oversized compositor process stat".into());
    }
    let (prefix, fields) = stat
        .rsplit_once(") ")
        .ok_or("malformed compositor process stat")?;
    if prefix
        .split_once(" (")
        .and_then(|(value, _)| value.parse::<u32>().ok())
        != Some(pid)
    {
        return Err("compositor process identity changed".into());
    }
    fields
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
        .filter(|start| *start > 0)
        .ok_or_else(|| "missing compositor process start".into())
}

async fn desktop_session(
    connection: &zbus::Connection,
    owner: &str,
    id: &str,
) -> zbus::Result<(egis_store::Account, zbus::zvariant::OwnedObjectPath)> {
    use zbus::zvariant::OwnedObjectPath;
    let manager = zbus::Proxy::new(
        connection,
        owner,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let path: OwnedObjectPath = manager.call("GetSession", &id).await?;
    let session: zbus::Proxy<'_> = zbus::proxy::Builder::new(connection)
        .destination(owner)?
        .path(path.as_str())?
        .interface("org.freedesktop.login1.Session")?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let user: (u32, OwnedObjectPath) = session.get_property("User").await?;
    let name: String = session.get_property("Name").await?;
    let reported_id: String = session.get_property("Id").await?;
    let active: bool = session.get_property("Active").await?;
    let remote: bool = session.get_property("Remote").await?;
    let seat: (String, OwnedObjectPath) = session.get_property("Seat").await?;
    let kind: String = session.get_property("Type").await?;
    let account = egis_daemon::accounts::resolve(Some(user.0), None)
        .ok_or_else(|| zbus::Error::Failure("session has no exact local NSS account".into()))?;
    if reported_id != id
        || name != account.name
        || !active
        || remote
        || kind != "wayland"
        || seat.0 != "seat0"
        || seat.1.as_str() != "/org/freedesktop/login1/seat/seat0"
        || path.as_str() == "/"
        || user.1.as_str() == "/"
    {
        return Err(zbus::Error::Failure(
            "desktop pin requires exact active local Wayland seat0 session".into(),
        ));
    }
    let seat_proxy = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(connection)
        .destination(owner)?
        .path(seat.1.as_str())?
        .interface("org.freedesktop.login1.Seat")?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let foreground: (String, OwnedObjectPath) = seat_proxy.get_property("ActiveSession").await?;
    if foreground != (reported_id, path.clone()) {
        return Err(zbus::Error::Failure(
            "session does not own seat0's foreground".into(),
        ));
    }
    Ok((account, path))
}

async fn bind_desktop(session_id: &str, pid: u32) -> Result<(), Box<dyn std::error::Error>> {
    let start = compositor_start(pid)?;
    let connection = bounded(egis_daemon::client::system_connection()).await?;
    let (account, session) = bounded(async {
        let bus = zbus::fdo::DBusProxy::new(&connection).await?;
        let name = "org.freedesktop.login1";
        let owner = bus.get_name_owner(name.try_into()?).await?;
        if bus.get_connection_unix_user(owner.clone().into()).await? != 0 {
            return Err(zbus::Error::Failure("logind is not root-owned".into()));
        }
        let binding = desktop_session(&connection, owner.as_str(), session_id).await?;
        if desktop_session(&connection, owner.as_str(), session_id).await? != binding
            || bus.get_name_owner(name.try_into()?).await? != owner
        {
            return Err(zbus::Error::Failure(
                "desktop session changed during binding".into(),
            ));
        }
        Ok(binding)
    })
    .await?;
    egis_daemon::desktop_session::create(&account, session_id, &session, pid, start)?;
    println!(
        "Desktop compositor pinned for this boot: session {session_id}, UID {}, PID {pid}, start {start}.",
        account.uid
    );
    println!(
        "Administrative binding only; no sensor or authentication occurred. A compositor restart invalidates this pin."
    );
    Ok(())
}

async fn bounded<T>(
    operation: impl std::future::Future<Output = zbus::Result<T>>,
) -> zbus::Result<T> {
    tokio::time::timeout(egis_daemon::client::STARTUP_BUDGET, operation)
        .await
        .map_err(|_| zbus::Error::Failure("fingerprint setup operation timed out".into()))?
}
// These methods may wait for an interactive polkit password conversation.
// Keep connection/property/read-only startup checks on STARTUP_BUDGET.
const AUTHORIZATION_BUDGET: Duration = Duration::from_secs(120);

async fn attended<T>(
    operation: impl std::future::Future<Output = zbus::Result<T>>,
) -> zbus::Result<T> {
    tokio::select! {
        biased;
        cancelled = tokio::signal::ctrl_c() => {
            Err(zbus::Error::Failure(if cancelled.is_ok() { "operation cancelled" } else { "cancellation listener failed" }.into()))
        },
        result = tokio::time::timeout(AUTHORIZATION_BUDGET, operation) => {
            // Preserve the service's PermissionDenied (including polkit cancel)
            // verbatim; only our expired deadline is an authorization timeout.
            result.map_err(|_| zbus::Error::Failure("fingerprint authorization timed out".into()))?
        },
    }
}

fn list_can_prompt(username: &str, uid: u32) -> bool {
    uid != 0 && !username.is_empty()
}

fn validate_bus_args(args: &[String], root: bool) -> Result<Option<u32>, &'static str> {
    let values = args.iter().map(String::as_str).collect::<Vec<_>>();
    match values.as_slice() {
        ["status"] => Ok(None),
        ["watch", ..] => watch_args(args).map(|_| None),
        ["attest" | "inventory" | "selftest"] => {
            if !root {
                return Err("sensor diagnostic requires attended root window");
            }
            Ok(None)
        }
        ["clear-foreign", "--confirm", count] => {
            if !root {
                return Err("foreign cleanup requires attended root window");
            }
            if !matches!(
                *count,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "10"
            ) {
                return Err("confirmation must be a literal decimal count 0..10");
            }
            Ok(Some(count.parse().unwrap()))
        }
        ["eligibility", username] if !username.is_empty() => {
            if !root {
                return Err("origin diagnostic requires attended root window");
            }
            Ok(None)
        }
        ["list" | "verify", username] if !username.is_empty() => Ok(None),
        ["enroll" | "delete", username, finger] if !username.is_empty() => {
            if !egis_daemon::valid_finger(finger) || *finger == "any" {
                return Err("invalid named finger");
            }
            Ok(None)
        }
        _ => Err(
            "usage: egisctl [--json] status | list USER | verify USER | enroll USER FINGER | delete USER FINGER | watch [--seconds N] [--events N]; maintenance: attest | inventory | selftest | eligibility USER | clear-foreign --confirm N",
        ),
    }
}
fn watch_args(args: &[String]) -> Result<(Duration, usize), &'static str> {
    let mut seconds = 30;
    let mut events = 128;
    let mut seen = [false; 2];
    for pair in args[1..].chunks(2) {
        let [key, value] = pair else {
            return Err("watch options require values");
        };
        let (index, maximum) = match key.as_str() {
            "--seconds" => (0, 3600),
            "--events" => (1, 1024),
            _ => {
                return Err("usage: egisctl [--json] watch [--seconds 1..3600] [--events 1..1024]");
            }
        };
        let number = value.parse::<usize>().map_err(|_| "invalid watch bound")?;
        if seen[index] || number == 0 || number > maximum || number.to_string() != *value {
            return Err("invalid or repeated watch bound");
        }
        seen[index] = true;
        if index == 0 {
            seconds = number;
        } else {
            events = number;
        }
    }
    Ok((Duration::from_secs(seconds as u64), events))
}

fn emit_json(value: &Value) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, value)?;
    writeln!(stdout)?;
    stdout.flush()
}

async fn status(proxy: &zbus::Proxy<'_>) -> zbus::Result<Value> {
    let name: String = bounded(proxy.get_property("name")).await?;
    let scan_type: String = bounded(proxy.get_property("scan-type")).await?;
    let stages: i32 = bounded(proxy.get_property("num-enroll-stages")).await?;
    let present: bool = bounded(proxy.get_property("finger-present")).await?;
    let needed: bool = bounded(proxy.get_property("finger-needed")).await?;
    if name.len() > 256 || scan_type.len() > 32 {
        return Err(zbus::Error::Failure("oversized device property".into()));
    }
    Ok(
        json!({"name": name, "scan_type": scan_type, "enroll_stages": stages,
        "finger_present": present, "finger_needed": needed}),
    )
}

// A passive observer: these events are not authentication results for this process.
async fn watch(
    connection: &zbus::Connection,
    proxy: &zbus::Proxy<'_>,
    owner: &str,
    duration: Duration,
    maximum: usize,
) -> Result<Value, Box<dyn std::error::Error>> {
    let bus = bounded(zbus::fdo::DBusProxy::new(connection)).await?;
    let mut ownership = bounded(bus.receive_name_owner_changed_with_args(&[(0, SERVICE)])).await?;
    let mut signals = bounded(proxy.receive_all_signals()).await?;
    if bounded(async { Ok(bus.get_name_owner(SERVICE.try_into()?).await?) })
        .await?
        .as_str()
        != owner
    {
        return Err("fingerprint service owner changed".into());
    }
    let deadline = tokio::time::Instant::now() + duration;
    let mut count = 0;
    while count < maximum {
        let message = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => break,
            changed = ownership.next() => {
                let changed = changed.ok_or("bus disconnected")?;
                if changed.args()?.new_owner().as_ref().map(|name| name.as_str()) != Some(owner) {
                    return Err("fingerprint service owner changed".into());
                }
                continue;
            },
            cancelled = tokio::signal::ctrl_c() => { cancelled?; break; },
            message = signals.next() => message.ok_or("fingerprint service disconnected")?,
        };
        let header = message.header();
        if header.sender().map(|sender| sender.as_str()) != Some(owner) {
            continue;
        }
        let Some(member) = header.member() else {
            continue;
        };
        let event = match member.as_str() {
            "VerifyStatus" | "EnrollStatus" => {
                let (status, done): (String, bool) = message.body().deserialize()?;
                if status.is_empty()
                    || status.len() > 128
                    || !status
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err("invalid status event".into());
                }
                json!({"event": member.as_str(), "status": status, "done": done})
            }
            "VerifyFingerSelected" => {
                let (finger,): (String,) = message.body().deserialize()?;
                if !egis_daemon::valid_finger(&finger) {
                    return Err("invalid selected finger".into());
                }
                json!({"event": "VerifyFingerSelected", "finger": finger})
            }
            _ => continue,
        };
        emit_json(&event)?;
        count += 1;
    }
    Ok(json!({"event": "watch-ended", "events": count}))
}
fn print_inventory(rows: &[(u32, String, String)], safe: bool) {
    println!("Chip template count: {}", rows.len());
    for (slot, id, classification) in rows {
        println!("slot {slot}: {id} — {classification}");
    }
    let foreign = rows
        .iter()
        .filter(|(_, _, classification)| classification == "foreign")
        .count();
    println!(
        "Foreign count: {foreign}; protected count: {}",
        rows.len() - foreign
    );
    if !safe {
        println!(
            "Cleanup refused: metadata/device binding or missing enrolled ID requires review; all metadata IDs stay protected."
        );
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    let json = args.first().is_some_and(|arg| arg == "--json");
    if json {
        args.remove(0);
    }
    let command = args.first().cloned().unwrap_or_default();
    let mut output = json!({"command": command});
    let result = run(args, json, &mut output).await;
    output["ok"] = json!(result.is_ok());
    if let Err(error) = &result {
        output["error"] = json!(error.to_string());
    }
    if json || command == "watch" {
        if emit_json(&output).is_err() {
            return std::process::ExitCode::FAILURE;
        }
    } else if let Err(error) = &result {
        eprintln!("egisctl: {error}");
    }
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

async fn run(
    mut args: Vec<String>,
    json: bool,
    output: &mut Value,
) -> Result<(), Box<dyn std::error::Error>> {
    if json
        && !matches!(
            args.first().map(String::as_str),
            Some("status" | "list" | "verify" | "enroll" | "delete" | "watch")
        )
    {
        return Err("--json supports status, list, verify, enroll, delete and watch".into());
    }
    // Existing Omarchy availability probe keeps its stock command name; the
    // package points that name to this same Rust executable, with no C utility.
    let availability_probe = std::env::args().next().is_some_and(|name| {
        Path::new(&name)
            .file_name()
            .is_some_and(|n| n == "fprintd-list")
    });
    if availability_probe {
        args.insert(0, "list".into());
    }
    if let Some(command) = desktop_args(&args, rustix::process::geteuid().is_root())? {
        match command {
            DesktopCommand::Bind { session, pid } => bind_desktop(session, pid).await?,
            DesktopCommand::Unbind => {
                egis_daemon::desktop_session::remove()?;
                println!(
                    "Desktop compositor pin removed; graphical fingerprint requests require a new attended binding."
                );
            }
        }
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("crl-deadline") {
        if args.len() < 4 || args[1] != "--lead-hours" {
            return Err("usage: egisctl crl-deadline --lead-hours HOURS FILE...".into());
        }
        let lead_hours: u64 = args[2].parse()?;
        if !(1..=8760).contains(&lead_hours) {
            return Err("CRL deadline lead must be 1..8760 hours".into());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        for path in &args[3..] {
            use std::io::Read;
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(egis_offline_core::trust::MAX_CRL_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            let crl = egis_offline_core::trust::crl(&bytes)
                .map_err(|e| format!("CRL {path} parse rejected: {e:?}"))?;
            let this = crl.tbs_cert_list.this_update.to_unix_duration().as_secs();
            let next = crl
                .tbs_cert_list
                .next_update
                .ok_or_else(|| format!("CRL {path} has no nextUpdate"))?;
            let next_seconds = next.to_unix_duration().as_secs();
            if this > now
                || next_seconds <= this
                || next_seconds.saturating_sub(now) <= lead_hours * 3600
            {
                return Err(format!("CRL {path} needs refresh: thisUpdate={}, nextUpdate={next}, required lead={lead_hours}h",
                    crl.tbs_cert_list.this_update).into());
            }
            println!(
                "CRL {path}: nextUpdate={next}, remaining={}h (public deadline check; no signature qualification)",
                (next_seconds - now) / 3600
            );
        }
        return Ok(());
    }
    if let [command, path] = args.as_slice()
        && command == "offline-policy-check"
    {
        let path = Path::new(path);
        let policy = egis_offline_core::policy::RuntimePolicy::parse_with(
            &std::fs::read(path)?,
            |relative, max| {
                let bytes = std::fs::read(path.parent().unwrap_or(Path::new(".")).join(relative))
                    .map_err(|_| egis_offline_core::Error::TrustPolicy)?;
                if bytes.len() > max {
                    return Err(egis_offline_core::Error::Oversize);
                }
                Ok(bytes)
            },
        )
        .map_err(|e| format!("policy rejected: {e:?}"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        policy
            .at(now)
            .map_err(|e| format!("signed current CRL policy rejected: {e:?}"))?;
        println!(
            "Identify nonce mode: {:?}\nFallback evidence: {}\nModel validity exception: {}",
            policy.nonce_mode(),
            policy.nonce_fallback_reason().unwrap_or("none"),
            policy.model_expiry_reason().unwrap_or("none")
        );
        for crl in policy
            .crl_status(now)
            .map_err(|e| format!("CRL status rejected: {e:?}"))?
        {
            println!(
                "CRL {}: issuer={}, number={}, thisUpdate={}, nextUpdate={}",
                crl.file, crl.issuer, crl.number, crl.this_update, crl.next_update
            );
        }
        println!(
            "Offline policy data and signed CRLs verified. File ownership and hardware are unqualified."
        );
        return Ok(());
    }
    if matches!(args.first().map(String::as_str), Some("refresh-crls")) && args.len() <= 2 {
        if !rustix::process::geteuid().is_root() {
            return Err("CRL refresh requires reviewed root service/window".into());
        }
        let path = args
            .get(1)
            .map(String::as_str)
            .unwrap_or("/etc/egis-fingerprint/policy.json");
        let policy = egis_offline_core::policy::RuntimePolicy::load_for_refresh(Path::new(path))
            .map_err(|e| format!("refresh policy rejected: {e:?}"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        for crl in policy
            .refresh_crls(now)
            .map_err(|e| format!("CRL refresh rejected: {e:?}"))?
        {
            println!(
                "CRL {}: number={}, changed={}, nextUpdate={}",
                crl.file, crl.number, crl.changed, crl.next_update
            );
        }
        return Ok(());
    }
    // All cardinality, count and root checks precede connecting or activation.
    let confirmed_count = validate_bus_args(&args, rustix::process::geteuid().is_root())?;
    let connection = bounded(egis_daemon::client::system_connection()).await?;
    // Omarchy's configured probe must not advertise enrollment where the same
    // trusted logind eligibility check would reject its PAM caller. A real SSH
    // session is rejected even if this user's local display is also active.
    if availability_probe {
        let username = args.get(1).ok_or("username required")?;
        if bounded(egis_daemon::client::session_is_remote(
            &connection,
            std::process::id(),
            username,
            0,
        ))
        .await?
        {
            return Ok(());
        }
    }
    let owner = egis_daemon::client::activate_service(&connection, 0).await?;
    let proxy = bounded(zbus::Proxy::new(
        &connection,
        owner.as_str(),
        DEVICE_PATH,
        DEVICE_INTERFACE,
    ))
    .await?;
    if args[0] == "status" {
        output["device"] = status(&proxy).await?;
        if !json {
            println!("{}", output["device"]);
        }
        return Ok(());
    }
    if args[0] == "watch" {
        let (duration, events) = watch_args(&args)?;
        let summary = watch(&connection, &proxy, &owner, duration, events).await?;
        output["event"] = summary["event"].clone();
        output["events"] = summary["events"].clone();
        return Ok(());
    }
    if args[0] == "eligibility" {
        let result: String = bounded(proxy.call("GetRequestEligibility", &args[1])).await?;
        println!("{result}");
        println!("Origin diagnostic only; no sensor command, touch or authentication occurred.");
        return Ok(());
    }
    if args[0] == "inventory" {
        let (rows, safe): (Vec<(u32, String, String)>, bool) =
            tokio::time::timeout(Duration::from_secs(150), proxy.call("GetInventory", &()))
                .await??;
        print_inventory(&rows, safe);
        return Ok(());
    }
    if args[0] == "clear-foreign" {
        let deleted: Vec<String> = tokio::time::timeout(
            Duration::from_secs(150),
            proxy.call("ClearForeign", &confirmed_count.unwrap()),
        )
        .await??;
        println!(
            "Verified deleted foreign count: {}; host metadata unchanged.",
            deleted.len()
        );
        for id in deleted {
            println!("Deleted ID: {id}");
        }
        return Ok(());
    }
    if args[0] == "selftest" {
        let (model, key, firmware, version, rows, safe): SelftestReport =
            tokio::time::timeout(Duration::from_secs(150), proxy.call("Selftest", &())).await??;
        println!(
            "Model certificate SHA256: {model}\nDevice public key: {key}\nSigned firmware SHA256: {firmware}\nFirmware version (unauthenticated): {version}"
        );
        print_inventory(&rows, safe);
        println!(
            "No-touch selftest passed: attestation, inventory, enrollment arming and reset; chip inventory and host metadata unchanged; diagnostic session closed."
        );
        return Ok(());
    }
    if args == ["attest"] {
        if !rustix::process::geteuid().is_root() {
            return Err("attestation diagnostic requires attended root window".into());
        }
        let (model, key, firmware, version): (String, String, String, String) =
            proxy.call("GetAttestation", &()).await?;
        let (mode, evidence): (String, String) =
            bounded(proxy.call("GetSecurityPolicy", &())).await?;
        println!(
            "Model certificate SHA256: {model}\nDevice public key: {key}\nSigned firmware SHA256: {firmware}\nFirmware version (unauthenticated): {version}\nIdentify nonce mode: {mode}\nFallback evidence: {evidence}\nDiagnostic only: no firmware approval or enrollment was performed."
        );
        return Ok(());
    }
    if args.len() < 2 {
        return Err("username required".into());
    }
    let username = &args[1];
    output["user"] = json!(username);
    if args[0] == "list" {
        let uid = rustix::process::geteuid().as_raw();
        let call = proxy.call("ListEnrolledFingers", &username);
        let fingers: Vec<String> = if list_can_prompt(username, uid) {
            attended(call).await?
        } else {
            bounded(call).await?
        };
        if fingers.len() > 10
            || fingers
                .iter()
                .any(|finger| !egis_daemon::valid_finger(finger) || finger == "any")
        {
            return Err("invalid enrolled finger list".into());
        }
        output["fingers"] = json!(fingers);
        if !json && !fingers.is_empty() {
            println!("Fingerprints for {username}:");
        }
        for finger in fingers.iter().filter(|_| !json) {
            println!("{finger}");
        }
        return Ok(());
    }
    if args[0] == "verify" {
        if bounded(egis_daemon::client::session_is_remote(
            &connection,
            std::process::id(),
            username,
            0,
        ))
        .await?
        {
            return Err("request origin is remote".into());
        }
        let outcome = egis_daemon::client::verify_with_prompt_and_cancel(
            &connection, username, 0, Duration::from_secs(20),
            || {
                let prompt = format!("Approve this egisctl verification for {username} (PID {}): touch the power-button sensor.", std::process::id());
                if json { eprintln!("{prompt}"); } else { println!("{prompt}"); }
                true
            },
            async { let _ = tokio::signal::ctrl_c().await; },
        ).await;
        output["outcome"] = json!(format!("{outcome:?}"));
        if !json {
            println!("Verification: {outcome:?}");
        }
        return if outcome == egis_daemon::client::Outcome::Match {
            Ok(())
        } else {
            Err("verification did not match".into())
        };
    }
    if args.len() != 3 {
        return Err("named finger required".into());
    }
    let finger = &args[2];
    output["finger"] = json!(finger);
    if !egis_daemon::valid_finger(finger) || finger == "any" {
        return Err("invalid named finger".into());
    }
    attended(proxy.call_method("Claim", &username)).await?;
    let operation = async {
        if args[0] == "delete" {
            attended(proxy.call_method("DeleteEnrolledFinger", &finger)).await?;
            return Ok::<(), zbus::Error>(());
        }
        let mut statuses = proxy.receive_signal("EnrollStatus").await?;
        attended(proxy.call_method("EnrollStart", &finger)).await?;
        while let Some(status) = statuses.next().await {
            let (status, done): (String, bool) = status.body().deserialize()?;
            let hint = match status.as_str() {
                "enroll-place-whole-finger" => {
                    "Place your whole finger on the sensor, then try again."
                }
                "enroll-finger-not-centered" => {
                    "Move your finger to the centre of the sensor, then try again."
                }
                "enroll-clean-sensor" => "Lift your finger, clean the sensor, then try again.",
                "enroll-retry-scan" => "Lift your finger and try again.",
                "enroll-stage-passed" => {
                    "Touch recorded. Lift your finger, then touch the sensor again."
                }
                _ => "",
            };
            if json {
                eprintln!("{status}");
            } else {
                println!("{status}");
            }
            if json && done {
                output["status"] = json!(status);
            }
            if !json {
                if let Some(slot) = status.strip_prefix("enroll-duplicate-slot-") {
                    println!("this finger is already saved on the sensor (slot {slot})");
                    println!(
                        "An attended root user can review egisctl inventory, then egisctl clear-foreign --confirm N. Our saved IDs stay protected."
                    );
                }
                if !hint.is_empty() {
                    println!("{hint}");
                }
            }
            if done {
                return if status == "enroll-completed" {
                    Ok(())
                } else {
                    Err(zbus::Error::Failure("enrollment failed".into()))
                };
            }
        }
        Err(zbus::Error::Failure(
            "enrollment service disappeared".into(),
        ))
    };
    let operation_timeout = if args[0] == "enroll" { 910 } else { 150 };
    let result = tokio::select! {
        biased;
        cancelled = tokio::signal::ctrl_c() => {
            Err(zbus::Error::Failure(if cancelled.is_ok() { "operation cancelled" } else { "cancellation listener failed" }.into()))
        },
        result = tokio::time::timeout(Duration::from_secs(operation_timeout), operation) => {
            result.unwrap_or_else(|_| Err(zbus::Error::Failure("operation timed out".into())))
        },
    };
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        if args[0] == "enroll" {
            let _ = proxy.call_method("EnrollStop", &()).await;
        }
        let _ = proxy.call_method("Release", &()).await;
    })
    .await;
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nonroot_named_lists_wait_without_resolving_the_callers_account() {
        assert!(!list_can_prompt("alice", 0));
        assert!(!list_can_prompt("", 0));
        assert!(!list_can_prompt("", 1000));
        assert!(list_can_prompt("alice", 1000));
        assert!(list_can_prompt("bob", 1000));
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).into()).collect()
    }
    #[tokio::test]
    async fn crl_deadline_checks_public_dates_and_bounds_without_bus_or_authority() {
        use der::Encode;
        use x509_cert::time::Time;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let time = |seconds| {
            Time::UtcTime(
                der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
            )
        };
        let mut crl = egis_offline_core::trust::crl(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../policy/microsoft/Windows-Hello-2096ADCC-CA-2021.crl"
        )))
        .unwrap();
        let path = std::env::temp_dir().join(format!(
            "egis-deadline-{}-{}.crl",
            std::process::id(),
            now.as_nanos()
        ));
        let mut file = std::fs::File::create_new(&path).unwrap();
        crl.tbs_cert_list.this_update = time(now.as_secs() - 3600);
        crl.tbs_cert_list.next_update = Some(time(now.as_secs() + 8 * 3600));
        file.write_all(&crl.to_der().unwrap()).unwrap();
        let command =
            |lead: &str| args(&["crl-deadline", "--lead-hours", lead, path.to_str().unwrap()]);
        let mut output = json!({});
        assert!(run(command("6"), false, &mut output).await.is_ok());
        assert!(
            run(command("9"), false, &mut output)
                .await
                .unwrap_err()
                .to_string()
                .contains("needs refresh")
        );
        for lead in ["0", "8761", "invalid"] {
            assert!(run(command(lead), false, &mut output).await.is_err());
        }
        assert!(
            run(args(&["crl-deadline"]), false, &mut output)
                .await
                .is_err()
        );
        crl.tbs_cert_list.this_update = time(now.as_secs() + 3600);
        std::fs::write(&path, crl.to_der().unwrap()).unwrap();
        assert!(run(command("6"), false, &mut output).await.is_err());
        crl.tbs_cert_list.next_update = None;
        std::fs::write(&path, crl.to_der().unwrap()).unwrap();
        assert!(
            run(command("6"), false, &mut output)
                .await
                .unwrap_err()
                .to_string()
                .contains("no nextUpdate")
        );
        std::fs::write(&path, vec![0; egis_offline_core::trust::MAX_CRL_BYTES + 1]).unwrap();
        assert!(run(command("6"), false, &mut output).await.is_err());
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn desktop_pin_commands_require_root_exact_ids_and_physical_confirmation_before_bus() {
        let valid = args(&["bind-desktop", "c1", "42", "--confirm-physical-compositor"]);
        assert_eq!(
            desktop_args(&valid, true).unwrap(),
            Some(DesktopCommand::Bind {
                session: "c1",
                pid: 42
            })
        );
        assert!(desktop_args(&valid, false).is_err());
        assert_eq!(
            desktop_args(&args(&["unbind-desktop"]), true).unwrap(),
            Some(DesktopCommand::Unbind)
        );
        assert!(desktop_args(&args(&["unbind-desktop"]), false).is_err());
        for values in [
            vec!["bind-desktop", "c1", "42"],
            vec!["bind-desktop", "c1", "42", "--confirm"],
            vec![
                "bind-desktop",
                "c1",
                "42",
                "--confirm-physical-compositor",
                "extra",
            ],
            vec!["bind-desktop", "c1", "042", "--confirm-physical-compositor"],
            vec!["bind-desktop", "c1", "+42", "--confirm-physical-compositor"],
            vec!["bind-desktop", "c1", "1", "--confirm-physical-compositor"],
            vec![
                "bind-desktop",
                "c1",
                "4294967296",
                "--confirm-physical-compositor",
            ],
            vec!["bind-desktop", "", "42", "--confirm-physical-compositor"],
            vec![
                "bind-desktop",
                "c1/other",
                "42",
                "--confirm-physical-compositor",
            ],
            vec!["unbind-desktop", "extra"],
        ] {
            assert!(desktop_args(&args(&values), true).is_err(), "{values:?}");
        }
        assert_eq!(
            desktop_args(&args(&["list", "owner"]), false).unwrap(),
            None
        );
    }
    #[test]
    fn maintenance_root_counts_and_cardinality_are_checked_before_bus_activation() {
        assert!(validate_bus_args(&args(&["eligibility", "owner"]), false).is_err());
        assert!(validate_bus_args(&args(&["eligibility", "owner"]), true).is_ok());
        assert!(validate_bus_args(&args(&["eligibility"]), true).is_err());
        assert!(validate_bus_args(&args(&["eligibility", ""]), true).is_err());
        assert!(validate_bus_args(&args(&["eligibility", "owner", "extra"]), true).is_err());
        for command in ["attest", "inventory", "selftest"] {
            assert!(validate_bus_args(&args(&[command]), false).is_err());
            assert!(validate_bus_args(&args(&[command]), true).is_ok());
            assert!(validate_bus_args(&args(&[command, "extra"]), true).is_err());
        }
        for count in ["0", "4", "10"] {
            assert_eq!(
                validate_bus_args(&args(&["clear-foreign", "--confirm", count]), true).unwrap(),
                Some(count.parse().unwrap())
            );
            assert!(
                validate_bus_args(&args(&["clear-foreign", "--confirm", count]), false).is_err()
            );
        }
        for count in ["", "04", "+4", "-1", "11", " 4", "4 ", "4.0", "NaN"] {
            assert!(
                validate_bus_args(&args(&["clear-foreign", "--confirm", count]), true).is_err()
            );
        }
        for values in [
            vec!["clear-foreign"],
            vec!["clear-foreign", "--confirm"],
            vec!["clear-foreign", "4"],
            vec!["clear-foreign", "--confirm", "4", "extra"],
            vec!["list", "user", "extra"],
            vec!["verify", "user", "extra"],
            vec!["enroll", "user", "any"],
        ] {
            assert!(validate_bus_args(&args(&values), true).is_err());
        }
    }
    #[test]
    fn watch_bounds_are_literal_finite_and_checked_before_bus_activation() {
        assert_eq!(
            watch_args(&args(&["watch"])),
            Ok((Duration::from_secs(30), 128))
        );
        assert_eq!(
            watch_args(&args(&["watch", "--seconds", "3600", "--events", "1024"])),
            Ok((Duration::from_secs(3600), 1024))
        );
        for values in [
            vec!["watch", "--seconds"],
            vec!["watch", "--seconds", "0"],
            vec!["watch", "--seconds", "3601"],
            vec!["watch", "--seconds", "01"],
            vec!["watch", "--events", "1025"],
            vec!["watch", "--events", "+1"],
            vec!["watch", "--events", "1", "--events", "1"],
            vec!["watch", "--unknown", "1"],
        ] {
            assert!(
                validate_bus_args(&args(&values), false).is_err(),
                "{values:?}"
            );
        }
        assert!(validate_bus_args(&args(&["status"]), false).is_ok());
        assert!(validate_bus_args(&args(&["status", "extra"]), false).is_err());
    }
}
