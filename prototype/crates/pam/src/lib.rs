// SPDX-License-Identifier: GPL-2.0-or-later
// Independent Rust PAM adapter; stock PAM defaults/messages reference Daniel
// Drake and Bastien Nocera's pam_fprintd; SDCP reference Joshua Grisham.
// Stock messages and retry behavior retain GPL-2.0-or-later attribution.
use egis_daemon::client::{Outcome, system_connection, verify_service_on};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    time::Duration,
};

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;
const PAM_SERVICE_ERR: c_int = 3;
const PAM_MAXTRIES: c_int = 11;
// Stock pam_fprintd defaults (read-only reference, pam_fprintd.c:76-77).
const MAX_TRIES: usize = 3;
const FINGER_WAIT: Duration = Duration::from_secs(30);

// catch_unwind is the C-ABI boundary: abort would kill sudo/polkit/lock itself.
#[cfg(not(panic = "unwind"))]
compile_error!("the Rust PAM module requires panic=unwind");

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_user(pamh: *mut c_void, user: *mut *const c_char, prompt: *const c_char) -> c_int;
    fn pam_get_item(pamh: *const c_void, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_syslog(pamh: *const c_void, priority: c_int, format: *const c_char, ...);
}

unsafe fn unavailable(pamh: *const c_void, reason: &str) -> c_int {
    if let Ok(reason) = CString::new(reason) {
        // Constant format: errors are data, never printf format strings. No
        // finger IDs, credentials, nonces or SDCP secrets are included.
        unsafe {
            pam_syslog(
                pamh,
                libc::LOG_NOTICE,
                c"fingerprint unavailable: %s".as_ptr(),
                reason.as_ptr(),
            )
        };
    }
    PAM_AUTHINFO_UNAVAIL
}

#[repr(C)]
struct Message {
    style: c_int,
    text: *const c_char,
}
#[repr(C)]
struct Response {
    text: *mut c_char,
    code: c_int,
}
#[repr(C)]
struct Conversation {
    callback: Option<
        unsafe extern "C" fn(
            c_int,
            *const *const Message,
            *mut *mut Response,
            *mut c_void,
        ) -> c_int,
    >,
    context: *mut c_void,
}
unsafe fn send_message(pamh: *mut c_void, prompt: &CStr, style: c_int) -> bool {
    let mut item = std::ptr::null();
    // SAFETY: PAM handle and item pointer use the platform's PAM_CONV ABI.
    if unsafe { pam_get_item(pamh, 5, &mut item) } != PAM_SUCCESS || item.is_null() {
        return false;
    }
    let conversation = unsafe { &*item.cast::<Conversation>() };
    let Some(callback) = conversation.callback else {
        return false;
    };
    let message = Message {
        style,
        text: prompt.as_ptr(),
    };
    let pointer = &message as *const Message;
    let mut response = std::ptr::null_mut();
    let result = unsafe { callback(1, &pointer, &mut response, conversation.context) };
    if !response.is_null() {
        unsafe {
            libc::free((*response).text.cast());
            libc::free(response.cast());
        }
    }
    result == PAM_SUCCESS
}

fn pam_result(outcome: Outcome) -> c_int {
    match outcome {
        Outcome::Match => PAM_SUCCESS,
        Outcome::NoMatch => PAM_MAXTRIES,
        Outcome::Rejected => PAM_AUTH_ERR,
        Outcome::Unavailable | Outcome::Timeout | Outcome::Cancelled => PAM_AUTHINFO_UNAVAIL,
    }
}

fn known_remote_rhost(rhost: &[u8]) -> bool {
    // A loopback SSH client still supplies a remote request.
    !rhost.is_empty()
}

unsafe fn remote_rhost(pamh: *const c_void) -> Result<bool, ()> {
    let mut item = std::ptr::null();
    // Linux-PAM's PAM_RHOST item number is 4. PAM owns the returned C string.
    if unsafe { pam_get_item(pamh, 4, &mut item) } != PAM_SUCCESS {
        return Err(());
    }
    Ok(!item.is_null() && known_remote_rhost(unsafe { CStr::from_ptr(item.cast()) }.to_bytes()))
}

unsafe fn service_name(pamh: *const c_void) -> Result<&'static [u8], ()> {
    let mut item = std::ptr::null();
    // PAM_SERVICE is immutable for the lifetime of a valid PAM handle.
    if pamh.is_null()
        || unsafe { pam_get_item(pamh, 1, &mut item) } != PAM_SUCCESS
        || item.is_null()
    {
        return Err(());
    }
    reviewed_service(unsafe { CStr::from_ptr(item.cast()) }.to_bytes()).ok_or(())
}

fn reviewed_service(service: &[u8]) -> Option<&'static [u8]> {
    match service {
        b"sudo" => Some(b"sudo"),
        b"sudo-i" => Some(b"sudo-i"),
        b"omarchy-lock-fingerprint" => Some(b"omarchy-lock-fingerprint"),
        _ => None,
    }
}

fn request_prompt(service: &[u8]) -> Option<&'static CStr> {
    reviewed_service(service)?;
    // Existing Quickshell lock/polkit surfaces keep their stock interaction;
    // terminal PAM receives one informational touch prompt, with no extra Enter.
    Some(c"Place your finger on the power-button sensor.")
}

/// Linux PAM ABI. Native consumer tests use only isolated fixture PAM handles.
///
/// # Safety
/// A non-null `pamh` must be a live Linux-PAM handle. PAM must keep its returned
/// username storage valid throughout this call, as required by `pam_get_user`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let service = unsafe { service_name(pamh) };
    let lock_service = service == Ok(b"omarchy-lock-fingerprint".as_slice());
    let result = std::panic::catch_unwind(|| {
        if pamh.is_null() {
            return PAM_SERVICE_ERR;
        }
        // The daemon classifies the kernel bus caller exactly once. Root PAM
        // consumers supply the reviewed service; Quickshell's native forked
        // lock worker is accepted only by the daemon's exact process proof.
        if unsafe { libc::geteuid() } != 0 && !lock_service {
            return unsafe { unavailable(pamh, "fingerprint PAM consumer is not root") };
        }
        let Ok(service) = service else {
            return unsafe { unavailable(pamh, "PAM service has no reviewed requester binding") };
        };
        if unsafe { remote_rhost(pamh) } != Ok(false) {
            return unsafe { unavailable(pamh, "remote or unclassified PAM_RHOST") };
        }
        let mut user: *const c_char = std::ptr::null();
        // SAFETY: PAM owns the handle and the NUL-terminated result until return.
        if unsafe { pam_get_user(pamh, &mut user, std::ptr::null()) } != PAM_SUCCESS
            || user.is_null()
        {
            return PAM_AUTH_ERR;
        }
        let Ok(username) = (unsafe { CStr::from_ptr(user) }).to_str() else {
            return PAM_AUTH_ERR;
        };
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return PAM_SERVICE_ERR;
        };
        runtime.block_on(async {
            // Includes connect timeout; bus-owner UID must be root on the system bus.
            let Ok(Ok(connection)) =
                tokio::time::timeout(Duration::from_secs(2), system_connection()).await
            else {
                return unsafe {
                    unavailable(pamh, "fixed system bus unavailable or connection timed out")
                };
            };
            let Some(prompt) = request_prompt(service) else {
                return unsafe { unavailable(pamh, "PAM service is not supported") };
            };
            // Each call creates a new signal gate and VerifyStart generation;
            // cleanup stops/releases the previous attempt before the next Claim.
            for _ in 0..MAX_TRIES {
                let outcome = verify_service_on(
                    &connection,
                    username,
                    std::str::from_utf8(service).expect("reviewed ASCII PAM service"),
                    0,
                    FINGER_WAIT,
                    || unsafe { send_message(pamh, prompt, 4) },
                    std::future::pending(),
                )
                .await;
                match outcome {
                    Outcome::NoMatch => {
                        // Match stock PAM_ERROR_MSG, including the last attempt.
                        if !unsafe { send_message(pamh, c"Failed to match fingerprint", 3) } {
                            return unsafe {
                                unavailable(pamh, "fingerprint conversation cancelled")
                            };
                        }
                    }
                    Outcome::Timeout => {
                        unsafe { send_message(pamh, c"Verification timed out", 4) };
                        return unsafe { unavailable(pamh, "fingerprint verification timed out") };
                    }
                    Outcome::Unavailable | Outcome::Cancelled => {
                        return unsafe {
                            unavailable(
                                pamh,
                                &format!("trusted fingerprint verification ended: {outcome:?}"),
                            )
                        };
                    }
                    Outcome::Rejected => {
                        unsafe { send_message(pamh, c"An unknown error occurred", 3) };
                        return pam_result(outcome);
                    }
                    Outcome::Match => return PAM_SUCCESS,
                }
            }
            PAM_MAXTRIES
        })
    });
    result.unwrap_or(PAM_SERVICE_ERR)
}

#[unsafe(no_mangle)]
/// Linux PAM's credential hook; this module creates no host credentials.
///
/// # Safety
/// Called by Linux PAM with its standard module ABI.
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_polkit_is_password_only() {
        assert_eq!(reviewed_service(b"polkit-1"), None);
        assert!(request_prompt(b"polkit-1").is_none());
    }

    #[test]
    fn only_final_match_can_return_success() {
        assert_eq!(pam_result(Outcome::Match), PAM_SUCCESS);
        for outcome in [
            Outcome::NoMatch,
            Outcome::Rejected,
            Outcome::Unavailable,
            Outcome::Timeout,
            Outcome::Cancelled,
        ] {
            assert_ne!(pam_result(outcome), PAM_SUCCESS);
        }
    }
    #[test]
    fn null_pam_handle_fails_without_bus_or_authentication() {
        assert_eq!(
            unsafe { pam_sm_authenticate(std::ptr::null_mut(), 0, 0, std::ptr::null()) },
            PAM_SERVICE_ERR
        );
    }
    #[test]
    fn remote_hosts_exit_before_sensor_prompt() {
        for host in [
            b"ssh-host".as_slice(),
            b"127.0.0.1",
            b"::1",
            b"localhost",
            b"\xff",
        ] {
            assert!(known_remote_rhost(host));
        }
        assert!(!known_remote_rhost(b""));
    }
    #[test]
    fn unbound_pam_services_cannot_arm_even_from_a_local_helper() {
        for service in [
            b"sshd".as_slice(),
            b"login",
            b"egis-offline",
            b"sudo\n",
            b"sudo\0",
            b"",
        ] {
            assert!(reviewed_service(service).is_none());
            assert!(request_prompt(service).is_none());
        }
        for service in [b"sudo".as_slice(), b"sudo-i", b"omarchy-lock-fingerprint"] {
            assert_eq!(reviewed_service(service), Some(service));
        }
    }
    #[test]
    fn stock_touch_prompt_needs_no_new_confirmation() {
        for service in [b"sudo".as_slice(), b"sudo-i", b"omarchy-lock-fingerprint"] {
            assert_eq!(
                request_prompt(service).unwrap().to_str().unwrap(),
                "Place your finger on the power-button sensor."
            );
        }
        assert!(request_prompt(b"unknown").is_none());
    }
}
