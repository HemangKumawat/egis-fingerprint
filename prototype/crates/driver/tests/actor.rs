// SPDX-License-Identifier: LGPL-2.1-or-later
// Recorded USB fixture oracle: Joshua Grisham's LGPL libfprint !547 egismoc.
// Purely synthetic device and certificates; never enumerates or opens USB.
#[path = "support/fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "support/mock.rs"]
mod mock;
use egis_driver::{Cancellation, Driver, EnrollProgress, Error, State, VerifyOutcome, wire};
use egis_offline_core::{
    protocol::{self, EnrollmentId},
    sdcp::{AuthorizedEnrollment, NonceMode, TrustPolicy},
    trust::ValidationOptions,
};
use fixture::response;
use mock::{Mock, Trace};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
fn authorized(driver: &Driver<Mock>, id: EnrollmentId) -> AuthorizedEnrollment {
    let d = driver.identity().unwrap();
    AuthorizedEnrollment {
        id,
        device_key: d.device_key,
        firmware_hash: d.firmware_hash,
    }
}
async fn connected(ids: Vec<EnrollmentId>) -> (Driver<Mock>, TrustPolicy, Arc<Trace>) {
    let (mock, policy, trace) = Mock::new(ids);
    let mut driver = Driver::new(mock);
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    (driver, policy, trace)
}
#[tokio::test(flavor = "current_thread")]
async fn full_crypto_actor_two_attempts_remain_warm_and_use_fresh_nonces() {
    let id = [0; 32];
    let (mut driver, _, trace) = connected(vec![id]).await;
    let records = [authorized(&driver, id)];
    for _ in 0..2 {
        assert_eq!(
            driver
                .verify(&records, NonceMode::Fresh, &Cancellation::new())
                .await
                .unwrap(),
            VerifyOutcome::Match(id)
        );
    }
    assert_eq!(driver.state(), State::Ready);
    assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
    assert_eq!(trace.controls.load(Ordering::Relaxed), 5);
    let nonces = trace.nonces.lock().unwrap();
    assert_eq!(nonces.len(), 2);
    assert_ne!(nonces[0], [0; 32]);
    assert_ne!(nonces[0], nonces[1]);
}

#[tokio::test(flavor = "current_thread")]
async fn check_uses_complete_chip_order_but_foreign_matches_cannot_authorize() {
    let inventory = vec![[0xfa; 32], [7; 32], [9; 32], [0xfb; 32]];
    let (mut driver, _, trace) = connected(inventory.clone()).await;
    let records = [
        authorized(&driver, inventory[2]),
        authorized(&driver, inventory[1]),
    ];
    // Reproduce the device behavior suspected on 0582: omitted/reordered
    // inventory entries produce 9004. This oracle independently owns LIST.
    trace.fault.store(21, Ordering::Relaxed);
    trace.matched_slot.store(2, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(&records, NonceMode::Fresh, &Cancellation::new())
            .await
            .unwrap(),
        VerifyOutcome::Match(inventory[2])
    );
    {
        let frames = trace.frames.lock().unwrap();
        let check = frames
            .iter()
            .find(|frame| frame[14..].starts_with(&[0x50, 0x17, 3]))
            .unwrap();
        assert_eq!(&check[53..check.len() - 2], inventory.concat());
        assert_eq!(&check[19..21], &[0, 160]);
    }
    trace.matched_slot.store(0, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(&records, NonceMode::Fresh, &Cancellation::new())
            .await,
        Err(Error::Core(egis_offline_core::Error::TrustPolicy))
    );
}

fn recorded_interrupts() -> Vec<Vec<u8>> {
    include_str!("fixtures/recorded-interrupts.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            line.split_whitespace()
                .nth(1)
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        })
        .collect()
}

#[test]
fn stock_touch_filter_accepts_all_36_recorded_interrupts_and_rejects_noncontacts() {
    let events = recorded_interrupts();
    assert_eq!(events.len(), 36);
    for event in events {
        assert_eq!(event.len(), 63);
        assert!(wire::finger_present(&event));
        for index in [0, event.len() - 1, event.len() - 3] {
            let mut changed = event.clone();
            changed[index] ^= 1;
            assert!(!wire::finger_present(&changed));
        }
    }
    for short in [
        vec![],
        vec![0x17, 1, 0x20],
        b"SIGE".to_vec(),
        vec![0x90, 0, 0x90, 0],
    ] {
        assert!(!wire::finger_present(&short));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn noncontact_events_never_consume_a_second_identify_attempt() {
    let id = [7; 32];
    let (mut driver, _, trace) = connected(vec![id]).await;
    let record = authorized(&driver, id);
    trace.fault.store(6, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(
                std::slice::from_ref(&record),
                NonceMode::Fresh,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::NoMatch
    );
    // After a previous press, short/other events cannot advance CHECK. Only
    // the later genuine stock contact event permits the next attempt.
    trace.fault.store(22, Ordering::Relaxed);
    trace.first_touch_seconds.store(1, Ordering::Relaxed);
    trace
        .interrupt_replies
        .lock()
        .unwrap()
        .extend([vec![0x17, 1, 0x20], response(&[], 0x9004)]);
    let later = trace.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(4500)).await;
        assert_eq!(
            later.nonces.lock().unwrap().len(),
            1,
            "noncontact events must not consume a retry"
        );
        later
            .interrupt_replies
            .lock()
            .unwrap()
            .push_back(recorded_interrupts().remove(0));
        later.fault.store(6, Ordering::Relaxed);
    });
    let began = tokio::time::Instant::now();
    assert_eq!(
        driver
            .verify(&[record], NonceMode::Fresh, &Cancellation::new())
            .await
            .unwrap(),
        VerifyOutcome::NoMatch
    );
    task.await.unwrap();
    assert_eq!(began.elapsed(), Duration::from_secs(5));
    assert_eq!(trace.nonces.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn chip_rejected_commit_never_returns_an_enrollment() {
    let (mut driver, _, trace) = connected(vec![]).await;
    trace.fault.store(23, Ordering::Relaxed);
    assert!(matches!(
        driver
            .enroll(NonceMode::Fresh, &Cancellation::new(), |_| {})
            .await,
        Err(Error::Core(egis_offline_core::Error::Status(0x9004)))
    ));
    assert_eq!(driver.state(), State::Cold);
}
#[tokio::test(flavor = "current_thread")]
async fn selftest_arms_and_disarms_without_touch_capture_commit_or_inventory_change() {
    let ids = vec![[0; 32], [0xfa; 32]];
    let (mut driver, _, trace) = connected(ids.clone()).await;
    let start = trace.frames.lock().unwrap().len();
    assert_eq!(driver.selftest(&Cancellation::new()).await.unwrap(), ids);
    assert_eq!(driver.state(), State::Ready);
    assert_eq!(trace.interrupts.load(Ordering::Relaxed), 0);
    {
        let frames = trace.frames.lock().unwrap();
        assert_eq!(
            frames[start..]
                .iter()
                .map(|frame| &frame[14..])
                .collect::<Vec<_>>(),
            vec![
                wire::LIST,
                wire::RESET,
                wire::ENROLL,
                wire::RESET,
                wire::LIST
            ]
        );
    }
    assert_eq!(driver.inventory(&Cancellation::new()).await.unwrap(), ids);
}

#[tokio::test(flavor = "current_thread")]
async fn selftest_accepts_reordered_complete_inventory_without_changing_ids() {
    let (mut driver, _, trace) = connected(vec![[0; 32], [0xfa; 32]]).await;
    trace.fault.store(20, Ordering::Relaxed);
    assert_eq!(
        driver.selftest(&Cancellation::new()).await.unwrap(),
        vec![[0xfa; 32], [0; 32]]
    );
    assert_eq!(driver.state(), State::Ready);
    assert_eq!(trace.interrupts.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn selftest_requires_clean_reset_and_unchanged_complete_inventory() {
    for fault in [13, 15, 16] {
        let (mut driver, _, trace) = connected(vec![[0xfa; 32]]).await;
        trace.fault.store(fault, Ordering::Relaxed);
        let error = driver.selftest(&Cancellation::new()).await.unwrap_err();
        match fault {
            13 => assert_eq!(error, Error::Core(egis_offline_core::Error::Status(0x6493))),
            15 => assert_eq!(error, Error::Protocol("unexpected acknowledgement body")),
            16 => assert_eq!(error, Error::Protocol("selftest inventory changed")),
            _ => unreachable!(),
        }
        assert_eq!(driver.state(), State::Cold);
        assert_eq!(trace.interrupts.load(Ordering::Relaxed), 0);
        assert!(!trace.frames.lock().unwrap().iter().any(|frame| {
            frame[14..] == *wire::CAPTURE || frame[14..].starts_with(&[0x50, 0x16])
        }));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn duplicate_reports_authenticated_binary_id_and_one_based_complete_inventory_slot() {
    let id = [0; 32];
    let (mut driver, _, trace) = connected(vec![[0xfa; 32], id, [0xfc; 32]]).await;
    trace.fault.store(17, Ordering::Relaxed);
    let mut progress = Vec::new();
    // Diagnostics remain fresh even if verify has explicit firmware fallback.
    assert!(matches!(
        driver.enroll(NonceMode::ZeroFirmwareRequired, &Cancellation::new(), |p| progress.push(p)).await,
        Err(Error::Duplicate { id: actual, slot: 2 }) if actual == id
    ));
    assert_eq!(progress, vec![EnrollProgress::Duplicate { id, slot: 2 }]);
    assert_eq!(driver.state(), State::Cold);
    assert_ne!(trace.nonces.lock().unwrap()[0], [0; 32]);
    let frames = trace.frames.lock().unwrap();
    assert!(
        !frames
            .iter()
            .any(|frame| frame[14..].starts_with(&[0x50, 0x16]))
    );
    assert_eq!(frames.last().unwrap()[14..], *wire::RESET);
}

#[tokio::test(flavor = "current_thread")]
async fn duplicate_tampered_mac_and_authenticated_id_missing_from_inventory_fail_closed() {
    for fault in [18, 19] {
        let (mut driver, _, trace) = connected(vec![[0xfa; 32], [0; 32]]).await;
        trace.fault.store(fault, Ordering::Relaxed);
        let mut progress = Vec::new();
        let error = driver
            .enroll(NonceMode::Fresh, &Cancellation::new(), |p| progress.push(p))
            .await
            .err()
            .unwrap();
        assert_eq!(
            error,
            if fault == 18 {
                Error::Core(egis_offline_core::Error::Mac)
            } else {
                Error::Protocol("duplicate ID absent from inventory")
            }
        );
        assert!(progress.is_empty());
        assert_eq!(driver.state(), State::Cold);
        assert!(
            !trace
                .frames
                .lock()
                .unwrap()
                .iter()
                .any(|frame| frame[14..].starts_with(&[0x50, 0x16]))
        );
    }
}
#[tokio::test(flavor = "current_thread")]
async fn enrollment_commits_authenticated_id_then_deletes_only_selected_slot() {
    let foreign = [0xfa; 32];
    let (mut driver, _, trace) = connected(vec![foreign]).await;
    let mut progress = Vec::new();
    let record = driver
        .enroll(NonceMode::Fresh, &Cancellation::new(), |p| progress.push(p))
        .await
        .unwrap();
    assert_eq!(
        progress
            .iter()
            .copied()
            .filter(|p| matches!(p, EnrollProgress::Stage(..)))
            .collect::<Vec<_>>(),
        (1..=10)
            .map(|s| EnrollProgress::Stage(s, 10))
            .collect::<Vec<_>>()
    );
    assert!(progress.contains(&EnrollProgress::CenterFinger));
    assert!(progress.contains(&EnrollProgress::WholeFinger));
    assert!(progress.contains(&EnrollProgress::SensorStatus(0x6493)));
    assert_eq!(
        driver.inventory(&Cancellation::new()).await.unwrap(),
        vec![foreign, record.id]
    );
    trace.matched_slot.store(1, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(
                std::slice::from_ref(&record),
                NonceMode::Fresh,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::Match(record.id)
    );
    driver
        .delete(&record.id, &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        driver.inventory(&Cancellation::new()).await.unwrap(),
        vec![foreign]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn recorded_6493_sensor_check_continues_to_duplicate_and_authenticated_identify_checks() {
    // Complete 16-byte SENSOR_CHECK frame from usbmon-enroll-r4.txt, with the
    // preceding RESET/ENROLL/interrupt sequence reproduced by the actor mock.
    let (mut driver, _, trace) = connected(vec![[0xfa; 32]]).await;
    trace.fault.store(14, Ordering::Relaxed);
    let mut progress = Vec::new();
    let record = driver
        .enroll(NonceMode::Fresh, &Cancellation::new(), |p| progress.push(p))
        .await
        .unwrap();
    assert!(progress.contains(&EnrollProgress::WholeFinger));
    assert!(progress.contains(&EnrollProgress::SensorStatus(0x6493)));
    trace.matched_slot.store(1, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(
                std::slice::from_ref(&record),
                NonceMode::Fresh,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::Match(record.id)
    );
    let frames = trace.frames.lock().unwrap();
    let mut checks = 0;
    for pair in frames.windows(2) {
        if pair[0][14..] == *wire::SENSOR_CHECK {
            assert!(
                pair[1][14..].starts_with(&[0x50, 0x17, 3]),
                "6493 must advance to CHECK"
            );
            checks += 1;
        }
    }
    assert_eq!(checks, 2);
    assert!(
        trace
            .nonces
            .lock()
            .unwrap()
            .iter()
            .all(|nonce| *nonce != [0; 32])
    );
}

#[tokio::test(flavor = "current_thread")]
async fn nonsecurity_reply_tolerances_keep_sdcp_and_inventory_binding() {
    let (mut driver, _, trace) = connected(vec![[0xfa; 32]]).await;
    // Unusual RESET/arming/check/capture statuses and bodies, valid short
    // interrupts, successful captures with arbitrary stage bytes, and an
    // unknown capture quality. None of these authorizes an SDCP identity.
    trace.fault.store(13, Ordering::Relaxed);
    let mut progress = Vec::new();
    let record = driver
        .enroll(NonceMode::Fresh, &Cancellation::new(), |p| progress.push(p))
        .await
        .unwrap();
    assert!(progress.contains(&EnrollProgress::Retry));
    assert_eq!(
        progress
            .iter()
            .filter(|p| matches!(p, EnrollProgress::Stage(..)))
            .count(),
        10
    );
    trace.matched_slot.store(1, Ordering::Relaxed);
    assert_eq!(
        driver
            .verify(
                std::slice::from_ref(&record),
                NonceMode::Fresh,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::Match(record.id)
    );
    assert_eq!(
        driver.inventory(&Cancellation::new()).await.unwrap(),
        vec![[0xfa; 32], record.id]
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn verification_waits_full_stock_interrupt_timeout_and_remains_cancellable() {
    let id = [7; 32];
    let (mut driver, _, trace) = connected(vec![id]).await;
    let record = authorized(&driver, id);
    // A late touch exceeds all former 10/15/20s caps; PAM owns its separate 30s budget.
    trace.first_touch_seconds.store(55, Ordering::Relaxed);
    let began = tokio::time::Instant::now();
    assert_eq!(
        driver
            .verify(&[record], NonceMode::Fresh, &Cancellation::new())
            .await
            .unwrap(),
        VerifyOutcome::Match(id)
    );
    assert_eq!(began.elapsed(), Duration::from_secs(55));
    assert_eq!(
        trace.interrupt_timeouts.lock().unwrap()[0],
        Duration::from_secs(60)
    );

    let (mut driver, _, trace) = connected(vec![id]).await;
    let record = authorized(&driver, id);
    trace.first_touch_seconds.store(61, Ordering::Relaxed);
    let began = tokio::time::Instant::now();
    assert_eq!(
        driver
            .verify(&[record], NonceMode::Fresh, &Cancellation::new())
            .await,
        Err(Error::TimedOut)
    );
    assert_eq!(began.elapsed(), Duration::from_secs(60));
    assert_eq!(driver.state(), State::Cold);

    let (mut driver, _, trace) = connected(vec![id]).await;
    let record = authorized(&driver, id);
    trace.first_touch_seconds.store(55, Ordering::Relaxed);
    let cancel = Cancellation::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        trigger.cancel();
    });
    let began = tokio::time::Instant::now();
    assert_eq!(
        driver.verify(&[record], NonceMode::Fresh, &cancel).await,
        Err(Error::Cancelled)
    );
    assert_eq!(began.elapsed(), Duration::from_secs(30));
    assert_eq!(driver.state(), State::Cold);
    assert!(
        trace.nonces.lock().unwrap().is_empty(),
        "cancelled finger wait must not issue a challenge"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn enrollment_waits_60_then_30_seconds_and_cools_instead_of_aborting_after_slow_touch() {
    let (mut driver, _, trace) = connected(vec![]).await;
    trace.first_touch_seconds.store(45, Ordering::Relaxed);
    // The stock trace contains 17 captures including seven quality retries.
    // Ten seconds each keeps active + cooling time below the retained 900s.
    trace.later_touch_seconds.store(10, Ordering::Relaxed);
    let began = tokio::time::Instant::now();
    driver
        .enroll(NonceMode::Fresh, &Cancellation::new(), |_| {})
        .await
        .unwrap();
    let waits = trace.interrupt_timeouts.lock().unwrap();
    assert!(waits[0] >= Duration::from_secs(59));
    assert!(
        waits[1..]
            .iter()
            .all(|wait| *wait >= Duration::from_secs(29))
    );
    let active = 45 + 10 * (waits.len() - 1) as u64;
    assert!(
        began.elapsed() >= Duration::from_secs(active + 60),
        "thermal debt must cause actual cooling, not disappear"
    );
    assert!(began.elapsed() < Duration::from_secs(900));
    assert_eq!(driver.state(), State::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn generous_enrollment_timeout_and_cooling_remain_cancellable_and_disarm_once() {
    let (mut driver, _, trace) = connected(vec![]).await;
    trace.first_touch_seconds.store(61, Ordering::Relaxed);
    assert!(matches!(
        driver
            .enroll(NonceMode::Fresh, &Cancellation::new(), |_| {})
            .await,
        Err(Error::TimedOut)
    ));
    assert_eq!(driver.state(), State::Cold);
    assert!(
        !trace
            .frames
            .lock()
            .unwrap()
            .iter()
            .any(|f| f[14..].starts_with(&[0x50, 0x16, 3]))
    );

    let (mut driver, _, trace) = connected(vec![]).await;
    trace.first_touch_seconds.store(45, Ordering::Relaxed);
    let cancel = Cancellation::new();
    let trigger = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(46)).await;
        trigger.cancel();
    });
    assert!(matches!(
        driver.enroll(NonceMode::Fresh, &cancel, |_| {}).await,
        Err(Error::Cancelled)
    ));
    task.await.unwrap();
    assert_eq!(driver.state(), State::Cold);
    assert!(
        !trace
            .frames
            .lock()
            .unwrap()
            .iter()
            .any(|f| f[14..] == *wire::CAPTURE)
    );
}
#[tokio::test(flavor = "current_thread")]
async fn bad_partial_and_error_inventory_fail_before_any_delete_or_capture() {
    for fault in [1, 2, 8] {
        let (mut driver, _, trace) = connected(vec![[9; 32]]).await;
        trace.fault.store(fault, Ordering::Relaxed);
        assert!(driver.delete(&[9; 32], &Cancellation::new()).await.is_err());
        assert_eq!(driver.state(), State::Cold);
        assert!(
            !trace
                .frames
                .lock()
                .unwrap()
                .iter()
                .any(|f| f[14..].starts_with(&[0x50, 0x18]))
        );
    }
}
#[tokio::test(flavor = "current_thread")]
async fn corrupt_mac_replayed_mac_and_foreign_authenticated_id_never_match() {
    for fault in [3, 4, 5] {
        let id = [9; 32];
        let (mut driver, _, trace) = connected(vec![id]).await;
        let record = authorized(&driver, id);
        if fault == 4 {
            driver
                .verify(
                    std::slice::from_ref(&record),
                    NonceMode::Fresh,
                    &Cancellation::new(),
                )
                .await
                .unwrap();
        }
        trace.fault.store(fault, Ordering::Relaxed);
        assert!(
            driver
                .verify(&[record], NonceMode::Fresh, &Cancellation::new())
                .await
                .is_err()
        );
        assert_eq!(driver.state(), State::Cold);
    }
}
#[tokio::test(flavor = "current_thread")]
async fn no_match_retains_session_and_ten_slots_prevent_eleven() {
    let ids = (0..10).map(|n| [n; 32]).collect::<Vec<_>>();
    let (mut driver, _, trace) = connected(ids.clone()).await;
    trace.fault.store(6, Ordering::Relaxed);
    let record = authorized(&driver, ids[0]);
    assert_eq!(
        driver
            .verify(&[record], NonceMode::Fresh, &Cancellation::new())
            .await
            .unwrap(),
        VerifyOutcome::NoMatch
    );
    assert!(matches!(
        driver
            .enroll(NonceMode::Fresh, &Cancellation::new(), |_| {})
            .await,
        Err(Error::Full)
    ));
    assert!(
        !trace
            .frames
            .lock()
            .unwrap()
            .iter()
            .any(|f| f[14..] == *wire::ENROLL)
    );
}
#[tokio::test(flavor = "current_thread")]
async fn suspend_invalidates_then_full_attestation_reopens_with_one_cold_reset() {
    let id = [9; 32];
    let (mut driver, policy, trace) = connected(vec![id]).await;
    driver.suspend();
    assert_eq!(driver.state(), State::Suspended);
    assert!(matches!(
        driver.inventory(&Cancellation::new()).await,
        Err(Error::Suspended)
    ));
    driver.resume();
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    let record = authorized(&driver, id);
    assert_eq!(
        driver
            .verify(&[record], NonceMode::Fresh, &Cancellation::new())
            .await
            .unwrap(),
        VerifyOutcome::Match(id)
    );
    assert_eq!(trace.opens.load(Ordering::Relaxed), 2);
    assert_eq!(trace.resets.load(Ordering::Relaxed), 2);
    assert_eq!(trace.controls.load(Ordering::Relaxed), 10);
    assert!(trace.closes.load(Ordering::Relaxed) >= 1);
}

/// Exact 27-byte firmware reply observed in the attended 0582 usbmon capture
/// (evidence/2026-10-14-hardware/usbmon-attest-2-dev002.txt), never live USB.
fn live_firmware_reply() -> Vec<u8> {
    b"SIGE\0\0\0\x01\x37\xd8\0\0\0\x0d9050.1.1.84\x90\0".to_vec()
}

#[tokio::test(flavor = "current_thread")]
async fn cold_open_reset_clears_one_or_two_stale_recorded_firmware_replies() {
    let frame = live_firmware_reply();
    assert_eq!(protocol::response(&frame).unwrap().body, b"9050.1.1.84");
    for count in [1, 2] {
        let (mock, policy, trace) = Mock::new(vec![]);
        trace
            .queued_replies
            .lock()
            .unwrap()
            .extend(vec![frame.clone(); count]);
        let mut driver = Driver::new(mock);
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .unwrap();
        assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
        assert_eq!(trace.resets.load(Ordering::Relaxed), 1);
        assert_eq!(trace.controls.load(Ordering::Relaxed), 5);
        assert!(trace.queued_replies.lock().unwrap().is_empty());
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            trace.resets.load(Ordering::Relaxed),
            1,
            "warm reuse does not reset"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn initial_reply_shape_mismatch_gets_one_reset_retry_with_fresh_connect_key() {
    for diagnostic in [false, true] {
        for count in [1, 2] {
            let (mock, policy, trace) = Mock::new(vec![]);
            trace.reset_preserves_queue.store(1, Ordering::Relaxed);
            let queued = if count == 1 {
                vec![response(&[], 0x9000)]
            } else {
                vec![live_firmware_reply(); 2]
            };
            trace.queued_replies.lock().unwrap().extend(queued);
            let mut driver = Driver::new(mock);
            if diagnostic {
                driver
                    .inspect_attestation(
                        &policy,
                        &ValidationOptions::default(),
                        &Cancellation::new(),
                    )
                    .await
                    .unwrap();
                assert!(driver.identity().is_err());
            } else {
                driver
                    .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
                    .await
                    .unwrap();
                assert_eq!(driver.state(), State::Ready);
            }
            assert_eq!(trace.opens.load(Ordering::Relaxed), 2);
            assert_eq!(trace.resets.load(Ordering::Relaxed), 2);
            assert_eq!(trace.controls.load(Ordering::Relaxed), 10);
            let frames = trace.frames.lock().unwrap();
            let connects = frames
                .iter()
                .filter(|f| f[14..].starts_with(&[0x50, 0x57]))
                .collect::<Vec<_>>();
            assert_eq!(connects.len(), count);
            if count == 2 {
                assert_ne!(
                    &connects[0][54..119],
                    &connects[1][54..119],
                    "resync must use a new SDCP host key"
                );
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn persistent_initial_mismatch_is_bounded_and_fails_closed() {
    let (mock, policy, trace) = Mock::new(vec![]);
    trace.reset_preserves_queue.store(2, Ordering::Relaxed);
    trace
        .queued_replies
        .lock()
        .unwrap()
        .extend(vec![response(&[], 0x9000); 2]);
    let mut driver = Driver::new(mock);
    assert!(matches!(
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await,
        Err(Error::ReplyShape(_))
    ));
    assert_eq!(trace.opens.load(Ordering::Relaxed), 2);
    assert_eq!(trace.resets.load(Ordering::Relaxed), 2);
    assert_eq!(driver.state(), State::Cold);
    assert!(driver.identity().is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn resume_and_actor_replacement_reset_stale_device_queue() {
    let (mut driver, policy, trace) = connected(vec![[9; 32]]).await;
    driver.suspend();
    trace
        .queued_replies
        .lock()
        .unwrap()
        .extend(vec![live_firmware_reply(); 2]);
    driver.resume();
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(trace.resets.load(Ordering::Relaxed), 2);
    assert!(trace.queued_replies.lock().unwrap().is_empty());
    // A replacement actor starts cold even though the physical device retains
    // an earlier actor's queue. Its first open must reset before initialization.
    let (replacement, policy, trace) = Mock::new(vec![]);
    trace
        .queued_replies
        .lock()
        .unwrap()
        .extend(vec![live_firmware_reply(); 2]);
    let mut replacement = Driver::new(replacement);
    replacement
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(trace.resets.load(Ordering::Relaxed), 1);
    assert!(trace.queued_replies.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn stale_delete_ack_never_replays_the_mutation_or_accepts_success() {
    let id = [9; 32];
    let (mut driver, _, trace) = connected(vec![id]).await;
    trace.fault.store(12, Ordering::Relaxed);
    assert!(matches!(
        driver.delete(&id, &Cancellation::new()).await,
        Err(Error::ReplyShape(_))
    ));
    assert_eq!(driver.state(), State::Cold);
    assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
    assert_eq!(
        trace
            .frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f[14..].starts_with(&[0x50, 0x18, 4]))
            .count(),
        1
    );
}
#[tokio::test(flavor = "current_thread")]
async fn cancellation_during_finger_wait_aborts_settles_once_and_revokes_session() {
    let id = [9; 32];
    let (mut driver, _, trace) = connected(vec![id]).await;
    trace.fault.store(9, Ordering::Relaxed);
    let record = authorized(&driver, id);
    let cancel = Cancellation::new();
    let other = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        other.cancel();
    });
    assert!(matches!(
        driver.verify(&[record], NonceMode::Fresh, &cancel).await,
        Err(Error::Cancelled)
    ));
    task.await.unwrap();
    assert_eq!(driver.state(), State::Cold);
    assert!(trace.closes.load(Ordering::Relaxed) >= 1);
    assert!(trace.nonces.lock().unwrap().is_empty());
}
#[test]
fn recorded_0582_commands_are_byte_identical_and_empty_chip_status_explicit() {
    let mut count = 0;
    for line in include_str!("../../../fixtures/recorded-frames.txt").lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if !fields[0].starts_with("egismoc:") {
            continue;
        }
        let frame = fields[2]
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        if fields[1] == "list" {
            let reply = protocol::response(&frame).unwrap();
            if reply.status == 0x65fe {
                assert!(reply.body.is_empty());
                assert!(wire::inventory(&frame).unwrap().is_empty());
            } else {
                assert_eq!(
                    wire::inventory(&frame).unwrap(),
                    protocol::list(&frame).unwrap()
                );
            }
        }
        if fields[1] != "command" {
            continue;
        }
        let body = &frame[14..];
        let generated = if body.starts_with(&[0x50, 0x17, 3]) {
            wire::check(
                body[39..body.len() - 2].as_chunks::<32>().0,
                &body[7..39].try_into().unwrap(),
            )
            .unwrap()
        } else if body.starts_with(&[0x50, 0x57]) {
            wire::connect(
                &body[8..40].try_into().unwrap(),
                &body[40..105].try_into().unwrap(),
            )
        } else if body.starts_with(&[0x50, 0x16, 3]) {
            wire::commit(&body[7..].try_into().unwrap())
        } else if body.starts_with(&[0x50, 0x18]) && body.len() == 39 {
            wire::delete(&body[7..].try_into().unwrap())
        } else {
            [
                wire::FIRMWARE,
                wire::LIST,
                wire::RESET,
                wire::SENSOR_CHECK,
                wire::IDENTIFY,
                wire::ENROLL,
                wire::ENROLL_START,
                wire::CAPTURE,
                wire::POST_CAPTURE,
                wire::READ_CAPTURE,
                wire::COMMIT_START,
            ]
            .into_iter()
            .find(|constant| constant[..4] == body[..4])
            .expect("recorded command has a Rust constant")
            .to_vec()
        };
        assert_eq!(
            protocol::command(&generated).unwrap(),
            frame,
            "{}",
            fields[0]
        );
        count += 1;
    }
    assert!(count > 100);
    assert!(wire::inventory(&response(&[1; 32], 0x65fe)).is_err());
    assert!(wire::inventory(&response(&[[1; 32]; 2].concat(), 0x9000)).is_err());
}
#[tokio::test(flavor = "current_thread")]
async fn diagnostic_unknown_firmware_returns_signed_public_claim_without_auth_session() {
    let (mock, mut policy, trace) = Mock::new(vec![]);
    policy.approved_firmware.clear();
    let mut driver = Driver::new(mock);
    let info = driver
        .inspect_attestation(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(info.firmware_version, "9050.1.1.81");
    assert_ne!(info.firmware_hash, [0; 32]);
    assert_eq!(driver.state(), State::Cold);
    assert!(driver.identity().is_err());
    assert!(policy.approved_firmware.is_empty());
    assert!(trace.closes.load(Ordering::Relaxed) >= 2);
    assert!(
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .is_err()
    );
}
#[tokio::test(flavor = "current_thread")]
async fn diagnostic_corrupted_mac_or_unapproved_model_fails_closed() {
    for corrupt in [true, false] {
        let (mock, mut policy, trace) = Mock::new(vec![]);
        let mut driver = Driver::new(mock);
        if corrupt {
            trace.fault.store(7, Ordering::Relaxed);
        } else {
            policy.approved_models.clear();
        }
        assert!(
            driver
                .inspect_attestation(&policy, &ValidationOptions::default(), &Cancellation::new())
                .await
                .is_err()
        );
        assert_eq!(driver.state(), State::Cold);
        assert!(driver.identity().is_err());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn warm_session_revalidates_current_model_firmware_time_and_policy() {
    let (mut driver, mut policy, trace) = connected(vec![[9; 32]]).await;
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
    policy.approved_models.clear();
    assert!(
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .is_err()
    );
    assert_eq!(driver.state(), State::Cold);
    let (mut driver, mut policy, _) = connected(vec![[9; 32]]).await;
    policy.validation_time += 2000;
    assert!(
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .is_err()
    );
    assert_eq!(driver.state(), State::Cold);
    let (mut driver, mut policy, _) = connected(vec![[9; 32]]).await;
    policy.approved_firmware.clear();
    assert!(
        driver
            .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
            .await
            .is_err()
    );
    assert_eq!(driver.state(), State::Cold);
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_zero_fallback_rekeys_warm_usb_and_rejects_prior_session_mac() {
    let id = [9; 32];
    let (mut driver, policy, trace) = connected(vec![id]).await;
    let records = [authorized(&driver, id)];
    assert_eq!(
        driver
            .verify(
                &records,
                NonceMode::ZeroFirmwareRequired,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::Match(id)
    );
    let first_secret = *driver.application_secret().unwrap();
    driver.renew_session();
    assert_eq!(driver.state(), State::Cold);
    assert!(driver.identity().is_err());
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_ne!(first_secret, *driver.application_secret().unwrap());
    assert_eq!(trace.opens.load(Ordering::Relaxed), 1);
    assert_eq!(trace.controls.load(Ordering::Relaxed), 5);
    trace.fault.store(4, Ordering::Relaxed);
    assert!(
        driver
            .verify(
                &records,
                NonceMode::ZeroFirmwareRequired,
                &Cancellation::new()
            )
            .await
            .is_err()
    );
    assert_eq!(driver.state(), State::Cold);
    assert_eq!(*trace.nonces.lock().unwrap(), vec![[0; 32]; 2]);
}

#[tokio::test(flavor = "current_thread")]
async fn challenge_ignoring_firmware_fresh_mac_fails_then_explicit_zero_matches() {
    let id = [9; 32];
    let (mut driver, policy, trace) = connected(vec![id]).await;
    trace.fault.store(10, Ordering::Relaxed);
    let records = [authorized(&driver, id)];
    assert!(matches!(
        driver
            .verify(&records, NonceMode::Fresh, &Cancellation::new())
            .await,
        Err(Error::Core(egis_offline_core::Error::Mac))
    ));
    assert_eq!(driver.state(), State::Cold);
    driver
        .connect(&policy, &ValidationOptions::default(), &Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        driver
            .verify(
                &records,
                NonceMode::ZeroFirmwareRequired,
                &Cancellation::new()
            )
            .await
            .unwrap(),
        VerifyOutcome::Match(id)
    );
    let nonces = trace.nonces.lock().unwrap();
    assert_ne!(nonces[0], [0; 32]);
    assert_eq!(nonces[1], [0; 32]);
}
