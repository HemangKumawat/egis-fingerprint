// SPDX-License-Identifier: LGPL-2.1-or-later
// Offline device oracle: Joshua Grisham's LGPL libfprint !547 egismoc captures.
// Synthetic keys are test-only; this transport never enumerates USB.
use super::fixture::{Fixture, response};
use egis_driver::{
    Cancellation, Error, Result,
    transport::{Control, Transport},
    wire,
};
use egis_offline_core::{
    protocol::{self, EnrollmentId},
    sdcp::{self, TrustPolicy},
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
#[derive(Default)]
pub struct Trace {
    pub opens: AtomicUsize,
    pub resets: AtomicUsize,
    pub queued_replies: Mutex<VecDeque<Vec<u8>>>,
    /// Simulate a sensor that retained its queue despite the first reset.
    pub reset_preserves_queue: AtomicUsize,
    pub controls: AtomicUsize,
    pub closes: AtomicUsize,
    pub frames: Mutex<Vec<Vec<u8>>>,
    pub nonces: Mutex<Vec<[u8; 32]>>,
    pub fault: AtomicUsize,
    pub first_touch_seconds: AtomicUsize,
    pub later_touch_seconds: AtomicUsize,
    pub interrupts: AtomicUsize,
    pub interrupt_timeouts: Mutex<Vec<Duration>>,
    pub interrupt_replies: Mutex<VecDeque<Vec<u8>>>,
    pub matched_slot: AtomicUsize,
}
pub struct Mock {
    fixture: Fixture,
    trace: Arc<Trace>,
    secret: [u8; 32],
    ids: Vec<EnrollmentId>,
    enrolling: bool,
    capturing: bool,
    captures: VecDeque<Vec<u8>>,
    last_mac: Option<[u8; 32]>,
}
fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn recorded_reply(packet: &str) -> Vec<u8> {
    let line = include_str!("../../../../fixtures/recorded-frames.txt")
        .lines()
        .find(|line| line.starts_with(&format!("{packet} ")))
        .unwrap();
    hex(line.split_whitespace().nth(2).unwrap())
}
fn recorded_captures() -> VecDeque<Vec<u8>> {
    let mut command = Vec::new();
    let mut replies = VecDeque::new();
    for line in include_str!("../../../../fixtures/recorded-frames.txt").lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields[0] == "egismoc:392" {
            break;
        }
        if !fields[0].starts_with("egismoc:") {
            continue;
        }
        let frame = hex(fields[2]);
        if fields[1] == "command" {
            command = frame[14..].to_vec();
        } else if command == wire::READ_CAPTURE {
            replies.push_back(frame);
        }
    }
    replies
}
impl Mock {
    pub fn new(ids: Vec<EnrollmentId>) -> (Self, TrustPolicy, Arc<Trace>) {
        Self::with_fixture(Fixture::new(), ids)
    }
    pub fn with_fixture(f: Fixture, ids: Vec<EnrollmentId>) -> (Self, TrustPolicy, Arc<Trace>) {
        let policy = TrustPolicy {
            roots: f.policy.roots.clone(),
            intermediates: f.policy.intermediates.clone(),
            approved_models: f.policy.approved_models.clone(),
            approved_firmware: f.policy.approved_firmware.clone(),
            validation_time: f.policy.validation_time,
        };
        let trace = Arc::new(Trace::default());
        (
            Self {
                fixture: f,
                trace: trace.clone(),
                secret: [0; 32],
                ids,
                enrolling: false,
                capturing: false,
                captures: VecDeque::new(),
                last_mac: None,
            },
            policy,
            trace,
        )
    }
}
impl Transport for Mock {
    async fn open(&mut self, _: Instant, _: &Cancellation) -> Result<()> {
        self.trace.opens.fetch_add(1, Ordering::Relaxed);
        self.trace.resets.fetch_add(1, Ordering::Relaxed);
        if self.trace.reset_preserves_queue.load(Ordering::Relaxed) == 0 {
            self.trace.queued_replies.lock().unwrap().clear();
        } else {
            self.trace
                .reset_preserves_queue
                .fetch_sub(1, Ordering::Relaxed);
        }
        Ok(())
    }
    async fn control(&mut self, setup: Control, _: Instant, _: &Cancellation) -> Result<Vec<u8>> {
        self.trace.controls.fetch_add(1, Ordering::Relaxed);
        Ok(vec![0; setup.length as usize])
    }
    async fn exchange(
        &mut self,
        frame: &[u8],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<Vec<u8>> {
        self.trace.frames.lock().unwrap().push(frame.to_vec());
        // A real queued-IN response survives closing the old host URB. Each
        // command appends its response behind that queue, producing off-by-one.
        let reply = self.reply(frame, deadline, cancel).await?;
        let mut queued = self.trace.queued_replies.lock().unwrap();
        queued.push_back(reply);
        Ok(queued.pop_front().unwrap())
    }
    async fn interrupt(&mut self, deadline: Instant, cancel: &Cancellation) -> Result<Vec<u8>> {
        self.trace.interrupts.fetch_add(1, Ordering::Relaxed);
        self.trace
            .interrupt_timeouts
            .lock()
            .unwrap()
            .push(deadline.saturating_duration_since(Instant::now()));
        if self.trace.fault.load(Ordering::Relaxed) == 9 {
            cancel.cancelled().await;
            return Err(Error::Cancelled);
        }
        let delay = if self.capturing {
            self.trace.later_touch_seconds.load(Ordering::Relaxed)
        } else {
            self.trace.first_touch_seconds.load(Ordering::Relaxed)
        };
        tokio::time::sleep(Duration::from_secs(delay as u64)).await;
        if let Some(reply) = self.trace.interrupt_replies.lock().unwrap().pop_front() {
            return Ok(reply);
        }
        if self.trace.fault.load(Ordering::Relaxed) == 22 {
            return Ok(vec![0x17, 0x01, 0x20]);
        }
        let packet = if self.capturing {
            "egismoc:92"
        } else {
            "egismoc:70"
        };
        let line = include_str!("../fixtures/recorded-interrupts.txt")
            .lines()
            .find(|line| line.starts_with(packet))
            .unwrap();
        Ok(hex(line.split_whitespace().nth(1).unwrap()))
    }
    fn close(&mut self) {
        self.trace.closes.fetch_add(1, Ordering::Relaxed);
    }
}

impl Mock {
    async fn reply(&mut self, frame: &[u8], _: Instant, _: &Cancellation) -> Result<Vec<u8>> {
        assert_eq!(protocol::command(&frame[14..]).unwrap(), frame);
        let body = &frame[14..];
        let fault = self.trace.fault.load(Ordering::Relaxed);
        if fault == 11 {
            self.trace.fault.store(0, Ordering::Relaxed);
            panic!("injected transport panic; no real device");
        }
        if body == wire::FIRMWARE {
            return Ok(recorded_reply("egismoc:28"));
        }
        if body.starts_with(&[0x50, 0x57]) {
            let (mut reply, secret) = self.fixture.connect(body);
            self.secret = secret;
            if fault == 7 {
                let mut body = protocol::response(&reply)?.body.to_vec();
                let last = body.len() - 1;
                body[last] ^= 1;
                reply = response(&body, 0x9000);
            }
            return Ok(reply);
        }
        if body == wire::LIST {
            if fault == 1 {
                return Ok(response(&[1; 33], 0x9000));
            }
            if fault == 2 {
                return Ok(response(&[1; 32], 0x65fe));
            }
            if fault == 8 {
                return Ok(response(&self.ids.concat(), 0x6500));
            }
            return Ok(response(
                &self.ids.concat(),
                if self.ids.is_empty() { 0x65fe } else { 0x9000 },
            ));
        }
        if body == wire::RESET {
            self.capturing = false;
            if self.enrolling && fault == 15 {
                return Ok(response(&[0x01], 0x9000));
            }
            if self.enrolling && fault == 16 {
                self.ids.pop();
            }
            if self.enrolling && fault == 20 {
                self.ids.reverse();
            }
            return Ok(response(&[], if fault == 13 { 0x6493 } else { 0x9000 }));
        }
        if body == wire::IDENTIFY || body == wire::ENROLL {
            self.enrolling = body == wire::ENROLL;
            return Ok(response(&[], if fault == 13 { 0x6493 } else { 0x9100 }));
        }
        if body == wire::CAPTURE {
            self.capturing = true;
            return Ok(response(&[], if fault == 13 { 0x6493 } else { 0x9100 }));
        }
        if body == wire::SENSOR_CHECK {
            if fault == 13 || fault == 14 {
                // Exact complete response in usbmon-enroll-r4.txt at 53700681.
                return Ok(hex("534947450000000100db000000026493"));
            }
            return Ok(response(&[], 0x9000));
        }
        if body.starts_with(&[0x50, 0x17, 3]) {
            let nonce: [u8; 32] = body[7..39].try_into().unwrap();
            self.trace.nonces.lock().unwrap().push(nonce);
            if (self.enrolling && !matches!(fault, 17..=19)) || matches!(fault, 6 | 22) {
                return Ok(response(&[], 0x9004));
            }
            let ids = body[39..body.len() - 2].as_chunks::<32>().0;
            if fault == 21 && ids != self.ids.as_slice() {
                return Ok(response(&[], 0x9004));
            }
            let id = if fault == 5 || fault == 19 {
                [0xbb; 32]
            } else if fault == 17 || fault == 18 {
                *ids.get(1).ok_or(Error::NoEnrollment)?
            } else {
                *ids.get(self.trace.matched_slot.load(Ordering::Relaxed))
                    .ok_or(Error::NoEnrollment)?
            };
            let effective_nonce = if fault == 10 { [0; 32] } else { nonce };
            let mut mac = sdcp::hmac(&self.secret, &[b"identify\0", &effective_nonce, &id])?;
            if fault == 3 || fault == 18 {
                mac[0] ^= 1;
            }
            if fault == 4 {
                mac = self.last_mac.unwrap();
            } else {
                self.last_mac = Some(mac);
            }
            return Ok(response(&[&mac[..], &id].concat(), 0x9000));
        }
        if body == wire::ENROLL_START {
            self.captures = recorded_captures();
            return Ok(recorded_reply("egismoc:82"));
        }
        if body == wire::POST_CAPTURE {
            return Ok(response(
                &[0xf4, 0x12],
                if fault == 13 { 0x6493 } else { 0x9000 },
            ));
        }
        if body == wire::READ_CAPTURE {
            let reply = self
                .captures
                .pop_front()
                .ok_or(Error::Protocol("capture replay exhausted"))?;
            let parsed = protocol::response(&reply)?;
            if fault == 13 {
                return Ok(if parsed.status == 0x9000 {
                    response(&[0xff, 0xee], 0x9000)
                } else {
                    response(&[], 0x6abc)
                });
            }
            return Ok(reply);
        }
        if body == wire::COMMIT_START {
            if fault == 13 {
                return Ok(response(&[0x12], 0x9000));
            }
            return Ok(recorded_reply("egismoc:392"));
        }
        if body.starts_with(&[0x50, 0x16, 3]) {
            self.ids.push(body[7..].try_into().unwrap());
            if fault == 23 {
                return Ok(response(&[], 0x9004));
            }
            return Ok(response(&[0x12], 0x9000));
        }
        if body.starts_with(&[0x50, 0x18, 4]) {
            let id: EnrollmentId = body[7..].try_into().unwrap();
            self.ids.retain(|i| *i != id);
            if fault == 12 {
                return Ok(recorded_reply("egismoc:28"));
            }
            return Ok(response(&[], 0x9000));
        }
        Err(Error::Protocol("unexpected mock command"))
    }
}
