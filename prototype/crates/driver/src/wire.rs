// SPDX-License-Identifier: LGPL-2.1-or-later
// Protocol and phase ordering derived from Joshua Grisham's libfprint !547
// egismoc driver, Copyright (C) 2023-2025 Joshua Grisham.
// Copyright (C) 2026 Hemang Kumawat. LGPL 2.1 or later; WITHOUT ANY WARRANTY.
use crate::{Error, Result};
use egis_offline_core::protocol::{self, ConnectResponse, EnrollmentId, MAX_SLOTS};

pub const FIRMWARE: &[u8] = &[0x50, 0x7f, 0, 0, 0, 0, 0x0c];
pub const LIST: &[u8] = &[0x50, 0x19, 4, 0, 0, 1, 0x40];
pub const RESET: &[u8] = &[0x50, 0x1a, 0, 0];
pub const SENSOR_CHECK: &[u8] = &[0x50, 0x17, 2, 0];
pub const IDENTIFY: &[u8] = &[0x50, 0x17, 1, 1];
pub const ENROLL: &[u8] = &[0x50, 0x17, 1, 0];
pub const ENROLL_START: &[u8] = &[0x50, 0x16, 1, 0, 0, 0, 0x20];
pub const CAPTURE: &[u8] = &[0x50, 0x16, 2, 1];
pub const POST_CAPTURE: &[u8] = &[0x50, 0x7a, 0, 0, 0, 0, 0x80];
pub const READ_CAPTURE: &[u8] = &[0x50, 0x16, 2, 2, 0, 0, 2];
pub const COMMIT_START: &[u8] = &[0x50, 0x16, 5, 0, 0, 0, 0x20];

/// Match Joshua's egismoc_finger_on_sensor_cb, including the intentionally
/// short (63/64-byte) interrupt. These events are not ordinary bulk responses.
pub fn finger_present(frame: &[u8]) -> bool {
    frame.len() >= 8 && frame.starts_with(b"SIGE") && frame.ends_with(&[0x90, 0, 0x90, 0])
}

pub fn connect(random: &[u8; 32], key: &[u8; 65]) -> Vec<u8> {
    [
        &[0x50, 0x57, 1, 0, 0, 0, 0x62, 0x20][..],
        random,
        key,
        &[0, 0],
    ]
    .concat()
}
pub fn check(ids: &[EnrollmentId], nonce: &[u8; 32]) -> Result<Vec<u8>> {
    if ids.len() > MAX_SLOTS {
        return Err(Error::Full);
    }
    let length = ((ids.len() + 1) * 32) as u16;
    let mut body = vec![0x50, 0x17, 3, 0, 0];
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(nonce);
    for id in ids {
        body.extend_from_slice(id);
    }
    body.extend_from_slice(&[0, 0x40]);
    Ok(body)
}
pub fn commit(id: &EnrollmentId) -> Vec<u8> {
    [&[0x50, 0x16, 3, 0, 0, 0, 0x20][..], id].concat()
}
pub fn delete(id: &EnrollmentId) -> Vec<u8> {
    [&[0x50, 0x18, 4, 0, 0, 0, 0x20][..], id].concat()
}
/// Egis frames have no echoed command ID. Enforce the recorded response shape
/// before a queued response from another command can advance the actor. A
/// cryptographic or explicit status failure remains an error, never a resync.
pub fn reply_shape(command: &[u8], frame: &[u8]) -> Result<()> {
    use egis_offline_core::Error as Core;
    let response = protocol::response(frame).map_err(|error| match error {
        Core::Truncated | Core::Prefix | Core::Length => Error::ReplyShape("frame"),
        other => Error::Core(other),
    })?;
    let body = response.body;
    let fits = if command == FIRMWARE {
        response.status != 0x9000
            || (!body.is_empty() && body.len() <= 64 && body.iter().all(|b| b.is_ascii_graphic()))
    } else if command.starts_with(&[0x50, 0x57]) {
        ConnectResponse::parse(frame).map_err(|error| match error {
            Core::Truncated | Core::Prefix | Core::Length => Error::ReplyShape("connect"),
            other => Error::Core(other),
        })?;
        true
    } else if command == LIST {
        (response.status != 0x9000 && response.status != 0x65fe)
            || (body.len() <= MAX_SLOTS * 32 && body.len().is_multiple_of(32))
    } else if command.starts_with(&[0x50, 0x17, 3]) {
        match response.status {
            0x9000 => body.len() == 64,
            0x9004 => body.is_empty(),
            _ => true,
        }
    } else if command == ENROLL_START {
        response.status != 0x9000 || body.len() == 32
    } else if [
        RESET,
        SENSOR_CHECK,
        IDENTIFY,
        ENROLL,
        CAPTURE,
        POST_CAPTURE,
        READ_CAPTURE,
        COMMIT_START,
    ]
    .contains(&command)
        || command.starts_with(&[0x50, 0x16, 3])
    {
        // Joshua's task-next-state callbacks intentionally ignore these
        // nonsecurity replies. The frame remains bounded and well formed;
        // SDCP enrollment nonce, identity/MAC and inventory checks are separate.
        true
    } else {
        // All other commands used by this driver return an empty ack. Mutating
        // commands fail closed on mismatch: only connect/inspect retry startup.
        body.is_empty()
    };
    if fits {
        Ok(())
    } else {
        Err(Error::ReplyShape("command response"))
    }
}
/// 0x65fe with an exactly empty body is the recorded 0582 empty-chip reply.
/// It cannot turn a malformed/error inventory into a successful empty list.
pub fn inventory(frame: &[u8]) -> Result<Vec<EnrollmentId>> {
    let reply = protocol::response(frame)?;
    let ids = if reply.status == 0x65fe && reply.body.is_empty() {
        Vec::new()
    } else {
        protocol::list(frame)?
    };
    for (index, id) in ids.iter().enumerate() {
        if ids[..index].contains(id) {
            return Err(Error::Protocol("duplicate inventory ID"));
        }
    }
    Ok(ids)
}
pub fn ack(frame: &[u8], statuses: &[u16]) -> Result<()> {
    let response = protocol::response(frame)?;
    if !statuses.contains(&response.status) {
        return Err(Error::Core(egis_offline_core::Error::Status(
            response.status,
        )));
    }
    if !response.body.is_empty() {
        return Err(Error::Protocol("unexpected acknowledgement body"));
    }
    Ok(())
}
