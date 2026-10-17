// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2023 Joshua Grisham: original Egis protocol reverse engineering.
// Copyright (C) 2026 Hemang Kumawat: Rust implementation and boundary checks.
// GNU Lesser General Public License version 2.1 or later; WITHOUT ANY WARRANTY.
use crate::Error;

pub const MAX_FRAME: usize = 4096;
pub const MAX_SLOTS: usize = 10;
pub type EnrollmentId = [u8; 32];

/// A borrowed response; never interprets enrollment IDs as C strings.
pub struct Response<'a> {
    pub body: &'a [u8],
    pub status: u16,
}

fn checksum(frame: &[u8]) -> u32 {
    frame
        .chunks(2)
        .map(|w| u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>()
        % 65535
}

pub fn response(frame: &[u8]) -> Result<Response<'_>, Error> {
    if frame.len() > MAX_FRAME {
        return Err(Error::Oversize);
    }
    if frame.len() < 16 {
        return Err(Error::Truncated);
    }
    if &frame[..8] != b"SIGE\0\0\0\x01" {
        return Err(Error::Prefix);
    }
    let length = u32::from_be_bytes(frame[10..14].try_into().unwrap()) as usize;
    if length != frame.len() - 14 {
        return Err(Error::Length);
    }
    if checksum(frame) != 0 {
        return Err(Error::Checksum);
    }
    let status = u16::from_be_bytes(frame[frame.len() - 2..].try_into().unwrap());
    Ok(Response {
        body: &frame[14..frame.len() - 2],
        status,
    })
}

pub fn list(frame: &[u8]) -> Result<Vec<EnrollmentId>, Error> {
    let response = response(frame)?;
    if response.status != 0x9000 {
        return Err(Error::Status(response.status));
    }
    if response.body.len() % 32 != 0 {
        return Err(Error::Length);
    }
    if response.body.len() / 32 > MAX_SLOTS {
        return Err(Error::Slots);
    }
    Ok(response.body.as_chunks::<32>().0.to_vec())
}

/// Compose an outgoing frame using Joshua's one's-complement check-byte rule.
pub fn command(body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() + 14 > MAX_FRAME {
        return Err(Error::Oversize);
    }
    let mut frame = Vec::with_capacity(body.len() + 14);
    frame.extend_from_slice(b"EGIS\0\0\0\x01\0\0");
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    let check = (65535 - checksum(&frame)) as u16;
    frame[8..10].copy_from_slice(&check.to_be_bytes());
    Ok(frame)
}

/// Egis SDCP format: one type byte, random, 16-bit certificate size, claim, MAC.
#[derive(Clone)]
pub struct ConnectResponse {
    pub random: [u8; 32],
    pub model_certificate: Vec<u8>,
    pub device_key: [u8; 65],
    pub firmware_key: [u8; 65],
    pub firmware_hash: [u8; 32],
    pub model_signature: [u8; 64],
    pub device_signature: [u8; 64],
    pub mac: [u8; 32],
}

impl ConnectResponse {
    pub fn parse(frame: &[u8]) -> Result<Self, Error> {
        let response = response(frame)?;
        if response.status != 0x9000 {
            return Err(Error::Status(response.status));
        }
        let body = response.body;
        if body.len() < 35 {
            return Err(Error::Truncated);
        }
        // 0x20 is the connect response type in !547's ETU905A80-E recording.
        if body[0] != 0x20 {
            return Err(Error::Prefix);
        }
        let cert_len = u16::from_be_bytes(body[33..35].try_into().unwrap()) as usize;
        const TAIL: usize = 65 + 65 + 32 + 64 + 64 + 32;
        if cert_len == 0 || body.len() != 35 + cert_len + TAIL {
            return Err(Error::Length);
        }
        let mut pos = 35 + cert_len;
        fn take<const N: usize>(data: &[u8], pos: &mut usize) -> [u8; N] {
            let out = data[*pos..*pos + N].try_into().unwrap();
            *pos += N;
            out
        }
        Ok(Self {
            random: body[1..33].try_into().unwrap(),
            model_certificate: body[35..35 + cert_len].to_vec(),
            device_key: take(body, &mut pos),
            firmware_key: take(body, &mut pos),
            firmware_hash: take(body, &mut pos),
            model_signature: take(body, &mut pos),
            device_signature: take(body, &mut pos),
            mac: take(body, &mut pos),
        })
    }
    pub fn claim(&self) -> Vec<u8> {
        [
            &self.model_certificate[..],
            &self.device_key,
            &self.firmware_key,
            &self.firmware_hash,
            &self.model_signature,
            &self.device_signature,
        ]
        .concat()
    }
}
