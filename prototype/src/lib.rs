// SPDX-License-Identifier: LGPL-2.1-or-later
// Egis protocol reverse engineering: Copyright (C) 2023 Joshua Grisham.
// SDCP libfprint work: Copyright (C) 2020 Benjamin Berg, 2025 Joshua Grisham.
// Rust implementation and additional checks: Copyright (C) 2026 Hemang Kumawat.
// Derived from libfprint's egismoc driver and Microsoft's SDCP specification.
// This library is free software: you may redistribute/modify it under the GNU
// Lesser General Public License, version 2.1 or (at your option) any later version.
// It is provided WITHOUT ANY WARRANTY; see COPYING for the full license.
#![forbid(unsafe_code)]

pub mod policy;
pub mod protocol;
pub mod sdcp;
pub mod trust;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Oversize,
    Prefix,
    Length,
    Checksum,
    Status(u16),
    Slots,
    Certificate,
    Revocation,
    CrlPolicy { file: String, reason: String },
    TrustPolicy,
    PublicKey,
    Signature,
    Firmware,
    Mac,
    Replay,
    Crypto,
}
