// SPDX-License-Identifier: LGPL-2.1-or-later
// Credits: Joshua Grisham's SDCP/Egis work, Benjamin Berg's libfprint SDCP base,
// and Microsoft's Secure Device Connection Protocol (MIT specification).
// Copyright (C) 2026 Hemang Kumawat. LGPL 2.1 or later; WITHOUT ANY WARRANTY.
use crate::{
    Error,
    protocol::{ConnectResponse, EnrollmentId},
    trust,
};
use hmac::{Hmac, Mac};
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    elliptic_curve::sec1::ToEncodedPoint,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use x509_cert::Certificate;
use zeroize::{Zeroize, Zeroizing};

pub fn generate_key() -> Result<SecretKey, Error> {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(bytes.as_mut())
            .map_err(|_| Error::Crypto)?;
        if let Ok(key) = SecretKey::from_slice(bytes.as_ref()) {
            return Ok(key);
        }
    }
}
pub fn public_bytes(key: &SecretKey) -> Result<[u8; 65], Error> {
    key.public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .map_err(|_| Error::PublicKey)
}
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub fn hmac(secret: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| Error::Crypto)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}
/// SDCP SP800-108 counter KDF composition using RustCrypto HMAC-SHA256.
/// label includes exactly one null terminator; byte-aligned output only.
pub fn kdf(
    key: &[u8],
    label: &[u8],
    context: &[u8],
    bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !label.ends_with(&[0]) || bytes == 0 || bytes > 4096 {
        return Err(Error::Length);
    }
    let bits = ((bytes * 8) as u32).to_be_bytes();
    let mut result = Zeroizing::new(Vec::with_capacity(bytes));
    for index in 1..=bytes.div_ceil(32) {
        let block = Zeroizing::new(hmac(
            key,
            &[&(index as u32).to_be_bytes(), label, context, &bits],
        )?);
        result.extend_from_slice(block.as_ref());
    }
    result.truncate(bytes);
    Ok(result)
}

/// Independently supplied policy; no packet can create a trust anchor or approval.
/// Integrator must authenticate this policy and supply revocation freshness.
pub struct TrustPolicy {
    pub roots: Vec<Certificate>,
    pub intermediates: Vec<Certificate>,
    pub approved_models: Vec<[u8; 32]>,
    pub approved_firmware: Vec<[u8; 32]>,
    pub validation_time: i64,
}
impl TrustPolicy {
    pub fn validate_claim(&self, claim: &ConnectResponse) -> Result<(), Error> {
        self.validate_claim_with_options(claim, &trust::ValidationOptions::default())
    }
    pub fn validate_claim_with_options(
        &self,
        claim: &ConnectResponse,
        options: &trust::ValidationOptions,
    ) -> Result<(), Error> {
        if self.roots.is_empty()
            || !self
                .approved_models
                .contains(&sha256(&claim.model_certificate))
        {
            return Err(Error::TrustPolicy);
        }
        let certificate = trust::certificate(&claim.model_certificate)?;
        let model_key = trust::verify_model_chain_with_options(
            &certificate,
            &self.roots,
            &self.intermediates,
            self.validation_time,
            options,
        )?;
        verify_signature(&model_key, &claim.device_key, &claim.model_signature)?;
        verify_signature(
            &claim.device_key,
            &[&[0xc0, 0x01][..], &claim.firmware_hash, &claim.firmware_key].concat(),
            &claim.device_signature,
        )?;
        PublicKey::from_sec1_bytes(&claim.firmware_key).map_err(|_| Error::PublicKey)?;
        if !self.approved_firmware.contains(&claim.firmware_hash) {
            return Err(Error::Firmware);
        }
        Ok(())
    }
}
fn verify_signature(key: &[u8; 65], message: &[u8], raw: &[u8; 64]) -> Result<(), Error> {
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::PublicKey)?;
    let signature = Signature::from_slice(raw).map_err(|_| Error::Signature)?;
    key.verify_prehash(&sha256(message), &signature)
        .map_err(|_| Error::Signature)
}
fn nonzero_random() -> Result<[u8; 32], Error> {
    nonzero_random_with(|nonce| OsRng.try_fill_bytes(nonce).map_err(|_| Error::Crypto))
}
fn nonzero_random_with(
    mut fill: impl FnMut(&mut [u8; 32]) -> Result<(), Error>,
) -> Result<[u8; 32], Error> {
    loop {
        let mut nonce = [0; 32];
        fill(&mut nonce)?;
        if nonce != [0; 32] {
            return Ok(nonce);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_zero_challenge_is_resampled_and_entropy_failure_is_reported() {
        let mut attempts = 0;
        let nonce = nonzero_random_with(|nonce| {
            attempts += 1;
            if attempts == 2 {
                nonce[31] = 1;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(attempts, 2);
        assert_ne!(nonce, [0; 32]);
        assert_eq!(
            nonzero_random_with(|_| Err(Error::Crypto)),
            Err(Error::Crypto)
        );
    }
}
/// Consuming finish prevents reuse; RustCrypto SecretKey zeroizes on drop.
pub struct PendingConnect {
    key: SecretKey,
    random: [u8; 32],
}
impl PendingConnect {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            key: generate_key()?,
            random: nonzero_random()?,
        })
    }
    pub fn request(&self) -> Result<([u8; 32], [u8; 65]), Error> {
        Ok((self.random, public_bytes(&self.key)?))
    }
    pub fn finish(
        self,
        response: &ConnectResponse,
        policy: &TrustPolicy,
    ) -> Result<Session, Error> {
        self.finish_with_options(response, policy, &trust::ValidationOptions::default())
    }
    pub fn finish_with_options(
        self,
        response: &ConnectResponse,
        policy: &TrustPolicy,
        options: &trust::ValidationOptions,
    ) -> Result<Session, Error> {
        policy.validate_claim_with_options(response, options)?;
        let peer =
            PublicKey::from_sec1_bytes(&response.firmware_key).map_err(|_| Error::PublicKey)?;
        let agreement = p256::ecdh::diffie_hellman(self.key.to_nonzero_scalar(), peer.as_affine());
        let master = kdf(
            agreement.raw_secret_bytes(),
            b"master secret\0",
            &[&self.random[..], &response.random].concat(),
            32,
        )?;
        let keys = kdf(&master, b"application keys\0", &[], 64)?;
        let secret = Zeroizing::new(<[u8; 32]>::try_from(&keys[..32]).unwrap());
        let expected = hmac(secret.as_ref(), &[b"connect\0", &sha256(&response.claim())])?;
        if !bool::from(response.mac.ct_eq(&expected)) {
            return Err(Error::Mac);
        }
        Ok(Session {
            secret,
            pending: None,
            approved_ids: Vec::new(),
            device_key: response.device_key,
            firmware_hash: response.firmware_hash,
            active: true,
            zero_used: false,
        })
    }
}
/// Enrollment authorization binds binary IDs to the verified device and firmware.
#[derive(Clone)]
pub struct AuthorizedEnrollment {
    pub id: EnrollmentId,
    pub device_key: [u8; 65],
    pub firmware_hash: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceMode {
    Fresh,
    ZeroFirmwareRequired,
}
/// One outstanding, expiring nonce. All outcomes consume it; suspend invalidates
/// the entire session, requiring a newly validated connect after resume.
pub struct Session {
    secret: Zeroizing<[u8; 32]>,
    pending: Option<([u8; 32], Instant)>,
    approved_ids: Vec<EnrollmentId>,
    device_key: [u8; 65],
    firmware_hash: [u8; 32],
    active: bool,
    zero_used: bool,
}
impl Session {
    pub fn device_identity(&self) -> ([u8; 65], [u8; 32]) {
        (self.device_key, self.firmware_hash)
    }
    pub fn authorize(&mut self, enrollments: &[AuthorizedEnrollment]) -> Result<(), Error> {
        self.pending = None;
        self.approved_ids.clear();
        if !self.active
            || enrollments.len() > crate::protocol::MAX_SLOTS
            || enrollments
                .iter()
                .any(|e| e.device_key != self.device_key || e.firmware_hash != self.firmware_hash)
        {
            return Err(Error::TrustPolicy);
        }
        self.approved_ids = enrollments.iter().map(|e| e.id).collect();
        Ok(())
    }
    pub fn application_secret(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        if !self.active {
            return Err(Error::Replay);
        }
        Ok(Zeroizing::new(*self.secret))
    }
    pub fn enrollment_id(&self, nonce: &[u8; 32]) -> Result<EnrollmentId, Error> {
        if !self.active || *nonce == [0; 32] {
            return Err(Error::Replay);
        }
        hmac(self.secret.as_ref(), &[b"enroll\0", nonce])
    }
    pub fn begin_identify_with_mode(&mut self, mode: NonceMode) -> Result<[u8; 32], Error> {
        self.begin_identify_until_with_mode(Instant::now() + Duration::from_secs(10), mode)
    }
    pub fn begin_identify(&mut self) -> Result<[u8; 32], Error> {
        self.begin_identify_until(Instant::now() + Duration::from_secs(10))
    }
    pub fn begin_identify_until(&mut self, deadline: Instant) -> Result<[u8; 32], Error> {
        self.begin_identify_until_with_mode(deadline, NonceMode::Fresh)
    }
    pub fn begin_identify_until_with_mode(
        &mut self,
        deadline: Instant,
        mode: NonceMode,
    ) -> Result<[u8; 32], Error> {
        if !self.active || self.pending.is_some() || deadline <= Instant::now() {
            return Err(Error::Replay);
        }
        let nonce = match mode {
            NonceMode::Fresh => nonzero_random()?,
            NonceMode::ZeroFirmwareRequired => {
                if self.zero_used {
                    return Err(Error::Replay);
                }
                self.zero_used = true;
                [0; 32]
            }
        };
        self.pending = Some((nonce, deadline));
        Ok(nonce)
    }
    pub fn cancel_identify(&mut self) {
        self.pending = None;
    }
    pub fn suspend(&mut self) {
        self.active = false;
        self.pending = None;
        self.approved_ids.clear();
        self.secret.zeroize();
    }
    pub fn finish_identify(
        &mut self,
        id: &EnrollmentId,
        mac: &[u8; 32],
    ) -> Result<EnrollmentId, Error> {
        self.finish_identify_mac(id, mac, false)?;
        if !self.approved_ids.contains(id) {
            return Err(Error::TrustPolicy);
        }
        Ok(*id)
    }
    /// Authenticate a fresh-challenge response for inventory diagnostics only.
    /// This does not authorize the ID or change account enrollment metadata.
    /// The driver must also require its presence in the complete chip inventory.
    pub fn finish_identify_diagnostic(
        &mut self,
        id: &EnrollmentId,
        mac: &[u8; 32],
    ) -> Result<EnrollmentId, Error> {
        self.finish_identify_mac(id, mac, true)
    }
    fn finish_identify_mac(
        &mut self,
        id: &EnrollmentId,
        mac: &[u8; 32],
        fresh_only: bool,
    ) -> Result<EnrollmentId, Error> {
        let (nonce, deadline) = self.pending.take().ok_or(Error::Replay)?;
        if !self.active || Instant::now() >= deadline || (fresh_only && nonce == [0; 32]) {
            return Err(Error::Replay);
        }
        let expected = hmac(self.secret.as_ref(), &[b"identify\0", &nonce, id])?;
        if !bool::from(expected.ct_eq(mac)) {
            return Err(Error::Mac);
        }
        Ok(*id)
    }
}
