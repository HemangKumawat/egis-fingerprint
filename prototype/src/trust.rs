// SPDX-License-Identifier: LGPL-2.1-or-later
// SDCP profile interpretation: Microsoft specification; Joshua Grisham's !547.
// Copyright (C) 2026 Hemang Kumawat. LGPL 2.1 or later; WITHOUT ANY WARRANTY.
//! Narrow, fail-closed SDCP EC certificate path evaluator. Not general browser PKI.
use crate::Error;
use der::{Decode, Encode, asn1::ObjectIdentifier};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashSet;
use x509_cert::{
    Certificate,
    certificate::Version,
    crl::CertificateList,
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
    },
};

pub const SDCP_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.76.43.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const SHA256_ECDSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SHA384_ECDSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ANY_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
pub fn certificate(bytes: &[u8]) -> Result<Certificate, Error> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(Error::Certificate);
    }
    let cert = Certificate::from_der(bytes).map_err(|_| Error::Certificate)?;
    if cert.to_der().map_err(|_| Error::Certificate)? != bytes {
        return Err(Error::Certificate);
    }
    Ok(cert)
}
fn key(cert: &Certificate) -> Result<(ObjectIdentifier, &[u8]), Error> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != EC {
        return Err(Error::Certificate);
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or(Error::Certificate)?
        .decode_as::<ObjectIdentifier>()
        .map_err(|_| Error::Certificate)?;
    let bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Error::Certificate)?;
    if bytes.first() != Some(&4) {
        return Err(Error::Certificate);
    }
    match curve {
        P256 => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::Certificate)?;
        }
        P384 => {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::Certificate)?;
        }
        _ => return Err(Error::Certificate),
    }
    Ok((curve, bytes))
}
fn profile(
    cert: &Certificate,
    now: i64,
    ca: bool,
    ca_below: usize,
    allow_expired: bool,
) -> Result<(), Error> {
    let tbs = &cert.tbs_certificate;
    if now < 0
        || tbs.version != Version::V3
        || tbs.issuer_unique_id.is_some()
        || tbs.subject_unique_id.is_some()
    {
        return Err(Error::Certificate);
    }
    let now = now as u64;
    if now < tbs.validity.not_before.to_unix_duration().as_secs()
        || (!allow_expired && now > tbs.validity.not_after.to_unix_duration().as_secs())
    {
        return Err(Error::Certificate);
    }
    let mut ids = HashSet::new();
    for ext in tbs.extensions.as_ref().ok_or(Error::Certificate)? {
        if !ids.insert(ext.extn_id) {
            return Err(Error::Certificate);
        }
        // Unsupported path constraints cannot be silently ignored, even noncritical.
        let oid = ext.extn_id.to_string();
        if matches!(
            oid.as_str(),
            "2.5.29.30" | "2.5.29.33" | "2.5.29.36" | "2.5.29.54"
        ) || (ext.critical && !matches!(oid.as_str(), "2.5.29.19" | "2.5.29.15" | "2.5.29.37"))
        {
            return Err(Error::Certificate);
        }
    }
    let (critical, basic) = tbs
        .get::<BasicConstraints>()
        .map_err(|_| Error::Certificate)?
        .ok_or(Error::Certificate)?;
    if basic.ca != ca
        || (ca && !critical)
        || (!ca && basic.path_len_constraint.is_some())
        || basic
            .path_len_constraint
            .is_some_and(|limit| ca_below > usize::from(limit))
    {
        return Err(Error::Certificate);
    }
    match tbs.get::<KeyUsage>().map_err(|_| Error::Certificate)? {
        Some((_, usage)) if ca && !usage.key_cert_sign() => return Err(Error::Certificate),
        Some((_, usage)) if !ca && (!usage.digital_signature() || usage.key_cert_sign()) => {
            return Err(Error::Certificate);
        }
        None if ca => return Err(Error::Certificate),
        _ => (), // Actual factory model certificate has no KU extension.
    }
    match tbs
        .get::<ExtendedKeyUsage>()
        .map_err(|_| Error::Certificate)?
    {
        Some((_, usage)) if !usage.0.contains(&SDCP_EKU) && !(ca && usage.0.contains(&ANY_EKU)) => {
            return Err(Error::Certificate);
        }
        None if !ca => return Err(Error::Certificate),
        _ => (),
    }
    key(cert)?;
    Ok(())
}
fn signature(child: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject
        || child.tbs_certificate.signature != child.signature_algorithm
        || child.signature_algorithm.parameters.is_some()
    {
        return Err(Error::Certificate);
    }
    let tbs = child
        .tbs_certificate
        .to_der()
        .map_err(|_| Error::Certificate)?;
    verify_der_signature(
        &child.signature_algorithm.oid,
        &tbs,
        child.signature.as_bytes().ok_or(Error::Certificate)?,
        issuer,
    )
}
fn verify_der_signature(
    algorithm: &ObjectIdentifier,
    tbs: &[u8],
    raw: &[u8],
    issuer: &Certificate,
) -> Result<(), Error> {
    let digest = match *algorithm {
        SHA256_ECDSA => Sha256::digest(tbs).to_vec(),
        SHA384_ECDSA => Sha384::digest(tbs).to_vec(),
        _ => return Err(Error::Certificate),
    };
    let (curve, bytes) = key(issuer)?;
    match curve {
        P256 => {
            let sig = p256::ecdsa::Signature::from_der(raw).map_err(|_| Error::Certificate)?;
            p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map_err(|_| Error::Certificate)?
                .verify_prehash(&digest, &sig)
                .map_err(|_| Error::Certificate)
        }
        P384 => {
            let sig = p384::ecdsa::Signature::from_der(raw).map_err(|_| Error::Certificate)?;
            p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map_err(|_| Error::Certificate)?
                .verify_prehash(&digest, &sig)
                .map_err(|_| Error::Certificate)
        }
        _ => Err(Error::Certificate),
    }
}
/// Exactly one certificate's expired notAfter may be overridden. notBefore,
/// every issuer date and every signature/constraint/revocation check still apply.
#[derive(Clone)]
pub struct ModelExpiryException {
    pub certificate_sha256: [u8; 32],
    pub reason: String,
}
#[derive(Clone, Default)]
pub struct ValidationOptions {
    pub model_expiry_exception: Option<ModelExpiryException>,
    pub crls: Vec<CertificateList>,
    pub require_crl: bool,
}
impl ValidationOptions {
    fn allows_expired(&self, cert: &Certificate) -> bool {
        self.model_expiry_exception
            .as_ref()
            .is_some_and(|exception| {
                !exception.reason.trim().is_empty()
                    && exception.reason.len() <= 512
                    && cert.to_der().ok().is_some_and(|bytes| {
                        let hash: [u8; 32] = Sha256::digest(bytes).into();
                        hash == exception.certificate_sha256
                    })
            })
    }
}
pub const MAX_CRL_BYTES: usize = 1_000_000;
pub fn crl(bytes: &[u8]) -> Result<CertificateList, Error> {
    if bytes.is_empty() || bytes.len() > MAX_CRL_BYTES {
        return Err(Error::Revocation);
    }
    let crl = CertificateList::from_der(bytes).map_err(|_| Error::Revocation)?;
    if crl.to_der().map_err(|_| Error::Revocation)? != bytes {
        return Err(Error::Revocation);
    }
    Ok(crl)
}
/// RFC 5280 CRL Number as a fixed-width unsigned integer (maximum 20 octets).
/// Mandatory for the live refresh policy; signature validation remains separate.
pub fn crl_number(crl: &CertificateList) -> Result<[u8; 20], Error> {
    let mut found = None;
    for ext in crl
        .tbs_cert_list
        .crl_extensions
        .as_ref()
        .into_iter()
        .flatten()
    {
        if ext.extn_id == ObjectIdentifier::new_unwrap("2.5.29.20") {
            if found.is_some() || ext.critical {
                return Err(Error::Revocation);
            }
            let parsed = x509_cert::ext::pkix::CrlNumber::from_der(ext.extn_value.as_bytes())
                .map_err(|_| Error::Revocation)?;
            let bytes = parsed.0.as_bytes();
            if bytes.len() > 20 {
                return Err(Error::Revocation);
            }
            let mut value = [0; 20];
            value[20 - bytes.len()..].copy_from_slice(bytes);
            found = Some(value);
        }
    }
    found.ok_or(Error::Revocation)
}
/// Identity is the signed TBS content, not the outer ECDSA signature encoding.
/// (r, s) and (r, n-s) authenticate the same CRL and must not cause equivocation.
pub fn crl_tbs_sha256(crl: &CertificateList) -> Result<[u8; 32], Error> {
    Ok(Sha256::digest(crl.tbs_cert_list.to_der().map_err(|_| Error::Revocation)?).into())
}
/// Verify a complete direct CRL, its issuer/key/signature and bounded fresh window.
/// Delta, scoped/indirect CRLs and unknown critical extensions are rejected.
pub fn verify_crl(crl: &CertificateList, issuer: &Certificate, now: i64) -> Result<(), Error> {
    let tbs = &crl.tbs_cert_list;
    if now < 0
        || tbs.version != Version::V2
        || tbs.issuer != issuer.tbs_certificate.subject
        || tbs.signature != crl.signature_algorithm
        || crl.signature_algorithm.parameters.is_some()
    {
        return Err(Error::Revocation);
    }
    let this = tbs.this_update.to_unix_duration().as_secs();
    let next = tbs
        .next_update
        .ok_or(Error::Revocation)?
        .to_unix_duration()
        .as_secs();
    if this > now as u64 || next <= now as u64 || next <= this {
        return Err(Error::Revocation);
    }
    profile(issuer, now, true, 0, false).map_err(|_| Error::Revocation)?;
    let usage = issuer
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|_| Error::Revocation)?
        .ok_or(Error::Revocation)?
        .1;
    if !usage.crl_sign() {
        return Err(Error::Revocation);
    }
    let mut seen = HashSet::new();
    for ext in tbs.crl_extensions.as_ref().into_iter().flatten() {
        let oid = ext.extn_id.to_string();
        if !seen.insert(ext.extn_id)
            || matches!(oid.as_str(), "2.5.29.27" | "2.5.29.28")
            || (ext.critical && !matches!(oid.as_str(), "2.5.29.35" | "2.5.29.20"))
        {
            return Err(Error::Revocation);
        }
        if oid == "2.5.29.35" {
            let aki = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes())
                .map_err(|_| Error::Revocation)?;
            if aki.authority_cert_issuer.is_some() || aki.authority_cert_serial_number.is_some() {
                return Err(Error::Revocation);
            }
            if let Some(id) = aki.key_identifier {
                let ski = issuer
                    .tbs_certificate
                    .get::<SubjectKeyIdentifier>()
                    .map_err(|_| Error::Revocation)?
                    .ok_or(Error::Revocation)?
                    .1;
                if id != ski.0 {
                    return Err(Error::Revocation);
                }
            }
        }
    }
    let mut serials = HashSet::new();
    for revoked in tbs.revoked_certificates.as_ref().into_iter().flatten() {
        if !serials.insert(revoked.serial_number.as_bytes().to_vec()) {
            return Err(Error::Revocation);
        }
        let mut entry_seen = HashSet::new();
        for ext in revoked.crl_entry_extensions.as_ref().into_iter().flatten() {
            let oid = ext.extn_id.to_string();
            if !entry_seen.insert(ext.extn_id) || oid == "2.5.29.29" || ext.critical {
                return Err(Error::Revocation);
            }
        }
    }
    verify_der_signature(
        &crl.signature_algorithm.oid,
        &tbs.to_der().map_err(|_| Error::Revocation)?,
        crl.signature.as_bytes().ok_or(Error::Revocation)?,
        issuer,
    )
    .map_err(|_| Error::Revocation)
}
fn check_revocation(
    child: &Certificate,
    issuer: &Certificate,
    now: i64,
    options: &ValidationOptions,
) -> bool {
    if !options.require_crl {
        return true;
    }
    // Every bound issuer CRL must be fresh/valid; a stale or invalid extra cannot
    // override a valid list. A revoked serial in any authenticated list rejects.
    let mut found = false;
    for crl in &options.crls {
        if crl.tbs_cert_list.issuer != issuer.tbs_certificate.subject {
            continue;
        }
        if verify_crl(crl, issuer, now).is_err() {
            return false;
        }
        found = true;
        if crl
            .tbs_cert_list
            .revoked_certificates
            .as_ref()
            .into_iter()
            .flatten()
            .any(|r| r.serial_number == child.tbs_certificate.serial_number)
        {
            return false;
        }
    }
    found
}

pub fn verify_model_chain(
    model: &Certificate,
    roots: &[Certificate],
    intermediates: &[Certificate],
    now: i64,
) -> Result<[u8; 65], Error> {
    verify_model_chain_with_options(
        model,
        roots,
        intermediates,
        now,
        &ValidationOptions::default(),
    )
}
pub fn verify_model_chain_with_options(
    model: &Certificate,
    roots: &[Certificate],
    intermediates: &[Certificate],
    now: i64,
    options: &ValidationOptions,
) -> Result<[u8; 65], Error> {
    if roots.is_empty() || roots.len() > 8 || intermediates.len() > 8 || options.crls.len() > 16 {
        return Err(Error::Certificate);
    }
    profile(model, now, false, 0, options.allows_expired(model))?;
    let (curve, bytes) = key(model)?;
    if curve != P256 {
        return Err(Error::Certificate);
    }
    fn walk(
        child: &Certificate,
        roots: &[Certificate],
        intermediates: &[Certificate],
        now: i64,
        depth: usize,
        seen: &mut Vec<[u8; 32]>,
        options: &ValidationOptions,
    ) -> bool {
        if depth > 4 {
            return false;
        }
        for root in roots {
            if profile(root, now, true, depth, false).is_ok()
                && root.tbs_certificate.issuer == root.tbs_certificate.subject
                && signature(root, root).is_ok()
                && signature(child, root).is_ok()
                && check_revocation(child, root, now, options)
            {
                return true;
            }
        }
        for parent in intermediates {
            if profile(parent, now, true, depth, false).is_err()
                || signature(child, parent).is_err()
                || !check_revocation(child, parent, now, options)
            {
                continue;
            }
            let Ok(encoded) = parent.to_der() else {
                continue;
            };
            let hash: [u8; 32] = Sha256::digest(encoded).into();
            if seen.contains(&hash) {
                continue;
            }
            seen.push(hash);
            if walk(parent, roots, intermediates, now, depth + 1, seen, options) {
                return true;
            }
            seen.pop();
        }
        false
    }
    if !walk(
        model,
        roots,
        intermediates,
        now,
        0,
        &mut Vec::new(),
        options,
    ) {
        return Err(Error::Certificate);
    }
    bytes.try_into().map_err(|_| Error::Certificate)
}
