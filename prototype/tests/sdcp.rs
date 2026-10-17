// SPDX-License-Identifier: LGPL-2.1-or-later
// Credits: Microsoft SDCP Appendix A (MIT), Joshua Grisham and Benjamin Berg.
// Every key/certificate generated here is synthetic, never a production anchor.
use der::{
    Decode, Encode,
    asn1::{Any, BitString, ObjectIdentifier, OctetString, UtcTime},
};
use egis_offline_core::{
    Error,
    protocol::ConnectResponse,
    sdcp::{self, AuthorizedEnrollment, PendingConnect, Session, TrustPolicy, sha256},
    trust,
};
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
};
use std::{
    str::FromStr,
    time::{Duration, Instant},
};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    ext::{
        AsExtension, Extension,
        pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
    },
    name::Name,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};
const NOW: i64 = 1_790_000_000;
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn microsoft_appendix_a_kdf_vectors() {
    let examples = [
        (
            vec![0; 32],
            b"Example 1\0".to_vec(),
            vec![],
            128,
            "ced7fc06140681bddcccdab36e154f42b364ba94a9e2ebc5693a0fd0f818435963c975a829bf3501798cafcb766f031d54294c08d12196885b96725fc190b532c6b2d2977242262319daed6def6e2621f6e32a27066e2ee34cda40bebad2f1fad5730d9f9a95fecef06bef70eccf0b39c8a07598f84ad2f6bfc1d9e0e6de94d8",
        ),
        (
            vec![0; 32],
            vec![0],
            hex("aabbccddeeff"),
            32,
            "b32a81f79729951e5694c0f7e21eeb1337c08627453d17248422dec8e1c8fbff",
        ),
        (
            hex("41c1239619bbf4dd5385e6fdaee6a4301e3d14437e262d97668a44111fb3973d"),
            b"test vector\0".to_vec(),
            hex(
                "7b4b562b553b8f205af6f6680027c1035d427b650bca1eba971266c65f54ed2449734a5d9867e339a509982fead5d28b952ac98a35be025919f248605b04adf6",
            ),
            95,
            "5a644067ecf9e62552a448e66ddea42ab961893b45995e815d951e91fe7283e26857ca82a4f6d10f6dc16760f8ab830a69bcc89e5c2c22ac0de3acd73e41767208969362e9e5986c8a0a696fd7afd689498f575b9559fe7206fb1fcf76d5f8",
        ),
    ];
    for (key, label, context, bytes, expected) in examples {
        assert_eq!(
            &*sdcp::kdf(&key, &label, &context, bytes).unwrap(),
            &hex(expected)
        );
    }
}

fn algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    }
}
fn resign(cert: &mut Certificate, key: &SecretKey) {
    let signature: Signature = SigningKey::from(key)
        .sign_prehash(&sha256(&cert.tbs_certificate.to_der().unwrap()))
        .unwrap();
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
}
fn cert(
    key: &SecretKey,
    name: &str,
    issuer: Option<(&Certificate, &SecretKey)>,
    ca: bool,
    serial: u32,
) -> Certificate {
    let subject = Name::from_str(&format!("CN={name}")).unwrap();
    let mut basic = BasicConstraints {
        ca,
        path_len_constraint: None,
    }
    .to_extension(&subject, &[])
    .unwrap();
    basic.critical = true;
    let usage = KeyUsage(if ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    })
    .to_extension(&subject, &[])
    .unwrap();
    let mut extensions = vec![basic, usage];
    if !ca {
        extensions.push(
            ExtendedKeyUsage(vec![trust::SDCP_EKU])
                .to_extension(&subject, &[])
                .unwrap(),
        );
    }
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: serial.into(),
        signature: algorithm(),
        issuer: issuer
            .map(|i| i.0.tbs_certificate.subject.clone())
            .unwrap_or_else(|| subject.clone()),
        validity: Validity {
            not_before: Time::from(
                UtcTime::from_unix_duration(Duration::from_secs((NOW - 1000) as u64)).unwrap(),
            ),
            not_after: Time::from(
                UtcTime::from_unix_duration(Duration::from_secs((NOW + 1000) as u64)).unwrap(),
            ),
        },
        subject,
        subject_public_key_info: SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: Some(
                    Any::encode_from(&ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")).unwrap(),
                ),
            },
            subject_public_key: BitString::from_bytes(&sdcp::public_bytes(key).unwrap()).unwrap(),
        },
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let mut cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm(),
        signature: BitString::from_bytes(&[]).unwrap(),
    };
    resign(&mut cert, issuer.map(|i| i.1).unwrap_or(key));
    cert
}
fn sign(key: &SecretKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = SigningKey::from(key)
        .sign_prehash(&sha256(message))
        .unwrap();
    sig.to_bytes().into()
}
fn authorize(session: &mut Session, ids: &[[u8; 32]]) {
    let (device_key, firmware_hash) = session.device_identity();
    session
        .authorize(
            &ids.iter()
                .map(|id| AuthorizedEnrollment {
                    id: *id,
                    device_key,
                    firmware_hash,
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
}
struct Fixture {
    policy: TrustPolicy,
    claim: ConnectResponse,
    firmware: SecretKey,
    model: SecretKey,
    device: SecretKey,
    root_key: SecretKey,
    inter_key: SecretKey,
}
impl Fixture {
    fn new() -> Self {
        let root_key = sdcp::generate_key().unwrap();
        let root = cert(&root_key, "TEST root", None, true, 1);
        let inter_key = sdcp::generate_key().unwrap();
        let inter = cert(
            &inter_key,
            "TEST intermediate",
            Some((&root, &root_key)),
            true,
            2,
        );
        let model = sdcp::generate_key().unwrap();
        let model_cert = cert(&model, "TEST model", Some((&inter, &inter_key)), false, 3)
            .to_der()
            .unwrap();
        let device = sdcp::generate_key().unwrap();
        let firmware = sdcp::generate_key().unwrap();
        let device_key = sdcp::public_bytes(&device).unwrap();
        let firmware_key = sdcp::public_bytes(&firmware).unwrap();
        let firmware_hash = sha256(b"synthetic approved firmware");
        let model_signature = sign(&model, &device_key);
        let device_signature = sign(
            &device,
            &[&[0xc0, 0x01][..], &firmware_hash, &firmware_key].concat(),
        );
        Self {
            policy: TrustPolicy {
                roots: vec![root],
                intermediates: vec![inter],
                approved_models: vec![sha256(&model_cert)],
                approved_firmware: vec![firmware_hash],
                validation_time: NOW,
            },
            claim: ConnectResponse {
                random: [0x23; 32],
                model_certificate: model_cert,
                device_key,
                firmware_key,
                firmware_hash,
                model_signature,
                device_signature,
                mac: [0; 32],
            },
            firmware,
            model,
            device,
            root_key,
            inter_key,
        }
    }
    fn authenticate(&mut self, pending: &PendingConnect) -> [u8; 32] {
        let (random, public) = pending.request().unwrap();
        assert_ne!(random, [0; 32]);
        let peer = PublicKey::from_sec1_bytes(&public).unwrap();
        let agreement =
            p256::ecdh::diffie_hellman(self.firmware.to_nonzero_scalar(), peer.as_affine());
        let master = sdcp::kdf(
            agreement.raw_secret_bytes(),
            b"master secret\0",
            &[&random[..], &self.claim.random].concat(),
            32,
        )
        .unwrap();
        let keys = sdcp::kdf(&master, b"application keys\0", &[], 64).unwrap();
        let secret: [u8; 32] = keys[..32].try_into().unwrap();
        self.claim.mac =
            sdcp::hmac(&secret, &[b"connect\0", &sha256(&self.claim.claim())]).unwrap();
        secret
    }
    fn change_model(&mut self, modify: impl FnOnce(&mut Certificate)) {
        let mut certificate = Certificate::from_der(&self.claim.model_certificate).unwrap();
        modify(&mut certificate);
        resign(&mut certificate, &self.inter_key);
        self.claim.model_certificate = certificate.to_der().unwrap();
        self.policy.approved_models = vec![sha256(&self.claim.model_certificate)];
    }
}
#[test]
fn synthetic_full_chain_ecdh_connect_and_one_use_identify() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let id = [0; 32];
    authorize(&mut session, &[id]);
    let nonce = session.begin_identify().unwrap();
    assert_ne!(nonce, [0; 32]);
    assert_eq!(session.begin_identify(), Err(Error::Replay));
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    assert_eq!(session.finish_identify(&id, &mac), Ok(id));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    let new_nonce = session.begin_identify().unwrap();
    assert_ne!(new_nonce, nonce);
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Mac));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
}
#[test]
fn unknown_roots_missing_intermediate_expiry_and_model_policy_fail_closed() {
    let mut f = Fixture::new();
    assert!(f.policy.validate_claim(&f.claim).is_ok());
    let roots = std::mem::take(&mut f.policy.roots);
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::TrustPolicy));
    f.policy.roots = roots;
    let inter = std::mem::take(&mut f.policy.intermediates);
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    f.policy.intermediates = inter;
    f.policy.validation_time = NOW + 2000;
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    f.policy.validation_time = NOW;
    f.policy.approved_models.clear();
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::TrustPolicy));
}
#[test]
fn tampered_or_zero_model_and_device_signatures_are_rejected_even_with_valid_claim_mac() {
    for field in 0..2 {
        for zero in [false, true] {
            let mut f = Fixture::new();
            let pending = PendingConnect::new().unwrap();
            let signature = if field == 0 {
                &mut f.claim.model_signature
            } else {
                &mut f.claim.device_signature
            };
            if zero {
                signature.fill(0);
            } else {
                signature[0] ^= 1;
            }
            f.authenticate(&pending);
            assert!(matches!(
                pending.finish(&f.claim, &f.policy),
                Err(Error::Signature)
            ));
        }
    }
}
#[test]
fn firmware_policy_wrong_attestation_prefix_and_bad_point_are_rejected() {
    let mut f = Fixture::new();
    f.policy.approved_firmware.clear();
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Firmware));
    let f = Fixture::new();
    let mut claim = f.claim.clone();
    claim.device_signature = sign(
        &f.device,
        &[
            b"C001".as_slice(),
            &claim.firmware_hash,
            &claim.firmware_key,
        ]
        .concat(),
    );
    assert_eq!(f.policy.validate_claim(&claim), Err(Error::Signature));
    let mut claim = f.claim.clone();
    claim.device_key = [0; 65];
    claim.model_signature = sign(&f.model, &claim.device_key);
    assert_eq!(f.policy.validate_claim(&claim), Err(Error::PublicKey));
}
#[test]
fn claim_mac_and_host_challenge_replay_are_rejected() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    f.authenticate(&pending);
    f.claim.mac[0] ^= 1;
    assert!(matches!(
        pending.finish(&f.claim, &f.policy),
        Err(Error::Mac)
    ));
    let mut f = Fixture::new();
    let old = PendingConnect::new().unwrap();
    f.authenticate(&old);
    let fresh = PendingConnect::new().unwrap();
    assert!(matches!(fresh.finish(&f.claim, &f.policy), Err(Error::Mac)));
}
#[test]
fn authentic_unapproved_id_cannot_authorize_and_invalid_mac_consumes_nonce() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    authorize(&mut session, &[[1; 32]]);
    let nonce = session.begin_identify().unwrap();
    let id = [2; 32];
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::TrustPolicy));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
}
#[test]
fn authenticated_diagnostic_consumes_fresh_nonce_without_authorizing_foreign_id() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let id = [0; 32];
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    assert_eq!(session.finish_identify_diagnostic(&id, &mac), Ok(id));
    assert_eq!(
        session.finish_identify_diagnostic(&id, &mac),
        Err(Error::Replay)
    );
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::TrustPolicy));
    let nonce = session.begin_identify().unwrap();
    let mut mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    mac[0] ^= 1;
    assert_eq!(
        session.finish_identify_diagnostic(&id, &mac),
        Err(Error::Mac)
    );
    assert_eq!(
        session.finish_identify_diagnostic(&id, &mac),
        Err(Error::Replay)
    );
    let zero = session
        .begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired)
        .unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &zero, &id]).unwrap();
    assert_eq!(
        session.finish_identify_diagnostic(&id, &mac),
        Err(Error::Replay)
    );
    assert_eq!(
        session.finish_identify_diagnostic(&id, &mac),
        Err(Error::Replay)
    );
}

#[test]
fn certificate_signatures_issuer_names_and_algorithm_binding_are_enforced() {
    let mut f = Fixture::new();
    let mut corrupted = f.policy.intermediates[0]
        .signature
        .as_bytes()
        .unwrap()
        .to_vec();
    let end = corrupted.len() - 1;
    corrupted[end] ^= 1;
    f.policy.intermediates[0].signature = BitString::from_bytes(&corrupted).unwrap();
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.change_model(|c| c.tbs_certificate.issuer = Name::from_str("CN=wrong issuer").unwrap());
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.change_model(|c| {
        c.signature_algorithm.parameters = Some(Any::encode_from(&der::asn1::Null).unwrap())
    });
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.change_model(|c| {
        c.tbs_certificate.signature.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3")
    });
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.policy.roots[0] = cert(&sdcp::generate_key().unwrap(), "TEST root", None, true, 1);
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
}

#[test]
fn ca_key_usage_basic_constraints_and_path_limits_are_enforced() {
    for bad_usage in [true, false] {
        let mut f = Fixture::new();
        let inter = &mut f.policy.intermediates[0];
        let extensions = inter.tbs_certificate.extensions.as_mut().unwrap();
        if bad_usage {
            extensions[1] = KeyUsage(KeyUsages::DigitalSignature.into())
                .to_extension(&inter.tbs_certificate.subject, &[])
                .unwrap();
        } else {
            extensions[0] = BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }
            .to_extension(&inter.tbs_certificate.subject, &[])
            .unwrap();
        }
        resign(inter, &f.root_key);
        assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    }
    let mut f = Fixture::new();
    let root = &mut f.policy.roots[0];
    root.tbs_certificate.extensions.as_mut().unwrap()[0] = BasicConstraints {
        ca: true,
        path_len_constraint: Some(0),
    }
    .to_extension(&root.tbs_certificate.subject, &[])
    .unwrap();
    resign(root, &f.root_key);
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.policy.intermediates[0]
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()[0]
        .critical = false;
    resign(&mut f.policy.intermediates[0], &f.root_key);
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
}

#[test]
fn leaf_sdcp_eku_usage_and_full_der_are_enforced() {
    for missing_eku in [true, false] {
        let mut f = Fixture::new();
        f.change_model(|c| {
            let extensions = c.tbs_certificate.extensions.as_mut().unwrap();
            if missing_eku {
                extensions.pop();
            } else {
                extensions[1] = KeyUsage(KeyUsages::KeyCertSign.into())
                    .to_extension(&c.tbs_certificate.subject, &[])
                    .unwrap();
            }
        });
        assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    }
    let mut f = Fixture::new();
    f.change_model(|c| {
        c.tbs_certificate.extensions.as_mut().unwrap()[2] =
            ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
                .to_extension(&c.tbs_certificate.subject, &[])
                .unwrap()
    });
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.claim.model_certificate.push(0);
    f.policy.approved_models = vec![sha256(&f.claim.model_certificate)];
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
    let mut f = Fixture::new();
    f.change_model(|c| {
        c.tbs_certificate.extensions.as_mut().unwrap().remove(1);
    });
    assert_eq!(f.policy.validate_claim(&f.claim), Ok(())); // Actual capture omits KU.
}

#[test]
fn unknown_critical_duplicate_and_unsupported_constraint_extensions_fail_closed() {
    for oid in [
        "1.2.3.4.5",
        "2.5.29.30",
        "2.5.29.33",
        "2.5.29.36",
        "2.5.29.54",
    ] {
        for critical in [true, false] {
            let mut f = Fixture::new();
            f.change_model(|c| {
                c.tbs_certificate
                    .extensions
                    .as_mut()
                    .unwrap()
                    .push(Extension {
                        extn_id: ObjectIdentifier::new(oid).unwrap(),
                        critical,
                        extn_value: OctetString::new([0x30, 0]).unwrap(),
                    })
            });
            if oid == "1.2.3.4.5" && !critical {
                assert_eq!(f.policy.validate_claim(&f.claim), Ok(()));
            } else {
                assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
            }
        }
    }
    let mut f = Fixture::new();
    f.change_model(|c| {
        let e = c.tbs_certificate.extensions.as_ref().unwrap()[0].clone();
        c.tbs_certificate.extensions.as_mut().unwrap().push(e);
    });
    assert_eq!(f.policy.validate_claim(&f.claim), Err(Error::Certificate));
}

#[test]
fn identify_cancel_deadline_suspend_and_policy_change_consume_challenges() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let id = [0; 32];
    authorize(&mut session, &[id]);
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    session.cancel_identify();
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    assert_eq!(
        session.begin_identify_until(Instant::now()),
        Err(Error::Replay)
    );
    let nonce = session
        .begin_identify_until(Instant::now() + Duration::from_millis(2))
        .unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    std::thread::sleep(Duration::from_millis(3));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    authorize(&mut session, &[id]);
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    session.suspend();
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    assert_eq!(session.begin_identify(), Err(Error::Replay));
}

#[test]
fn authorization_binds_device_firmware_and_all_slots_before_accepting_ids() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let (device_key, firmware_hash) = session.device_identity();
    let valid = AuthorizedEnrollment {
        id: [0; 32],
        device_key,
        firmware_hash,
    };
    for device_mismatch in [true, false] {
        let mut bad = valid.clone();
        if device_mismatch {
            bad.device_key[1] ^= 1;
        } else {
            bad.firmware_hash[0] ^= 1;
        }
        authorize(&mut session, &[[0; 32]]);
        let nonce = session.begin_identify().unwrap();
        let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &[0; 32]]).unwrap();
        assert_eq!(session.authorize(&[bad]), Err(Error::TrustPolicy));
        assert_eq!(session.finish_identify(&[0; 32], &mac), Err(Error::Replay));
    }
    assert_eq!(
        session.authorize(&vec![valid.clone(); 11]),
        Err(Error::TrustPolicy)
    );
    assert_eq!(session.authorize(&vec![valid; 10]), Ok(()));
}

fn signed_crl(
    issuer: &Certificate,
    key: &SecretKey,
    revoked: Vec<x509_cert::crl::RevokedCert>,
) -> x509_cert::crl::CertificateList {
    let tbs = x509_cert::crl::TbsCertList {
        version: Version::V2,
        signature: algorithm(),
        issuer: issuer.tbs_certificate.subject.clone(),
        this_update: Time::from(
            UtcTime::from_unix_duration(Duration::from_secs((NOW - 500) as u64)).unwrap(),
        ),
        next_update: Some(Time::from(
            UtcTime::from_unix_duration(Duration::from_secs((NOW + 500) as u64)).unwrap(),
        )),
        revoked_certificates: Some(revoked),
        crl_extensions: None,
    };
    let signature: Signature = SigningKey::from(key)
        .sign_prehash(&sha256(&tbs.to_der().unwrap()))
        .unwrap();
    x509_cert::crl::CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm(),
        signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
}
fn options(f: &Fixture) -> trust::ValidationOptions {
    trust::ValidationOptions {
        require_crl: true,
        model_expiry_exception: None,
        crls: vec![
            signed_crl(&f.policy.roots[0], &f.root_key, vec![]),
            signed_crl(&f.policy.intermediates[0], &f.inter_key, vec![]),
        ],
    }
}
#[test]
fn signed_revocations_cover_leaf_and_intermediate_missing_and_invalid_lists_fail_closed() {
    let f = Fixture::new();
    let good = options(&f);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &good)
            .is_ok()
    );
    let model = trust::certificate(&f.claim.model_certificate).unwrap();
    let revoked = x509_cert::crl::RevokedCert {
        serial_number: model.tbs_certificate.serial_number.clone(),
        revocation_date: Time::from(
            UtcTime::from_unix_duration(Duration::from_secs((NOW - 10) as u64)).unwrap(),
        ),
        crl_entry_extensions: None,
    };
    let mut bad = good.clone();
    bad.crls[1] = signed_crl(&f.policy.intermediates[0], &f.inter_key, vec![revoked]);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &bad)
            .is_err()
    );
    let revoked = x509_cert::crl::RevokedCert {
        serial_number: f.policy.intermediates[0]
            .tbs_certificate
            .serial_number
            .clone(),
        revocation_date: Time::from(
            UtcTime::from_unix_duration(Duration::from_secs((NOW - 10) as u64)).unwrap(),
        ),
        crl_entry_extensions: None,
    };
    let mut bad = good.clone();
    bad.crls[0] = signed_crl(&f.policy.roots[0], &f.root_key, vec![revoked]);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &bad)
            .is_err()
    );
    let mut bad = good.clone();
    bad.crls.remove(1);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &bad)
            .is_err()
    );
    let mut bad = good.clone();
    bad.crls[1].tbs_cert_list.next_update = None;
    resign_crl(&mut bad.crls[1], &f.inter_key);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &bad)
            .is_err()
    );
    let mut bad = good;
    bad.crls[1].signature = BitString::from_bytes(&[0; 64]).unwrap();
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &bad)
            .is_err()
    );
}
#[test]
fn leaf_expiry_exception_never_skips_issuer_expiry_future_date_or_tampered_signature() {
    let mut f = Fixture::new();
    let mut model = trust::certificate(&f.claim.model_certificate).unwrap();
    model.tbs_certificate.validity.not_after =
        Time::from(UtcTime::from_unix_duration(Duration::from_secs((NOW - 1) as u64)).unwrap());
    resign(&mut model, &f.inter_key);
    f.claim.model_certificate = model.to_der().unwrap();
    f.policy.approved_models = vec![sha256(&f.claim.model_certificate)];
    let mut opts = options(&f);
    opts.model_expiry_exception = Some(trust::ModelExpiryException {
        certificate_sha256: sha256(&f.claim.model_certificate),
        reason: "Synthetic exact model only".into(),
    });
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &opts)
            .is_ok()
    );
    f.policy.intermediates[0].tbs_certificate.validity.not_after =
        Time::from(UtcTime::from_unix_duration(Duration::from_secs((NOW - 1) as u64)).unwrap());
    resign(&mut f.policy.intermediates[0], &f.root_key);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &opts)
            .is_err()
    );
    let mut f = Fixture::new();
    let mut model = trust::certificate(&f.claim.model_certificate).unwrap();
    model.tbs_certificate.validity.not_before =
        Time::from(UtcTime::from_unix_duration(Duration::from_secs((NOW + 1) as u64)).unwrap());
    resign(&mut model, &f.inter_key);
    f.claim.model_certificate = model.to_der().unwrap();
    f.policy.approved_models = vec![sha256(&f.claim.model_certificate)];
    let mut opts = options(&f);
    opts.model_expiry_exception = Some(trust::ModelExpiryException {
        certificate_sha256: sha256(&f.claim.model_certificate),
        reason: "Synthetic exact model only".into(),
    });
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &opts)
            .is_err()
    );
}
#[test]
fn enrollment_hmac_export_and_new_full_connect_preserve_opaque_authorized_ids() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let first_secret = f.authenticate(&pending);
    let mut session = pending
        .finish_with_options(&f.claim, &f.policy, &options(&f))
        .unwrap();
    let device_nonce = [0x62; 32];
    let id = session.enrollment_id(&device_nonce).unwrap();
    assert_eq!(
        id,
        sdcp::hmac(&first_secret, &[b"enroll\0", &device_nonce]).unwrap()
    );
    assert_eq!(session.enrollment_id(&[0; 32]), Err(Error::Replay));
    assert_eq!(&*session.application_secret().unwrap(), &first_secret);
    session.suspend();
    assert!(session.application_secret().is_err());
    assert!(session.enrollment_id(&device_nonce).is_err());
    let pending = PendingConnect::new().unwrap();
    let second_secret = f.authenticate(&pending);
    assert_ne!(first_secret, second_secret);
    let mut resumed = pending
        .finish_with_options(&f.claim, &f.policy, &options(&f))
        .unwrap();
    authorize(&mut resumed, &[id]);
    let challenge = resumed.begin_identify().unwrap();
    let mac = sdcp::hmac(&second_secret, &[b"identify\0", &challenge, &id]).unwrap();
    assert_eq!(resumed.finish_identify(&id, &mac), Ok(id));
    assert_eq!(resumed.finish_identify(&id, &mac), Err(Error::Replay));
}
#[test]
fn zero_nonce_compatibility_is_explicit_and_default_remains_fresh() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let id = [0x37; 32];
    authorize(&mut session, &[id]);
    let fresh = session.begin_identify().unwrap();
    assert_ne!(fresh, [0; 32]);
    session.cancel_identify();
    let zero = session
        .begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired)
        .unwrap();
    assert_eq!(zero, [0; 32]);
    let mac = sdcp::hmac(&secret, &[b"identify\0", &zero, &id]).unwrap();
    assert_eq!(session.finish_identify(&id, &mac), Ok(id));
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Replay));
    assert_eq!(
        session.begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired),
        Err(Error::Replay)
    );
    let fresh = session.begin_identify().unwrap();
    assert_ne!(fresh, [0; 32]);
    assert_eq!(session.finish_identify(&id, &mac), Err(Error::Mac));
}
#[test]
fn unsupported_delta_scoped_indirect_and_critical_crls_are_rejected() {
    let f = Fixture::new();
    let good = options(&f).crls.remove(1);
    for (oid, critical) in [
        ("2.5.29.27", false),
        ("2.5.29.28", false),
        ("2.5.29.27", true),
        ("2.5.29.28", true),
        ("1.2.3.4.987", true),
    ] {
        let mut crl = good.clone();
        crl.tbs_cert_list.crl_extensions = Some(vec![Extension {
            extn_id: ObjectIdentifier::new_unwrap(oid),
            critical,
            extn_value: OctetString::new(vec![5, 0]).unwrap(),
        }]);
        let signature: Signature = SigningKey::from(&f.inter_key)
            .sign_prehash(&sha256(&crl.tbs_cert_list.to_der().unwrap()))
            .unwrap();
        crl.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        assert_eq!(
            trust::verify_crl(&crl, &f.policy.intermediates[0], NOW),
            Err(Error::Revocation)
        );
    }
}

#[test]
fn zero_nonce_cancel_consumes_one_attempt_and_fresh_rekey_rejects_old_mac() {
    let mut f = Fixture::new();
    let pending = PendingConnect::new().unwrap();
    let first = f.authenticate(&pending);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    let id = [0x43; 32];
    authorize(&mut session, &[id]);
    session
        .begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired)
        .unwrap();
    let old_mac = sdcp::hmac(&first, &[b"identify\0", &[0; 32], &id]).unwrap();
    session.cancel_identify();
    assert_eq!(
        session.begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired),
        Err(Error::Replay)
    );
    session.suspend();
    let pending = PendingConnect::new().unwrap();
    let second = f.authenticate(&pending);
    assert_ne!(first, second);
    let mut session = pending.finish(&f.claim, &f.policy).unwrap();
    authorize(&mut session, &[id]);
    assert_eq!(
        session
            .begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired)
            .unwrap(),
        [0; 32]
    );
    assert_eq!(session.finish_identify(&id, &old_mac), Err(Error::Mac));
    assert_eq!(
        session.begin_identify_with_mode(sdcp::NonceMode::ZeroFirmwareRequired),
        Err(Error::Replay)
    );
}

fn resign_crl(crl: &mut x509_cert::crl::CertificateList, key: &SecretKey) {
    let signature: Signature = SigningKey::from(key)
        .sign_prehash(&sha256(&crl.tbs_cert_list.to_der().unwrap()))
        .unwrap();
    crl.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
}
#[test]
fn signed_crl_profile_negative_cases_are_independent_of_invalid_signatures() {
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
    let f = Fixture::new();
    let good = options(&f).crls.remove(1);
    let issuer = &f.policy.intermediates[0];
    let reject = |bad: &x509_cert::crl::CertificateList, ca: &Certificate| {
        assert_eq!(trust::verify_crl(bad, ca, NOW), Err(Error::Revocation));
    };
    let mut bad = good.clone();
    bad.tbs_cert_list.next_update = None;
    resign_crl(&mut bad, &f.inter_key);
    reject(&bad, issuer);
    let mut bad = good.clone();
    bad.tbs_cert_list.next_update = Some(bad.tbs_cert_list.this_update);
    resign_crl(&mut bad, &f.inter_key);
    reject(&bad, issuer);
    let entry = x509_cert::crl::RevokedCert {
        serial_number: 77u32.into(),
        revocation_date: good.tbs_cert_list.this_update,
        crl_entry_extensions: None,
    };
    let mut bad = good.clone();
    bad.tbs_cert_list.revoked_certificates = Some(vec![entry.clone(), entry.clone()]);
    resign_crl(&mut bad, &f.inter_key);
    reject(&bad, issuer);
    for (oid, critical) in [("2.5.29.29", false), ("1.2.3.4.987", true)] {
        let mut entry = entry.clone();
        entry.crl_entry_extensions = Some(vec![Extension {
            extn_id: ObjectIdentifier::new_unwrap(oid),
            critical,
            extn_value: OctetString::new(vec![5, 0]).unwrap(),
        }]);
        let mut bad = good.clone();
        bad.tbs_cert_list.revoked_certificates = Some(vec![entry]);
        resign_crl(&mut bad, &f.inter_key);
        reject(&bad, issuer);
    }
    let mut issuer_ski = issuer.clone();
    issuer_ski
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(
            SubjectKeyIdentifier(OctetString::new(vec![0x12; 20]).unwrap())
                .to_extension(&issuer_ski.tbs_certificate.subject, &[])
                .unwrap(),
        );
    resign(&mut issuer_ski, &f.root_key);
    let mut bad = good.clone();
    bad.tbs_cert_list.crl_extensions = Some(vec![
        AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(vec![0x13; 20]).unwrap()),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        }
        .to_extension(&issuer_ski.tbs_certificate.subject, &[])
        .unwrap(),
    ]);
    resign_crl(&mut bad, &f.inter_key);
    reject(&bad, &issuer_ski);
    // Matching AKI/SKI proves the negative above is not rejected merely because
    // the fixture lacks the issuer key-identifier extension.
    bad.tbs_cert_list.crl_extensions = Some(vec![
        AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(vec![0x12; 20]).unwrap()),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        }
        .to_extension(&issuer_ski.tbs_certificate.subject, &[])
        .unwrap(),
    ]);
    resign_crl(&mut bad, &f.inter_key);
    assert_eq!(trust::verify_crl(&bad, &issuer_ski, NOW), Ok(()));
    let mut no_crl_sign = issuer.clone();
    no_crl_sign
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.15"));
    no_crl_sign
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(
            KeyUsage(KeyUsages::KeyCertSign.into())
                .to_extension(&no_crl_sign.tbs_certificate.subject, &[])
                .unwrap(),
        );
    resign(&mut no_crl_sign, &f.root_key);
    reject(&good, &no_crl_sign);
    let mut bad = good.clone();
    bad.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    // Sign with the OUTER SHA384 algorithm so an implementation that forgets
    // the inner/outer equality check would accept the mathematically valid MAC.
    use sha2::{Digest, Sha384};
    let signature: Signature = SigningKey::from(&f.inter_key)
        .sign_prehash(&Sha384::digest(bad.tbs_cert_list.to_der().unwrap()))
        .unwrap();
    bad.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    reject(&bad, issuer);
    bad.tbs_cert_list.signature = bad.signature_algorithm.clone();
    let signature: Signature = SigningKey::from(&f.inter_key)
        .sign_prehash(&Sha384::digest(bad.tbs_cert_list.to_der().unwrap()))
        .unwrap();
    bad.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    assert_eq!(trust::verify_crl(&bad, issuer, NOW), Ok(()));
}
#[test]
fn stale_extra_crl_p384_model_and_non_sdcp_ca_eku_are_rejected() {
    let mut f = Fixture::new();
    let mut opts = options(&f);
    let mut stale = opts.crls[1].clone();
    stale.tbs_cert_list.next_update = Some(Time::from(
        UtcTime::from_unix_duration(Duration::from_secs((NOW - 1) as u64)).unwrap(),
    ));
    resign_crl(&mut stale, &f.inter_key);
    opts.crls.push(stale);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &opts)
            .is_err()
    );
    let wrong_eku = ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")])
        .to_extension(&f.policy.intermediates[0].tbs_certificate.subject, &[])
        .unwrap();
    f.policy.intermediates[0]
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(wrong_eku);
    resign(&mut f.policy.intermediates[0], &f.root_key);
    assert!(
        f.policy
            .validate_claim_with_options(&f.claim, &options(&f))
            .is_err()
    );
    let f = Fixture::new();
    let mut model = trust::certificate(&f.claim.model_certificate).unwrap();
    let p384key = p384::SecretKey::from_slice(&[7; 48]).unwrap();
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    model
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .parameters =
        Some(Any::encode_from(&ObjectIdentifier::new_unwrap("1.3.132.0.34")).unwrap());
    model
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key =
        BitString::from_bytes(p384key.public_key().to_encoded_point(false).as_bytes()).unwrap();
    resign(&mut model, &f.inter_key);
    assert_eq!(
        trust::verify_model_chain_with_options(
            &model,
            &f.policy.roots,
            &f.policy.intermediates,
            NOW,
            &options(&f)
        ),
        Err(Error::Certificate)
    );
}

fn numbered_crl(
    mut crl: x509_cert::crl::CertificateList,
    key: &SecretKey,
    number: u8,
    this: i64,
    next: i64,
) -> Vec<u8> {
    use der::asn1::Uint;
    use x509_cert::ext::pkix::CrlNumber;
    crl.tbs_cert_list.this_update =
        Time::from(UtcTime::from_unix_duration(Duration::from_secs(this as u64)).unwrap());
    crl.tbs_cert_list.next_update = Some(Time::from(
        UtcTime::from_unix_duration(Duration::from_secs(next as u64)).unwrap(),
    ));
    crl.tbs_cert_list.crl_extensions = Some(vec![
        CrlNumber(Uint::new(&[number]).unwrap())
            .to_extension(&crl.tbs_cert_list.issuer, &[])
            .unwrap(),
    ]);
    resign_crl(&mut crl, key);
    crl.to_der().unwrap()
}
// ECDSA (r, n-s) is a genuinely different, valid signature, not a mocked
// digest or a re-signed TBS. One of these two encodings necessarily has high S.
fn alternate_crl_signature(bytes: &[u8]) -> Vec<u8> {
    let mut crl = trust::crl(bytes).unwrap();
    let signature = Signature::from_der(crl.signature.as_bytes().unwrap()).unwrap();
    let (r, s) = signature.split_scalars();
    let alternate = Signature::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();
    assert_ne!(signature.to_der().as_bytes(), alternate.to_der().as_bytes());
    assert_ne!(
        signature.normalize_s().is_some(),
        alternate.normalize_s().is_some()
    );
    crl.signature = BitString::from_bytes(alternate.to_der().as_bytes()).unwrap();
    let encoded = crl.to_der().unwrap();
    assert_ne!(bytes, encoded);
    assert_eq!(
        trust::crl_tbs_sha256(&trust::crl(bytes).unwrap()).unwrap(),
        trust::crl_tbs_sha256(&crl).unwrap()
    );
    encoded
}
fn runtime_fixture(
    f: &Fixture,
    number: u8,
    this: i64,
    next: i64,
) -> (Vec<u8>, std::collections::HashMap<String, Vec<u8>>) {
    let old = options(f);
    let root_der = f.policy.roots[0].to_der().unwrap();
    let intermediate_der = f.policy.intermediates[0].to_der().unwrap();
    let hex = |data: &[u8]| data.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let cfg = serde_json::json!({"version":1,
        "roots":[{"file":"root.der","sha256":hex(&sha256(&root_der))}],
        "intermediates":[{"file":"inter.der","sha256":hex(&sha256(&intermediate_der))}],
        "crls":[
            {"file":"root.crl","issuer_certificate_sha256":hex(&sha256(&root_der)), "minimum_crl_number":"01", "download_url":"https://www.microsoft.com/pkiops/crl/root.crl"},
            {"file":"inter.crl","issuer_certificate_sha256":hex(&sha256(&intermediate_der)), "minimum_crl_number":"01", "download_url":"https://www.microsoft.com/pkiops/crl/inter.crl"}],
        "approved_models":[hex(&sha256(&f.claim.model_certificate))],"approved_firmware":[hex(&f.claim.firmware_hash)],
        "model_expiry_exception":null,"zero_nonce_firmware_fallback":null});
    let files = std::collections::HashMap::from([
        ("root.der".into(), root_der),
        ("inter.der".into(), intermediate_der),
        (
            "root.crl".into(),
            numbered_crl(old.crls[0].clone(), &f.root_key, number, this, next),
        ),
        (
            "inter.crl".into(),
            numbered_crl(old.crls[1].clone(), &f.inter_key, number, this, next),
        ),
    ]);
    (serde_json::to_vec(&cfg).unwrap(), files)
}
#[test]
fn operation_time_crl_reload_accepts_newer_after_old_nextupdate_and_rejects_rollback() {
    use egis_offline_core::policy::RuntimePolicy;
    let mut f = Fixture::new();
    let (json, old) = runtime_fixture(&f, 1, NOW - 500, NOW + 500);
    let policy = RuntimePolicy::parse_with(&json, |name, _| Ok(old[name].clone())).unwrap();
    let error = policy.at(NOW + 501).err().unwrap();
    assert!(format!("{error:?}").contains("nextUpdate"));
    let (_, new) = runtime_fixture(&f, 2, NOW + 300, NOW + 900);
    let (trust, opts) = policy
        .at_with(NOW + 501, |name, _| Ok(new[name].clone()))
        .unwrap();
    assert!(opts.require_crl);
    assert_eq!(trust.validate_claim_with_options(&f.claim, &opts), Ok(()));
    let pending = PendingConnect::new().unwrap();
    let secret = f.authenticate(&pending);
    let mut session = pending
        .finish_with_options(&f.claim, &trust, &opts)
        .unwrap();
    let id = [9; 32];
    authorize(&mut session, &[id]);
    let nonce = session.begin_identify().unwrap();
    let mac = sdcp::hmac(&secret, &[b"identify\0", &nonce, &id]).unwrap();
    assert_eq!(session.finish_identify(&id, &mac), Ok(id));
    // Both old CRLs are still fresh at this timestamp: only CRL Number catches
    // a signed replay, independently of expiry/signature validation.
    assert!(
        format!(
            "{:?}",
            policy
                .at_with(NOW + 400, |name, _| Ok(old[name].clone()))
                .err()
                .unwrap()
        )
        .contains("rollback")
    );
    let (_, equivocation) = runtime_fixture(&f, 2, NOW + 301, NOW + 901);
    assert!(
        format!(
            "{:?}",
            policy
                .at_with(NOW + 501, |name, _| Ok(equivocation[name].clone()))
                .err()
                .unwrap()
        )
        .contains("equivocation")
    );
    let policy = RuntimePolicy::parse_with(&json, |name, _| Ok(old[name].clone())).unwrap();
    let mut mixed = new.clone();
    mixed.insert("inter.crl".into(), old["inter.crl"].clone());
    assert!(
        policy
            .at_with(NOW + 501, |name, _| Ok(mixed[name].clone()))
            .is_err()
    );
    // A failed coherent-set check cannot advance only the first issuer's state.
    assert!(policy.at(NOW).is_ok());
}
#[test]
fn production_crl_refresh_is_atomic_serialized_and_reloadable_in_disposable_root_namespace() {
    use egis_offline_core::policy::RuntimePolicy;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if std::env::var_os("EGIS_DISPOSABLE_CRL_TEST").is_none() {
        let executable = std::env::current_exe().unwrap();
        let status = std::process::Command::new("/usr/bin/bwrap").args([
            "--ro-bind", "/", "/", "--tmpfs", "/etc", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc",
            "--unshare-user", "--uid", "0", "--gid", "0", "--unshare-net", "--unshare-pid", "--new-session", "--die-with-parent", "--setenv", "EGIS_DISPOSABLE_CRL_TEST", "1",
        ]).arg("--ro-bind").arg(&executable).arg(&executable)
        .args(["/bin/sh", "-c", "umask 077; exec \"$@\"", "egis-crl-refresh-test"])
        .arg(&executable).args([
            "--exact", "production_crl_refresh_is_atomic_serialized_and_reloadable_in_disposable_root_namespace", "--nocapture",
        ]).status().unwrap();
        assert!(status.success());
        return;
    }
    // UID 0 exists only in this user's disposable namespace; host /etc is hidden.
    // The isolated launcher reproduces packaged UMask=0077 before exec; no
    // other tests or host processes share its modified umask.
    let directory = std::path::Path::new("/etc/egis-fingerprint");
    std::fs::create_dir(directory).unwrap();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let f = Fixture::new();
    let (json, old) = runtime_fixture(&f, 1, NOW - 500, NOW + 500);
    std::fs::write(directory.join("policy.json"), &json).unwrap();
    for (name, data) in &old {
        std::fs::write(directory.join(name), data).unwrap();
    }
    let path = directory.join("policy.json");
    let mut fallback: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let evidence = b"TEST ONLY same finger: fresh MAC failure, zero mode new key succeeds";
    let evidence_hash: String = sha256(evidence)
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect();
    fallback["zero_nonce_firmware_fallback"] = serde_json::json!({"reason":"TEST ONLY measured firmware limitation", "hardware_evidence":{"file":"nonce-evidence.txt", "sha256":evidence_hash}});
    std::fs::write(directory.join("nonce-evidence.txt"), evidence).unwrap();
    std::fs::write(&path, serde_json::to_vec(&fallback).unwrap()).unwrap();
    let compatibility = RuntimePolicy::load(&path).unwrap();
    assert_eq!(
        compatibility.nonce_mode(),
        sdcp::NonceMode::ZeroFirmwareRequired
    );
    assert!(
        compatibility
            .nonce_fallback_reason()
            .unwrap()
            .contains("nonce-evidence.txt")
    );
    std::fs::set_permissions(
        directory.join("nonce-evidence.txt"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    std::fs::set_permissions(
        directory.join("nonce-evidence.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(directory.join("nonce-evidence.txt"), b"tampered evidence").unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    std::fs::write(&path, &json).unwrap();
    let policy = RuntimePolicy::load(&path).unwrap();
    assert!(policy.at(NOW + 501).is_err());
    let (_, new) = runtime_fixture(&f, 2, NOW + 300, NOW + 900);
    // Issuers refresh independently: a bad intermediate cannot discard a valid root update.
    let mut bad = new.clone();
    // An on-path sender can install the alternate ECDSA signature without a
    // CA key. A later canonical fetch must leave those cached bytes unchanged.
    let mut cached_new = new.clone();
    cached_new.insert("root.crl".into(), alternate_crl_signature(&new["root.crl"]));
    bad.insert("root.crl".into(), cached_new["root.crl"].clone());
    let b = bad.get_mut("inter.crl").unwrap();
    let n = b.len();
    b[n - 1] ^= 1;
    assert!(
        policy
            .refresh_with(NOW + 501, |url| Ok(
                bad[url.rsplit('/').next().unwrap()].clone()
            ))
            .is_err()
    );
    assert_eq!(
        std::fs::read(directory.join("root.crl")).unwrap(),
        cached_new["root.crl"]
    );
    assert_eq!(
        std::fs::read(directory.join("inter.crl")).unwrap(),
        old["inter.crl"]
    );
    let floor = directory.join(".crl-high-water.json");
    assert_eq!(
        std::fs::metadata(&floor).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    let other_policy = RuntimePolicy::load(&path).unwrap();
    let other_gate = gate.clone();
    let cloned = new.clone();
    let first = std::thread::spawn(move || {
        policy.refresh_with(NOW + 501, |url| {
            if url.ends_with("root.crl") {
                other_gate.wait();
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(cloned[url.rsplit('/').next().unwrap()].clone())
        })
    });
    gate.wait();
    assert!(
        other_policy
            .refresh_with(NOW + 501, |url| Ok(
                new[url.rsplit('/').next().unwrap()].clone()
            ))
            .is_err()
    );
    let statuses = first.join().unwrap().unwrap();
    assert!(
        !statuses
            .iter()
            .find(|s| s.file == "root.crl")
            .unwrap()
            .changed
    );
    assert!(
        statuses
            .iter()
            .find(|s| s.file == "inter.crl")
            .unwrap()
            .changed
    );
    let (trust, opts) = other_policy.at(NOW + 501).unwrap();
    assert_eq!(trust.validate_claim_with_options(&f.claim, &opts), Ok(()));
    assert!(
        other_policy
            .refresh_with(NOW + 400, |url| Ok(
                old[url.rsplit('/').next().unwrap()].clone()
            ))
            .is_err()
    );
    for name in ["root.crl", "inter.crl"] {
        let crl = directory.join(name);
        assert_eq!(std::fs::read(&crl).unwrap(), cached_new[name]);
        let metadata = std::fs::metadata(&crl).unwrap();
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
    }
    for name in [
        "policy.json",
        "nonce-evidence.txt",
        ".crl-refresh.lock",
        ".crl-high-water.json",
    ] {
        assert_eq!(
            std::fs::metadata(directory.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let same = other_policy
        .refresh_with(NOW + 501, |url| {
            Ok(new[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap();
    assert!(same.iter().all(|s| !s.changed));
    assert_eq!(
        std::fs::read(directory.join("root.crl")).unwrap(),
        cached_new["root.crl"]
    );
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    std::fs::write(directory.join("root.crl"), &new["root.crl"]).unwrap();
    other_policy.at(NOW + 501).unwrap();
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    // Same-number different signed TBS is still equivocation after restart.
    let (_, different_tbs) = runtime_fixture(&f, 2, NOW + 301, NOW + 901);
    std::fs::write(directory.join("root.crl"), &different_tbs["root.crl"]).unwrap();
    let error = RuntimePolicy::load(&path).err().unwrap();
    assert!(format!("{error:?}").contains("equivocation"));
    std::fs::write(directory.join("root.crl"), &new["root.crl"]).unwrap();
    // A restart retains each issuer's authenticated CRL number even while the
    // replayed cache is correctly signed and still temporally valid.
    std::fs::write(directory.join("root.crl"), &old["root.crl"]).unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    let repair = RuntimePolicy::load_for_refresh(&path).unwrap();
    assert!(repair.at(NOW + 400).is_err());
    let repaired = repair
        .refresh_with(NOW + 501, |url| {
            Ok(new[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap();
    assert!(
        repaired
            .iter()
            .find(|s| s.file == "root.crl")
            .unwrap()
            .changed
    );
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    // Missing/corrupt cache can be repaired, but authentication remains closed.
    std::fs::write(directory.join("inter.crl"), b"corrupt cache").unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    let repair = RuntimePolicy::load_for_refresh(&path).unwrap();
    assert!(repair.at(NOW + 501).is_err());
    repair
        .refresh_with(NOW + 501, |url| {
            Ok(new[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap();
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    std::fs::remove_file(directory.join("root.crl")).unwrap();
    let repair = RuntimePolicy::load_for_refresh(&path).unwrap();
    assert!(repair.at(NOW + 501).is_err());
    // A missing cache must not discard the durable floor: a signed lower
    // number remains unacceptable to the maintenance-only loader.
    let error = repair
        .refresh_with(NOW + 400, |url| {
            Ok(old[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap_err();
    assert!(format!("{error:?}").contains("rollback"));
    repair
        .refresh_with(NOW + 501, |url| {
            Ok(new[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap();
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    // Force cache rename failure after the next durable floor is committed.
    // This is the state left by interruption between floor and cache writes.
    let (_, newest) = runtime_fixture(&f, 3, NOW + 400, NOW + 1000);
    std::fs::remove_file(directory.join("root.crl")).unwrap();
    std::fs::create_dir(directory.join("root.crl")).unwrap();
    let error = repair
        .refresh_with(NOW + 501, |url| {
            Ok(newest[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap_err();
    assert!(format!("{error:?}").contains("atomic rename"));
    // The second issuer still updates despite the first issuer's write failure.
    assert_eq!(
        std::fs::read(directory.join("inter.crl")).unwrap(),
        newest["inter.crl"]
    );
    std::fs::remove_dir(directory.join("root.crl")).unwrap();
    let repair = RuntimePolicy::load_for_refresh(&path).unwrap();
    let error = repair
        .refresh_with(NOW + 501, |url| {
            Ok(new[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap_err();
    assert!(format!("{error:?}").contains("rollback"));
    repair
        .refresh_with(NOW + 501, |url| {
            Ok(newest[url.rsplit('/').next().unwrap()].clone())
        })
        .unwrap();
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    // Insecure/corrupt durable state must fail closed in both loaders. Never
    // silently erase it to make a damaged cache repairable.
    let durable_bytes = std::fs::read(&floor).unwrap();
    std::fs::set_permissions(&floor, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    assert!(RuntimePolicy::load_for_refresh(&path).is_err());
    std::fs::set_permissions(&floor, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&floor, b"corrupt floor").unwrap();
    assert!(RuntimePolicy::load(&path).is_err());
    assert!(RuntimePolicy::load_for_refresh(&path).is_err());
    std::fs::write(&floor, durable_bytes).unwrap();
    RuntimePolicy::load(&path).unwrap().at(NOW + 501).unwrap();
    assert!(std::fs::read_dir(directory).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".egis-crl-")
    }));
}
