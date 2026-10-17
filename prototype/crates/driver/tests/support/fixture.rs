// SPDX-License-Identifier: LGPL-2.1-or-later
// Synthetic security fixtures based on this project's core SDCP tests.
// Credits: Microsoft SDCP (MIT), Joshua Grisham and Benjamin Berg.
// None of these generated keys/certificates are production trust anchors.
use der::{
    Encode,
    asn1::{Any, BitString, ObjectIdentifier, UtcTime},
};
use egis_offline_core::{
    protocol::{self, ConnectResponse},
    sdcp::{self, TrustPolicy, sha256},
    trust,
};
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
};
use std::{str::FromStr, time::Duration};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    ext::{
        AsExtension,
        pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
    },
    name::Name,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};
pub const NOW: i64 = 1_790_000_000;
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

pub struct Fixture {
    pub policy: TrustPolicy,
    claim: ConnectResponse,
    firmware: SecretKey,
    root: Certificate,
    root_key: SecretKey,
    model: SecretKey,
}
impl Clone for Fixture {
    fn clone(&self) -> Self {
        Self {
            policy: TrustPolicy {
                roots: self.policy.roots.clone(),
                intermediates: self.policy.intermediates.clone(),
                approved_models: self.policy.approved_models.clone(),
                approved_firmware: self.policy.approved_firmware.clone(),
                validation_time: self.policy.validation_time,
            },
            claim: self.claim.clone(),
            firmware: self.firmware.clone(),
            root: self.root.clone(),
            root_key: self.root_key.clone(),
            model: self.model.clone(),
        }
    }
}
impl Fixture {
    pub fn new() -> Self {
        let root_key = sdcp::generate_key().unwrap();
        let root = cert(&root_key, "TEST driver root", None, true, 1);
        let model = sdcp::generate_key().unwrap();
        let model_certificate = cert(
            &model,
            "TEST driver model",
            Some((&root, &root_key)),
            false,
            2,
        )
        .to_der()
        .unwrap();
        let device = sdcp::generate_key().unwrap();
        let firmware = sdcp::generate_key().unwrap();
        let device_key = sdcp::public_bytes(&device).unwrap();
        let firmware_key = sdcp::public_bytes(&firmware).unwrap();
        let firmware_hash = sha256(b"driver synthetic firmware");
        let claim = ConnectResponse {
            random: [0x23; 32],
            model_certificate: model_certificate.clone(),
            device_key,
            firmware_key,
            firmware_hash,
            model_signature: sign(&model, &device_key),
            device_signature: sign(
                &device,
                &[&[0xc0, 1][..], &firmware_hash, &firmware_key].concat(),
            ),
            mac: [0; 32],
        };
        Self {
            policy: TrustPolicy {
                roots: vec![root.clone()],
                intermediates: vec![],
                approved_models: vec![sha256(&model_certificate)],
                approved_firmware: vec![firmware_hash],
                validation_time: NOW,
            },
            claim,
            firmware,
            root,
            root_key,
            model,
        }
    }
    pub fn identity(&self) -> egis_driver::Identity {
        egis_driver::Identity {
            device_key: self.claim.device_key,
            firmware_hash: self.claim.firmware_hash,
        }
    }
    /// A separate intermediate permits testing mandatory leaf CRL coverage.
    pub fn add_intermediate_without_leaf_crl(&mut self) {
        let key = sdcp::generate_key().unwrap();
        let intermediate = cert(
            &key,
            "TEST driver intermediate",
            Some((&self.root, &self.root_key)),
            true,
            3,
        );
        let model = cert(
            &self.model,
            "TEST driver model",
            Some((&intermediate, &key)),
            false,
            2,
        )
        .to_der()
        .unwrap();
        self.claim.model_certificate = model.clone();
        self.policy.approved_models = vec![sha256(&model)];
        self.policy.intermediates = vec![intermediate];
    }
    pub fn runtime_policy(&self, zero: bool) -> egis_offline_core::policy::RuntimePolicy {
        let root = self.root.to_der().unwrap();
        let root_hash = hash_string(&root);
        let tbs = x509_cert::crl::TbsCertList {
            version: Version::V2,
            signature: algorithm(),
            issuer: self.root.tbs_certificate.subject.clone(),
            this_update: Time::from(
                UtcTime::from_unix_duration(Duration::from_secs((NOW - 500) as u64)).unwrap(),
            ),
            next_update: Some(Time::from(
                UtcTime::from_unix_duration(Duration::from_secs((NOW + 500) as u64)).unwrap(),
            )),
            revoked_certificates: None,
            crl_extensions: Some(vec![x509_cert::ext::Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.20"),
                critical: false,
                extn_value: der::asn1::OctetString::new(
                    der::asn1::Uint::new(&[1]).unwrap().to_der().unwrap(),
                )
                .unwrap(),
            }]),
        };
        let sig: Signature = SigningKey::from(&self.root_key)
            .sign_prehash(&sha256(&tbs.to_der().unwrap()))
            .unwrap();
        let crl = x509_cert::crl::CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm(),
            signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap();
        let mut files = std::collections::HashMap::from([
            ("root.der".to_owned(), root),
            ("root.crl".to_owned(), crl),
            (
                "evidence.txt".to_owned(),
                b"TEST ONLY: challenge ignored".to_vec(),
            ),
        ]);
        let intermediate_sources = self
            .policy
            .intermediates
            .iter()
            .enumerate()
            .map(|(i, cert)| {
                let file = format!("intermediate{i}.der");
                let bytes = cert.to_der().unwrap();
                let source = serde_json::json!({"file":file,"sha256":hash_string(&bytes)});
                files.insert(file, bytes);
                source
            })
            .collect::<Vec<_>>();
        let fallback = if zero {
            serde_json::json!({"reason":"TEST ONLY firmware ignores challenge", "hardware_evidence":{"file":"evidence.txt","sha256":hash_string(&files["evidence.txt"])}})
        } else {
            serde_json::Value::Null
        };
        let config = serde_json::json!({"version":1,
            "roots":[{"file":"root.der","sha256":root_hash}],
            "intermediates":intermediate_sources,
            "crls":[{"file":"root.crl","issuer_certificate_sha256":root_hash,"minimum_crl_number":"01","download_url":"https://www.microsoft.com/pkiops/crl/test-only.crl"}],
            "approved_models": self.policy.approved_models.iter().map(|s| hex_hash(s)).collect::<Vec<_>>(),
            "approved_firmware":self.policy.approved_firmware.iter().map(|s| hex_hash(s)).collect::<Vec<_>>(),
            "model_expiry_exception":serde_json::Value::Null,
            "zero_nonce_firmware_fallback":fallback});
        egis_offline_core::policy::RuntimePolicy::parse_with(
            &serde_json::to_vec(&config).unwrap(),
            |file, _| Ok(files[file].clone()),
        )
        .unwrap()
    }
    pub fn connect(&mut self, body: &[u8]) -> (Vec<u8>, [u8; 32]) {
        assert_eq!(body.len(), 107);
        let random = &body[8..40];
        assert_ne!(random, &[0; 32]);
        let public = PublicKey::from_sec1_bytes(&body[40..105]).unwrap();
        let agreement =
            p256::ecdh::diffie_hellman(self.firmware.to_nonzero_scalar(), public.as_affine());
        let master = sdcp::kdf(
            agreement.raw_secret_bytes(),
            b"master secret\0",
            &[random, &self.claim.random].concat(),
            32,
        )
        .unwrap();
        let keys = sdcp::kdf(&master, b"application keys\0", &[], 64).unwrap();
        let secret: [u8; 32] = keys[..32].try_into().unwrap();
        self.claim.mac =
            sdcp::hmac(&secret, &[b"connect\0", &sha256(&self.claim.claim())]).unwrap();
        let mut data = vec![0x20];
        data.extend_from_slice(&self.claim.random);
        data.extend_from_slice(&(self.claim.model_certificate.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.claim.claim());
        data.extend_from_slice(&self.claim.mac);
        (response(&data, 0x9000), secret)
    }
}
pub fn response(body: &[u8], status: u16) -> Vec<u8> {
    let mut frame = protocol::command(&[body, &status.to_be_bytes()].concat()).unwrap();
    frame[..4].copy_from_slice(b"SIGE");
    frame[8..10].fill(0);
    let sum = frame
        .chunks(2)
        .map(|w| u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>()
        % 65535;
    frame[8..10].copy_from_slice(&((65535 - sum) as u16).to_be_bytes());
    frame
}

fn hex_hash(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hash_string(bytes: &[u8]) -> String {
    hex_hash(&sha256(bytes))
}
