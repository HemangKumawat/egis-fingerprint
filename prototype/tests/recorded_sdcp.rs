// SPDX-License-Identifier: LGPL-2.1-or-later
// Captured protocol: Joshua Grisham, libfprint !547 test egismoc:40.
// Bundled certificates are upstream REFERENCE fixtures, not production policy.
use der::DecodePem;
use egis_offline_core::sdcp::sha256;
use egis_offline_core::{Error, protocol::ConnectResponse, sdcp::TrustPolicy};
use x509_cert::Certificate;

#[test]
fn parses_recorded_sdcp_claim_and_rejects_expired_factory_certificate() {
    let claim = ConnectResponse::parse(include_bytes!("../fixtures/recorded-connect.bin")).unwrap();
    assert_eq!(claim.model_certificate.len(), 807);
    assert_eq!(
        claim.model_certificate,
        include_bytes!("../fixtures/recorded-model-cert.der")
    );
    assert_eq!(claim.device_key[0], 4);
    assert_eq!(claim.firmware_key[0], 4);
    let policy = TrustPolicy {
        roots: vec![
            Certificate::from_pem(include_bytes!(
                "../fixtures/Microsoft ECC Devices Root Certificate Authority 2017.pem"
            ))
            .unwrap(),
        ],
        intermediates: vec![
            Certificate::from_pem(include_bytes!(
                "../fixtures/Windows Hello Secure Devices PCA 2018.pem"
            ))
            .unwrap(),
            Certificate::from_pem(include_bytes!(
                "../fixtures/Windows Hello 2096ADCC CA 2021.pem"
            ))
            .unwrap(),
        ],
        // Test-only approval: not a statement that the vendor model/firmware is safe.
        approved_models: vec![sha256(&claim.model_certificate)],
        approved_firmware: vec![claim.firmware_hash],
        validation_time: 1791936000, // 2026-10-14 UTC, policy API takes evidence time.
    };
    assert_eq!(policy.validate_claim(&claim), Err(Error::Certificate));
    println!(
        "captured factory model cert expired 2023-04-04; current-time strict validation rejects it"
    );
    let mut historical = policy;
    historical.validation_time = 1677628800; // 2023-03-01, within leaf validity; test only.
    assert_eq!(historical.validate_claim(&claim), Ok(()));
    println!(
        "historical-time captured claim validates model→device→firmware signatures with raw C0 01 prefix"
    );
    let mut corrupt = claim.clone();
    corrupt.model_signature[0] ^= 1;
    assert_eq!(historical.validate_claim(&corrupt), Err(Error::Signature));
    let mut corrupt = claim.clone();
    corrupt.device_signature[0] ^= 1;
    assert_eq!(historical.validate_claim(&corrupt), Err(Error::Signature));
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}
/// The private key is Microsoft's PUBLIC SDCP example and libfprint's emulation
/// fixture, never a vendor/device or production host key. Expected MACs/IDs come
/// directly from Joshua Grisham's recorded USB frames, not a synthetic signer.
#[test]
fn recorded_connect_enroll_and_identify_macs_match_published_example_host_key() {
    use egis_offline_core::{protocol, sdcp};
    let frames: Vec<_> = include_str!("../fixtures/recorded-frames.txt")
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let tag = fields.next()?;
            let kind = fields.next()?;
            let data = unhex(fields.next()?);
            tag.starts_with("egismoc:").then_some((tag, kind, data))
        })
        .collect();
    let frame = |tag| &frames.iter().find(|v| v.0 == tag).unwrap().2;
    let command = &frame("egismoc:37")[14..];
    assert_eq!(protocol::command(command).unwrap(), *frame("egismoc:37"));
    let host_random = unhex("d877403abe82f4d97e1448c5052d83a532a45e56ef049cbbf981137520e713bf");
    let host_key = p256::SecretKey::from_slice(&unhex(
        "8400ed14579cdf11586477e836e8cb52708441c1c2a447c218c5bbc2d118fbc7",
    ))
    .unwrap();
    assert_eq!(&command[8..40], &host_random);
    assert_eq!(&command[40..105], &sdcp::public_bytes(&host_key).unwrap());
    let claim = ConnectResponse::parse(frame("egismoc:40")).unwrap();
    let firmware = p256::PublicKey::from_sec1_bytes(&claim.firmware_key).unwrap();
    let shared = p256::ecdh::diffie_hellman(host_key.to_nonzero_scalar(), firmware.as_affine());
    let master = sdcp::kdf(
        shared.raw_secret_bytes(),
        b"master secret\0",
        &[&host_random[..], &claim.random].concat(),
        32,
    )
    .unwrap();
    let keys = sdcp::kdf(&master, b"application keys\0", &[], 64).unwrap();
    let secret = &keys[..32];
    assert_eq!(
        sdcp::hmac(secret, &[b"connect\0", &sdcp::sha256(&claim.claim())]).unwrap(),
        claim.mac
    );
    let mut altered_claim = claim.clone();
    altered_claim.firmware_hash[0] ^= 1;
    assert_ne!(
        sdcp::hmac(
            secret,
            &[b"connect\0", &sdcp::sha256(&altered_claim.claim())]
        )
        .unwrap(),
        claim.mac
    );
    let mut enroll_nonce = None;
    let mut enroll_count = 0;
    let mut identify_count = 0;
    for (i, (tag, kind, bytes)) in frames.iter().enumerate() {
        if *kind != "command" {
            continue;
        }
        let body = &bytes[14..];
        assert_eq!(protocol::command(body).unwrap(), *bytes);
        if body.starts_with(&[0x50, 0x16, 1, 0, 0, 0, 0x20]) {
            let response = protocol::response(&frames[i + 1].2).unwrap();
            assert_eq!(response.status, 0x9000);
            enroll_nonce = Some(response.body.to_vec());
        }
        if body.starts_with(&[0x50, 0x16, 3, 0, 0, 0, 0x20]) {
            assert_eq!(
                &body[7..39],
                &sdcp::hmac(secret, &[b"enroll\0", enroll_nonce.as_ref().unwrap()]).unwrap(),
                "{tag}"
            );
            assert!(["egismoc:393", "egismoc:765"].contains(tag));
            enroll_count += 1;
        }
        if body.starts_with(&[0x50, 0x17, 3, 0, 0]) {
            let response = protocol::response(&frames[i + 1].2).unwrap();
            if response.status == 0x9000 {
                let payload = response.body;
                if payload.len() == 64 {
                    let (recorded_mac, id) = payload.split_at(32);
                    assert_eq!(
                        recorded_mac,
                        &sdcp::hmac(secret, &[b"identify\0", &body[7..39], id]).unwrap(),
                        "{tag}"
                    );
                    let mut wrong_id = id.to_vec();
                    wrong_id[0] ^= 1;
                    assert_ne!(
                        recorded_mac,
                        &sdcp::hmac(secret, &[b"identify\0", &body[7..39], &wrong_id]).unwrap()
                    );
                    assert!(["egismoc:423", "egismoc:449", "egismoc:475"].contains(tag));
                    identify_count += 1;
                }
            }
        }
    }
    assert_eq!((enroll_count, identify_count), (2, 3));
}
