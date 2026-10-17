// SPDX-License-Identifier: LGPL-2.1-or-later
// Microsoft published certificates/CRLs; Joshua Grisham's Egis capture.
use egis_offline_core::{
    Error, policy::RuntimePolicy, protocol::ConnectResponse, sdcp::sha256, trust,
};
use std::path::Path;
const NOW: i64 = 1_791_936_000;
fn policy(bytes: &[u8]) -> Result<RuntimePolicy, Error> {
    RuntimePolicy::parse_with(bytes, |name, max| {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../policy")
            .join(name);
        let data = std::fs::read(p).map_err(|_| Error::TrustPolicy)?;
        if data.len() > max {
            return Err(Error::TrustPolicy);
        }
        Ok(data)
    })
}
#[test]
fn microsoft_cached_crls_have_verified_signatures_and_explicit_freshness() {
    let p = policy(include_bytes!("../../policy/policy.json")).unwrap();
    // Host firmware remains unapproved until the attended session.
    let (strict, options) = p.at(NOW).unwrap();
    let claim = ConnectResponse::parse(include_bytes!("../fixtures/recorded-connect.bin")).unwrap();
    assert_eq!(
        strict.validate_claim_with_options(&claim, &options),
        Err(Error::Firmware)
    );
    let mut oracle = strict;
    oracle.approved_firmware = vec![claim.firmware_hash]; // test-only, never deployed.
    assert_eq!(oracle.validate_claim_with_options(&claim, &options), Ok(()));
    assert_eq!(oracle.validate_claim(&claim), Err(Error::Certificate));
    for crl in &options.crls {
        println!(
            "CRL issuer={} thisUpdate={} nextUpdate={}",
            crl.tbs_cert_list.issuer,
            crl.tbs_cert_list.this_update.to_unix_duration().as_secs(),
            crl.tbs_cert_list
                .next_update
                .unwrap()
                .to_unix_duration()
                .as_secs()
        );
    }
    let mut corrupted = claim.clone();
    corrupted.model_certificate[100] ^= 1;
    oracle
        .approved_models
        .push(sha256(&corrupted.model_certificate));
    assert!(
        oracle
            .validate_claim_with_options(&corrupted, &options)
            .is_err()
    );
    let mut forged = claim.clone();
    let last = forged.model_certificate.len() - 1;
    forged.model_certificate[last] ^= 1;
    oracle
        .approved_models
        .push(sha256(&forged.model_certificate));
    let mut forged_exception = options.clone();
    forged_exception
        .model_expiry_exception
        .as_mut()
        .unwrap()
        .certificate_sha256 = sha256(&forged.model_certificate);
    assert_eq!(
        oracle.validate_claim_with_options(&forged, &forged_exception),
        Err(Error::Certificate)
    );
    let mut unrelated = options.clone();
    unrelated
        .model_expiry_exception
        .as_mut()
        .unwrap()
        .certificate_sha256 = [0x42; 32];
    assert_eq!(
        oracle.validate_claim_with_options(&claim, &unrelated),
        Err(Error::Certificate)
    );
}
#[test]
fn tampered_stale_or_wrong_issuer_cached_crl_fails() {
    let p = policy(include_bytes!("../../policy/policy.json")).unwrap();
    let (strict, options) = p.at(NOW).unwrap();
    let crl = &options.crls[0];
    let issuer = &strict.roots[0];
    assert!(trust::verify_crl(crl, issuer, NOW).is_ok());
    assert_eq!(
        trust::verify_crl(
            crl,
            issuer,
            crl.tbs_cert_list.this_update.to_unix_duration().as_secs() as i64 - 1
        ),
        Err(Error::Revocation)
    );
    assert_eq!(
        trust::verify_crl(
            crl,
            issuer,
            crl.tbs_cert_list
                .next_update
                .unwrap()
                .to_unix_duration()
                .as_secs() as i64
        ),
        Err(Error::Revocation)
    );
    assert_eq!(
        trust::verify_crl(crl, &strict.intermediates[0], NOW),
        Err(Error::Revocation)
    );
    let mut bad = crl.clone();
    bad.tbs_cert_list.this_update = bad.tbs_cert_list.next_update.unwrap();
    assert_eq!(trust::verify_crl(&bad, issuer, NOW), Err(Error::Revocation));
    let mut bad = crl.clone();
    let mut signature = bad.signature.as_bytes().unwrap().to_vec();
    let n = signature.len();
    signature[n - 1] ^= 1;
    bad.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
    assert_eq!(trust::verify_crl(&bad, issuer, NOW), Err(Error::Revocation));
}
#[test]
fn local_policy_rejects_unowned_paths_unknown_fields_bad_pins_and_implicit_compatibility() {
    assert!(
        RuntimePolicy::load(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../policy/policy.json")
                .as_path()
        )
        .is_err()
    );
    let source: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../policy/policy.json")).unwrap();
    let mut value = source.clone();
    value["allow_expired"] = true.into();
    assert!(policy(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = source.clone();
    value["roots"][0]["sha256"] = serde_json::Value::String("00".repeat(32));
    assert!(policy(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = source.clone();
    value["roots"][0]["file"] = "../escape".into();
    assert!(policy(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = source.clone();
    value["crls"] = serde_json::json!([]);
    assert!(policy(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = source.clone();
    value["zero_nonce_firmware_fallback"] =
        serde_json::json!({"reason":"compatibility","hardware_evidence":""});
    assert!(policy(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = source;
    value["zero_nonce_firmware_fallback"] = serde_json::json!({"reason":"TEST ONLY proven challenge ignored","hardware_evidence":{"file":"microsoft/Windows-Hello-2096ADCC-CA-2021.crl","sha256":"e94c6ca22a436d2d910a332d81481d1a1791b0fe13b6ad336275c97d106d343b"}});
    let p = policy(&serde_json::to_vec(&value).unwrap()).unwrap();
    let mut wrong_evidence = value.clone();
    wrong_evidence["zero_nonce_firmware_fallback"]["hardware_evidence"]["sha256"] =
        "00".repeat(32).into();
    assert!(policy(&serde_json::to_vec(&wrong_evidence).unwrap()).is_err());
    let mut escape_evidence = value.clone();
    escape_evidence["zero_nonce_firmware_fallback"]["hardware_evidence"]["file"] =
        "../outside".into();
    assert!(policy(&serde_json::to_vec(&escape_evidence).unwrap()).is_err());
    assert!(
        p.nonce_fallback_reason()
            .unwrap()
            .contains("sha256=e94c6ca")
    );
    assert_eq!(
        p.nonce_mode(),
        egis_offline_core::sdcp::NonceMode::ZeroFirmwareRequired
    );
    assert!(p.nonce_fallback_reason().unwrap().contains("TEST ONLY"));
}

#[test]
fn microsoft_crl_high_s_signature_variant_preserves_signed_identity_and_reload() {
    use der::{Encode, asn1::BitString};
    let json = include_bytes!("../../policy/policy.json");
    let p = policy(json).unwrap();
    let (strict, options) = p.at(NOW).unwrap();
    let mut variants = std::collections::HashMap::new();
    let source: serde_json::Value = serde_json::from_slice(json).unwrap();
    for (index, original) in options.crls.iter().enumerate() {
        let issuer = strict
            .roots
            .iter()
            .chain(&strict.intermediates)
            .find(|cert| cert.tbs_certificate.subject == original.tbs_cert_list.issuer)
            .unwrap();
        // Actual Microsoft-signed CRLs use both supported issuer curves. No
        // issuer key or signing oracle is used: TBS and R remain unchanged.
        macro_rules! signatures {
            ($signature:ty) => {{
                let signature =
                    <$signature>::from_der(original.signature.as_bytes().unwrap()).unwrap();
                let low = signature.normalize_s().unwrap_or(signature);
                let (r, s) = low.split_scalars();
                let high = <$signature>::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();
                assert!(high.normalize_s().is_some());
                assert_eq!(high.normalize_s().unwrap(), low);
                let alternate = if signature == low { high } else { low };
                (
                    low.to_der().as_bytes().to_vec(),
                    high.to_der().as_bytes().to_vec(),
                    alternate.to_der().as_bytes().to_vec(),
                )
            }};
        }
        let curve = issuer
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .decode_as::<der::asn1::ObjectIdentifier>()
            .unwrap();
        let (low, high, alternate) = match curve.to_string().as_str() {
            "1.2.840.10045.3.1.7" => signatures!(p256::ecdsa::Signature),
            "1.3.132.0.34" => signatures!(p384::ecdsa::Signature),
            _ => panic!("unexpected pinned issuer curve {curve}"),
        };
        let mut changed = original.clone();
        for variant in [&low, &high] {
            changed.signature = BitString::from_bytes(variant).unwrap();
            assert_eq!(trust::verify_crl(&changed, issuer, NOW), Ok(()));
            assert_eq!(
                trust::crl_number(&changed).unwrap(),
                trust::crl_number(original).unwrap()
            );
            assert_eq!(
                trust::crl_tbs_sha256(&changed).unwrap(),
                trust::crl_tbs_sha256(original).unwrap()
            );
        }
        changed.signature = BitString::from_bytes(&alternate).unwrap();
        let bytes = changed.to_der().unwrap();
        assert_ne!(bytes, original.to_der().unwrap());
        variants.insert(
            source["crls"][index]["file"].as_str().unwrap().to_owned(),
            bytes,
        );
    }
    // A warm operation accepts both signature representations without treating
    // them as same-number equivocation. Genuine signed contents stay enforced.
    p.at_with(NOW, |name, _| Ok(variants[name].clone()))
        .unwrap();
    p.at(NOW).unwrap();
}
