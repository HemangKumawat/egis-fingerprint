// SPDX-License-Identifier: LGPL-2.1-or-later
// Credits: Microsoft SDCP specification, Joshua Grisham and Benjamin Berg.
// Copyright (C) 2026 Hemang Kumawat. LGPL 2.1 or later; WITHOUT ANY WARRANTY.
//! Authenticated local policy. Production loads accept root-owned, non-writable
//! paths only; packets and cached certificates can never establish trust.
use crate::{
    Error,
    sdcp::{NonceMode, TrustPolicy, sha256},
    trust::{self, ModelExpiryException, ValidationOptions},
};
use der::{DecodePem, Encode};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use x509_cert::Certificate;
const MAX_POLICY: usize = 64 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    file: String,
    sha256: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrlSource {
    file: String,
    minimum_crl_number: String,
    issuer_certificate_sha256: String,
    download_url: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpiryException {
    certificate_sha256: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZeroNonce {
    hardware_evidence: Source,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    roots: Vec<Source>,
    intermediates: Vec<Source>,
    crls: Vec<CrlSource>,
    approved_models: Vec<String>,
    approved_firmware: Vec<String>,
    model_expiry_exception: Option<ExpiryException>,
    zero_nonce_firmware_fallback: Option<ZeroNonce>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Water {
    number: [u8; 20],
    tbs_sha256: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaterFile {
    version: u32,
    issuers: Vec<WaterEntry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaterEntry {
    file: String,
    issuer_certificate_sha256: String,
    number: String,
    tbs_sha256: String,
}
fn hash(value: &str) -> Result<[u8; 32], Error> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::TrustPolicy);
    }
    let mut out = [0; 32];
    for (i, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[i] = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| Error::TrustPolicy)?,
            16,
        )
        .map_err(|_| Error::TrustPolicy)?;
    }
    Ok(out)
}
fn bounded_text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_control())
}
fn safe_relative(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && Path::new(s)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}
fn file_error(path: &Path, step: &str, cause: impl std::fmt::Display) -> Error {
    Error::CrlPolicy {
        file: path.display().to_string(),
        reason: format!("{step}: {cause}"),
    }
}
fn read_owned(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    if !path.is_absolute() {
        return Err(file_error(path, "secure read", "path must be absolute"));
    }
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        if !matches!(component, Component::Normal(_)) {
            return Err(file_error(path, "secure read", "non-normal path component"));
        }
        current.push(component);
        let m = fs::symlink_metadata(&current)
            .map_err(|error| file_error(&current, "secure read metadata", error))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err(file_error(
                &current,
                "secure read ownership",
                "must be root-owned, non-writable and not a symlink",
            ));
        }
    }
    // Linux O_NOFOLLOW: std's custom_flags avoids a C helper or C library binding.
    secure_read_for_owner(path, 0, max)
}
fn read_bounded(mut file: File, path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| file_error(path, "file read", error))?;
    if bytes.len() > max {
        return Err(file_error(
            path,
            "file read",
            format!("exceeds {max} bytes"),
        ));
    }
    Ok(bytes)
}
pub struct RuntimePolicy {
    roots: Vec<Certificate>,
    intermediates: Vec<Certificate>,
    approved_models: Vec<[u8; 32]>,
    approved_firmware: Vec<[u8; 32]>,
    options: ValidationOptions,
    crl_sources: Vec<CrlSource>,
    directory: Option<PathBuf>,
    high_water: Mutex<Vec<Water>>,
    zero_nonce_reason: Option<String>,
}
impl RuntimePolicy {
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::load_mode(path, false)
    }
    /// Maintenance must be able to repair a missing/corrupt cached CRL. This
    /// loader grants no authentication: at() still requires every signed CRL.
    pub fn load_for_refresh(path: &Path) -> Result<Self, Error> {
        Self::load_mode(path, true)
    }
    fn load_mode(path: &Path, maintenance: bool) -> Result<Self, Error> {
        let bytes = read_owned(path, MAX_POLICY)?;
        let directory = path.parent().ok_or(Error::TrustPolicy)?;
        let mut policy = Self::parse_mode(
            &bytes,
            |file, max| read_owned(&directory.join(file), max),
            maintenance,
        )?;
        policy.directory = Some(directory.to_owned());
        let persisted = policy.read_water(directory, 0)?;
        let mut water = policy.high_water.lock().map_err(|_| Error::TrustPolicy)?;
        for (i, floor) in persisted.into_iter().enumerate() {
            if !maintenance {
                policy.check_water(&policy.crl_sources[i], water[i], floor)?;
            }
            water[i] = merge_water(water[i], floor);
        }
        drop(water);
        Ok(policy)
    }
    /// Test/replay configuration injection. Production must use `load` above.
    /// This does not weaken chain, signature, revocation or firmware evaluation.
    pub fn parse_with(
        bytes: &[u8],
        read: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
    ) -> Result<Self, Error> {
        Self::parse_mode(bytes, read, false)
    }
    fn parse_mode(
        bytes: &[u8],
        mut read: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
        maintenance: bool,
    ) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_POLICY {
            return Err(Error::TrustPolicy);
        }
        let cfg: Config = serde_json::from_slice(bytes).map_err(|_| Error::TrustPolicy)?;
        if cfg.version != 1
            || cfg.roots.is_empty()
            || cfg.roots.len() > 8
            || cfg.intermediates.len() > 8
            || cfg.crls.is_empty()
            || cfg.crls.len() > 16
            || cfg.approved_models.is_empty()
            || cfg.approved_models.len() > 8
            || cfg.approved_firmware.len() > 64
        {
            return Err(Error::TrustPolicy);
        }
        let mut cert_read = |source: &Source| -> Result<Certificate, Error> {
            if !safe_relative(&source.file) {
                return Err(Error::TrustPolicy);
            }
            let bytes = read(&source.file, 16384)?;
            if sha256(&bytes) != hash(&source.sha256)? {
                return Err(Error::TrustPolicy);
            }
            let cert = if bytes.starts_with(b"-----BEGIN CERTIFICATE-----") {
                Certificate::from_pem(&bytes).map_err(|_| Error::Certificate)?
            } else {
                trust::certificate(&bytes)?
            };
            Ok(cert)
        };
        let roots = cfg
            .roots
            .iter()
            .map(&mut cert_read)
            .collect::<Result<Vec<_>, _>>()?;
        let intermediates = cfg
            .intermediates
            .iter()
            .map(&mut cert_read)
            .collect::<Result<Vec<_>, _>>()?;
        let mut crls = Vec::new();
        let mut high_water = Vec::new();
        for source in &cfg.crls {
            if !safe_relative(&source.file)
                || !source
                    .download_url
                    .starts_with("https://www.microsoft.com/pkiops/crl/")
                || source.download_url.len() > 512
                || source.download_url.chars().any(|c| c.is_control())
            {
                return Err(Error::TrustPolicy);
            }
            let minimum = number_hash(&source.minimum_crl_number)?;
            let pinned = hash(&source.issuer_certificate_sha256)?;
            let issuer = roots
                .iter()
                .chain(&intermediates)
                .find(|cert| cert.to_der().ok().is_some_and(|d| sha256(&d) == pinned))
                .ok_or_else(|| crl_error(source, "pinned issuer certificate not found"))?;
            let cached = (|| {
                let bytes = read(&source.file, trust::MAX_CRL_BYTES)?;
                let parsed = trust::crl(&bytes)?;
                // Seed only authenticated content. An expired signed cache may
                // establish a replay floor, never current authentication trust.
                let issued = parsed
                    .tbs_cert_list
                    .this_update
                    .to_unix_duration()
                    .as_secs() as i64;
                trust::verify_crl(&parsed, issuer, issued)?;
                let number = trust::crl_number(&parsed)?;
                if number < minimum {
                    return Err(crl_error(source, "CRL Number below pinned baseline"));
                }
                let water = Water {
                    number,
                    tbs_sha256: Some(trust::crl_tbs_sha256(&parsed)?),
                };
                Ok((parsed, water))
            })();
            match cached {
                Ok((parsed, water)) => {
                    high_water.push(water);
                    crls.push(parsed);
                }
                Err(_) if maintenance => high_water.push(Water {
                    number: minimum,
                    tbs_sha256: None,
                }),
                Err(error) => {
                    return Err(crl_error(
                        source,
                        &format!("cache read/DER/signature failed: {error:?}"),
                    ));
                }
            }
        }
        let approved_models = cfg
            .approved_models
            .iter()
            .map(|v| hash(v))
            .collect::<Result<Vec<_>, _>>()?;
        let approved_firmware = cfg
            .approved_firmware
            .iter()
            .map(|v| hash(v))
            .collect::<Result<Vec<_>, _>>()?;
        let model_expiry_exception = cfg
            .model_expiry_exception
            .map(|e| {
                if !bounded_text(&e.reason) {
                    return Err(Error::TrustPolicy);
                }
                let certificate_sha256 = hash(&e.certificate_sha256)?;
                if !approved_models.contains(&certificate_sha256) {
                    return Err(Error::TrustPolicy);
                }
                Ok(ModelExpiryException {
                    certificate_sha256,
                    reason: e.reason,
                })
            })
            .transpose()?;
        let zero_nonce_reason = cfg
            .zero_nonce_firmware_fallback
            .map(|flag| {
                let evidence = &flag.hardware_evidence;
                if !bounded_text(&flag.reason) || !safe_relative(&evidence.file) {
                    return Err(Error::TrustPolicy);
                }
                let contents = read(&evidence.file, trust::MAX_CRL_BYTES)?;
                if contents.is_empty() || sha256(&contents) != hash(&evidence.sha256)? {
                    return Err(Error::TrustPolicy);
                }
                Ok(format!(
                    "{}; root-owned evidence file={} sha256={}",
                    flag.reason, evidence.file, evidence.sha256
                ))
            })
            .transpose()?;
        Ok(Self {
            roots,
            intermediates,
            approved_models,
            approved_firmware,
            options: ValidationOptions {
                model_expiry_exception,
                crls,
                require_crl: true,
            },
            crl_sources: cfg.crls,
            directory: None,
            high_water: Mutex::new(high_water),
            zero_nonce_reason,
        })
    }
    /// Production re-reads each root-owned CRL for every operation; no restart is
    /// needed after an authenticated refresh. Snapshot injections stay offline.
    pub fn at(&self, now: i64) -> Result<(TrustPolicy, ValidationOptions), Error> {
        let mut options = self.options.clone();
        if let Some(directory) = &self.directory {
            options.crls = self
                .crl_sources
                .iter()
                .map(|source| {
                    let bytes = read_owned(&directory.join(&source.file), trust::MAX_CRL_BYTES)?;
                    trust::crl(&bytes).map_err(|_| crl_error(source, "invalid CRL DER"))
                })
                .collect::<Result<_, _>>()?;
        }
        self.validate_snapshot(&options, now)?;
        Ok((
            TrustPolicy {
                roots: self.roots.clone(),
                intermediates: self.intermediates.clone(),
                approved_models: self.approved_models.clone(),
                approved_firmware: self.approved_firmware.clone(),
                validation_time: now,
            },
            options,
        ))
    }
    /// Explicit offline refresh injection, used to exercise the same validation
    /// and high-water guard as production without granting filesystem authority.
    pub fn at_with(
        &self,
        now: i64,
        mut read: impl FnMut(&str, usize) -> Result<Vec<u8>, Error>,
    ) -> Result<(TrustPolicy, ValidationOptions), Error> {
        let mut options = self.options.clone();
        options.crls = self
            .crl_sources
            .iter()
            .map(|source| {
                let bytes = read(&source.file, trust::MAX_CRL_BYTES)?;
                trust::crl(&bytes)
            })
            .collect::<Result<_, _>>()?;
        self.validate_snapshot(&options, now)?;
        Ok((
            TrustPolicy {
                roots: self.roots.clone(),
                intermediates: self.intermediates.clone(),
                approved_models: self.approved_models.clone(),
                approved_firmware: self.approved_firmware.clone(),
                validation_time: now,
            },
            options,
        ))
    }
    fn issuer(&self, source: &CrlSource) -> Result<&Certificate, Error> {
        let expected = hash(&source.issuer_certificate_sha256)?;
        self.roots
            .iter()
            .chain(&self.intermediates)
            .find(|cert| cert.to_der().ok().is_some_and(|d| sha256(&d) == expected))
            .ok_or_else(|| crl_error(source, "pinned issuer certificate not found"))
    }
    fn validate_snapshot(&self, options: &ValidationOptions, now: i64) -> Result<(), Error> {
        if options.crls.len() != self.crl_sources.len() {
            return Err(Error::TrustPolicy);
        }
        let mut high_water = self.high_water.lock().map_err(|_| Error::TrustPolicy)?;
        let persisted = self
            .directory
            .as_ref()
            .map(|directory| self.read_water(directory, 0))
            .transpose()?;
        let mut next_water = Vec::new();
        for (i, (crl, source)) in options.crls.iter().zip(&self.crl_sources).enumerate() {
            self.validate_crl(source, crl, now)?;
            let number = trust::crl_number(crl)
                .map_err(|_| crl_error(source, "missing or invalid CRL Number"))?;
            let current = Water {
                number,
                tbs_sha256: Some(trust::crl_tbs_sha256(crl)?),
            };
            self.check_water(source, current, high_water[i])?;
            if let Some(persisted) = &persisted {
                self.check_water(source, current, persisted[i])?;
            }
            next_water.push(current);
        }
        // Only publish a coherent set after every issuer has validated.
        *high_water = next_water;
        Ok(())
    }
    fn check_water(&self, source: &CrlSource, current: Water, floor: Water) -> Result<(), Error> {
        if current.number < floor.number
            || (current.number == floor.number
                && floor.tbs_sha256.is_some()
                && current.tbs_sha256 != floor.tbs_sha256)
        {
            return Err(crl_error(
                source,
                "CRL Number rollback or same-number TBS equivocation",
            ));
        }
        Ok(())
    }
    fn maintenance_directory(&self, directory: &Path) -> Result<PathBuf, Error> {
        let parent = Path::new(&self.crl_sources[0].file)
            .parent()
            .ok_or(Error::TrustPolicy)?;
        if self
            .crl_sources
            .iter()
            .any(|s| Path::new(&s.file).parent() != Some(parent))
        {
            return Err(Error::TrustPolicy);
        }
        Ok(directory.join(parent))
    }
    fn baseline_water(&self) -> Result<Vec<Water>, Error> {
        self.crl_sources
            .iter()
            .map(|source| {
                Ok(Water {
                    number: number_hash(&source.minimum_crl_number)?,
                    tbs_sha256: None,
                })
            })
            .collect()
    }
    fn read_water(&self, directory: &Path, owner: u32) -> Result<Vec<Water>, Error> {
        let path = self
            .maintenance_directory(directory)?
            .join(".crl-high-water.json");
        let mut water = self.baseline_water()?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(water),
            Err(error) => return Err(water_error(&format!("cannot inspect floor: {error}"))),
        };
        if metadata.mode() & 0o777 != 0o600 {
            return Err(water_error("floor must have mode 0600"));
        }
        let bytes = secure_read_for_owner(&path, owner, MAX_POLICY)
            .map_err(|error| water_error(&format!("cannot securely read floor: {error:?}")))?;
        let file: WaterFile =
            serde_json::from_slice(&bytes).map_err(|_| water_error("invalid floor JSON"))?;
        if file.version != 1 || file.issuers.len() > self.crl_sources.len() {
            return Err(water_error("invalid floor version/issuer count"));
        }
        let mut seen = Vec::new();
        for entry in file.issuers {
            let index = self
                .crl_sources
                .iter()
                .position(|source| {
                    source.file == entry.file
                        && source.issuer_certificate_sha256 == entry.issuer_certificate_sha256
                })
                .ok_or_else(|| water_error("unknown floor issuer/file"))?;
            if seen.contains(&index) {
                return Err(water_error("duplicate floor issuer"));
            }
            seen.push(index);
            let value = Water {
                number: number_hash(&entry.number)
                    .map_err(|_| water_error("invalid floor CRL Number"))?,
                tbs_sha256: Some(
                    hash(&entry.tbs_sha256)
                        .map_err(|_| water_error("invalid floor TBS SHA-256"))?,
                ),
            };
            self.check_water(&self.crl_sources[index], value, water[index])?;
            water[index] = value;
        }
        Ok(water)
    }
    fn write_water(&self, directory: &Path, owner: u32, water: &[Water]) -> Result<(), Error> {
        let file = WaterFile {
            version: 1,
            issuers: self
                .crl_sources
                .iter()
                .zip(water)
                .filter_map(|(source, water)| {
                    water.tbs_sha256.map(|digest| WaterEntry {
                        file: source.file.clone(),
                        issuer_certificate_sha256: source.issuer_certificate_sha256.clone(),
                        number: number_string(&water.number),
                        tbs_sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
                    })
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&file).map_err(|_| Error::TrustPolicy)?;
        atomic_owned_write(
            &self
                .maintenance_directory(directory)?
                .join(".crl-high-water.json"),
            &bytes,
            owner,
            0o600,
        )
        .map_err(|error| water_error(&format!("atomic floor install failed: {error:?}")))
    }
    fn validate_crl(
        &self,
        source: &CrlSource,
        crl: &x509_cert::crl::CertificateList,
        now: i64,
    ) -> Result<(), Error> {
        let this = crl.tbs_cert_list.this_update.to_unix_duration().as_secs();
        let next = crl
            .tbs_cert_list
            .next_update
            .map(|v| v.to_unix_duration().as_secs());
        let issuer = self.issuer(source)?;
        let context = format!(
            "issuer={} thisUpdate={this} nextUpdate={next:?} now={now}",
            issuer.tbs_certificate.subject
        );
        if now < 0 || this > now as u64 || next.is_none_or(|n| n <= now as u64 || n <= this) {
            return Err(crl_error(
                source,
                &format!("CRL freshness failed: {context}"),
            ));
        }
        trust::verify_crl(crl, issuer, now).map_err(|_| {
            crl_error(
                source,
                &format!("CRL issuer/signature/profile/extensions failed: {context}"),
            )
        })?;
        if trust::crl_number(crl)? < number_hash(&source.minimum_crl_number)? {
            return Err(crl_error(source, "CRL Number below pinned baseline"));
        }
        Ok(())
    }
    pub fn crl_status(&self, now: i64) -> Result<Vec<CrlStatus>, Error> {
        let (_, options) = self.at(now)?;
        options
            .crls
            .iter()
            .zip(&self.crl_sources)
            .map(|(crl, source)| {
                Ok(CrlStatus {
                    file: source.file.clone(),
                    issuer: crl.tbs_cert_list.issuer.to_string(),
                    number: number_string(&trust::crl_number(crl)?),
                    this_update: crl.tbs_cert_list.this_update.to_unix_duration().as_secs() as i64,
                    next_update: crl
                        .tbs_cert_list
                        .next_update
                        .ok_or(Error::Revocation)?
                        .to_unix_duration()
                        .as_secs() as i64,
                })
            })
            .collect()
    }
    /// Fetches only public signed revocation data. HTTP has no transport trust:
    /// the pinned issuer signature, freshness and CRL Number are authoritative.
    pub fn refresh_crls(&self, now: i64) -> Result<Vec<CrlRefresh>, Error> {
        self.refresh_with(now, fetch_public_crl)
    }
    pub fn refresh_with(
        &self,
        now: i64,
        fetch: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<CrlRefresh>, Error> {
        let directory = self.directory.as_ref().ok_or(Error::TrustPolicy)?;
        self.refresh_into(directory, 0, now, fetch)
    }
    fn refresh_into(
        &self,
        directory: &Path,
        owner: u32,
        now: i64,
        mut fetch: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<CrlRefresh>, Error> {
        // Serialize independent timer/manual processes before reading their
        // baseline; flock releases automatically after a crash or interruption.
        let maintenance = self.maintenance_directory(directory)?;
        let lock_path = maintenance.join(".crl-refresh.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&lock_path)
            .map_err(|error| file_error(&lock_path, "refresh lock open", error))?;
        let m = lock
            .metadata()
            .map_err(|error| file_error(&lock_path, "refresh lock metadata", error))?;
        if !m.is_file() || m.uid() != owner || m.mode() & 0o077 != 0 || m.nlink() != 1 {
            return Err(file_error(
                &lock_path,
                "refresh lock ownership",
                "must be root-owned private regular single-link file",
            ));
        }
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|error| file_error(&lock_path, "refresh lock acquisition", error))?;
        let persisted = self.read_water(directory, owner)?;
        let mut water = self.high_water.lock().map_err(|_| Error::TrustPolicy)?;
        for (current, floor) in water.iter_mut().zip(&persisted) {
            *current = merge_water(*current, *floor);
        }
        // Cache-derived floors were seeded only after issuer signature/profile
        // validation. Persist them before a network failure or timeout can lose
        // the already-observed authenticated baseline.
        if *water != persisted {
            self.write_water(directory, owner, &water)?;
        }
        let mut statuses = Vec::new();
        let mut errors = Vec::new();
        // Issuers are independent. A bad/offline endpoint must not throw away a
        // valid update for another issuer; authentication still needs all CRLs.
        for (i, source) in self.crl_sources.iter().enumerate() {
            let result: Result<CrlRefresh, Error> = (|| {
                let destination = directory.join(&source.file);
                let cached = secure_read_for_owner(&destination, owner, trust::MAX_CRL_BYTES)
                    .and_then(|bytes| {
                        trust::crl(&bytes).map_err(|error| {
                            file_error(&destination, "cached CRL DER", format!("{error:?}"))
                        })
                    })
                    .and_then(|crl| {
                        let issued =
                            crl.tbs_cert_list.this_update.to_unix_duration().as_secs() as i64;
                        trust::verify_crl(&crl, self.issuer(source)?, issued).map_err(|error| {
                            file_error(
                                &destination,
                                "cached CRL issuer/signature/profile",
                                format!("{error:?}"),
                            )
                        })?;
                        let identity = Water {
                            number: trust::crl_number(&crl)?,
                            tbs_sha256: Some(trust::crl_tbs_sha256(&crl)?),
                        };
                        self.check_water(source, identity, water[i])?;
                        Ok(identity)
                    });
                match &cached {
                    Ok(cached) => {
                        let merged = merge_water(*cached, water[i]);
                        if merged != water[i] {
                            let mut next_water = water.clone();
                            next_water[i] = merged;
                            self.write_water(directory, owner, &next_water)?;
                            *water = next_water;
                        }
                    }
                    Err(error) => eprintln!(
                        "CRL cache repair required file={} url={} cause={error:?}",
                        destination.display(),
                        source.download_url
                    ),
                }
                let bytes = fetch(&source.download_url).map_err(|error| {
                    crl_error(
                        source,
                        &format!("fetch url={} failed: {error:?}", source.download_url),
                    )
                })?;
                let new = trust::crl(&bytes).map_err(|error| {
                    crl_error(
                        source,
                        &format!("DER parse url={} failed: {error:?}", source.download_url),
                    )
                })?;
                self.validate_crl(source, &new, now)?;
                let candidate = Water {
                    number: trust::crl_number(&new)?,
                    tbs_sha256: Some(trust::crl_tbs_sha256(&new)?),
                };
                self.check_water(source, candidate, water[i])?;
                let changed = cached.is_err() || cached.ok() != Some(candidate);
                // Advance the durable floor first. A crash before/during cache
                // replacement fails closed, and maintenance can repair at this
                // floor; it can never forget an accepted number or signed TBS.
                let mut next_water = water.clone();
                next_water[i] = candidate;
                if *water != next_water {
                    self.write_water(directory, owner, &next_water)?;
                    *water = next_water;
                }
                if changed {
                    atomic_owned_write(&destination, &bytes, owner, 0o644).map_err(|error| {
                        crl_error(
                            source,
                            &format!(
                                "atomic CRL install url={} failed: {error:?}",
                                source.download_url
                            ),
                        )
                    })?;
                }
                let status = CrlRefresh {
                    file: source.file.clone(),
                    number: number_string(&candidate.number),
                    changed,
                    next_update: new
                        .tbs_cert_list
                        .next_update
                        .ok_or(Error::Revocation)?
                        .to_unix_duration()
                        .as_secs() as i64,
                };
                eprintln!(
                    "CRL refresh file={} url={} number={} changed={} nextUpdate={}",
                    status.file,
                    source.download_url,
                    status.number,
                    status.changed,
                    status.next_update
                );
                Ok(status)
            })();
            match result {
                Ok(status) => statuses.push(status),
                Err(error) => {
                    let cause = format!(
                        "file={} url={} cause={error:?}",
                        source.file, source.download_url
                    );
                    eprintln!("CRL refresh failed: {cause}");
                    errors.push(cause);
                }
            }
        }
        if errors.is_empty() {
            Ok(statuses)
        } else {
            Err(Error::CrlPolicy {
                file: "refresh".into(),
                reason: errors.join("; "),
            })
        }
    }
    pub fn nonce_mode(&self) -> NonceMode {
        if self.zero_nonce_reason.is_some() {
            NonceMode::ZeroFirmwareRequired
        } else {
            NonceMode::Fresh
        }
    }
    pub fn nonce_fallback_reason(&self) -> Option<&str> {
        self.zero_nonce_reason.as_deref()
    }
    pub fn model_expiry_reason(&self) -> Option<&str> {
        self.options
            .model_expiry_exception
            .as_ref()
            .map(|e| e.reason.as_str())
    }
}

#[derive(Debug)]
pub struct CrlStatus {
    pub file: String,
    pub issuer: String,
    pub number: String,
    pub this_update: i64,
    pub next_update: i64,
}
#[derive(Debug)]
pub struct CrlRefresh {
    pub file: String,
    pub number: String,
    pub changed: bool,
    pub next_update: i64,
}
fn crl_error(source: &CrlSource, reason: &str) -> Error {
    Error::CrlPolicy {
        file: source.file.clone(),
        reason: reason.to_owned(),
    }
}
fn water_error(reason: &str) -> Error {
    Error::CrlPolicy {
        file: ".crl-high-water.json".into(),
        reason: reason.into(),
    }
}
fn merge_water(current: Water, floor: Water) -> Water {
    if floor.number > current.number
        || (floor.number == current.number && floor.tbs_sha256.is_some())
    {
        floor
    } else {
        current
    }
}
fn number_hash(s: &str) -> Result<[u8; 20], Error> {
    if s.is_empty()
        || s.len() > 40
        || !s.len().is_multiple_of(2)
        || !s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::TrustPolicy);
    }
    let mut out = [0; 20];
    let offset = 20 - s.len() / 2;
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[offset + i] = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| Error::TrustPolicy)?,
            16,
        )
        .map_err(|_| Error::TrustPolicy)?;
    }
    Ok(out)
}
fn number_string(n: &[u8; 20]) -> String {
    n.iter().map(|b| format!("{b:02x}")).collect()
}
fn secure_read_for_owner(path: &Path, owner: u32, max: usize) -> Result<Vec<u8>, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|error| file_error(path, "file open (O_NOFOLLOW)", error))?;
    let m = file
        .metadata()
        .map_err(|error| file_error(path, "file metadata", error))?;
    if !m.is_file()
        || m.uid() != owner
        || m.mode() & 0o022 != 0
        || m.nlink() != 1
        || m.len() > max as u64
    {
        return Err(file_error(
            path,
            "secure file validation",
            format!(
                "expected regular uid={owner}, no group/other write, one link, at most {max} bytes; mode={:o} uid={} links={} bytes={}",
                m.mode(),
                m.uid(),
                m.nlink(),
                m.len()
            ),
        ));
    }
    read_bounded(file, path, max)
}
fn atomic_owned_write(path: &Path, bytes: &[u8], owner: u32, mode: u32) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or_else(|| file_error(path, "atomic install", "missing parent"))?;
    let m = fs::symlink_metadata(parent)
        .map_err(|error| file_error(parent, "atomic parent metadata", error))?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
        return Err(file_error(
            parent,
            "atomic parent validation",
            "expected owned, non-writable directory without symlinks",
        ));
    }
    use rand_core::RngCore;
    let mut random = [0; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| file_error(path, "temporary filename random source", error))?;
    let unique: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let temp = parent.join(format!(".egis-crl-{}-{unique}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temp)
            .map_err(|error| file_error(&temp, "exclusive temporary file open", error))?;
        file.write_all(bytes)
            .map_err(|error| file_error(&temp, "temporary file write", error))?;
        // CRLs are signed public data; non-root expiry checks must read them
        // even under the maintenance service's restrictive umask.
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| file_error(&temp, "temporary file chmod", error))?;
        file.sync_all()
            .map_err(|error| file_error(&temp, "temporary file fsync", error))?;
        fs::rename(&temp, path).map_err(|error| file_error(path, "atomic rename", error))?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|error| file_error(parent, "directory fsync", error))
    })();
    // Our own random create_new temporary file is never followed. Cleanup
    // after ordinary failure; a crash orphan is inert and is never reused or followed.
    let _ = fs::remove_file(&temp);
    result
}
fn http_error(step: &str, cause: impl std::fmt::Display) -> Error {
    Error::CrlPolicy {
        file: "HTTP response".into(),
        reason: format!("{step}: {cause}"),
    }
}
fn fetch_public_crl(url: &str) -> Result<Vec<u8>, Error> {
    let fail = |step: &str, cause: String| Error::CrlPolicy {
        file: url.into(),
        reason: format!("{step}: {cause}"),
    };
    let path = url
        .strip_prefix("https://www.microsoft.com")
        .ok_or_else(|| fail("URL validation", "expected Microsoft CRL URL".into()))?;
    if !path.starts_with("/pkiops/crl/") || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err(fail("URL validation", "invalid Microsoft CRL path".into()));
    }
    let addresses = ("www.microsoft.com", 80)
        .to_socket_addrs()
        .map_err(|error| fail("DNS resolution www.microsoft.com:80", error.to_string()))?;
    let mut stream = None;
    let mut failures = Vec::new();
    for address in addresses.take(8) {
        match TcpStream::connect_timeout(&address, Duration::from_secs(3)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(error) => failures.push(format!("{address}: {error}")),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        fail(
            "TCP connect",
            if failures.is_empty() {
                "DNS returned no addresses".into()
            } else {
                failures.join("; ")
            },
        )
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| fail("configure read timeout", error.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| fail("configure write timeout", error.to_string()))?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.0\r\nHost: www.microsoft.com\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .map_err(|error| fail("HTTP request write", error.to_string()))?;
    let mut bytes = Vec::new();
    stream
        .take((2 * trust::MAX_CRL_BYTES + 8193) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| fail("HTTP response read", error.to_string()))?;
    parse_http_crl(&bytes).map_err(|error| fail("HTTP response validation", format!("{error:?}")))
}
fn parse_http_crl(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let end = bytes
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .ok_or_else(|| http_error("header framing", "missing CRLF header terminator"))?;
    if end > 8192 || bytes.len() > 2 * trust::MAX_CRL_BYTES + 8192 {
        return Err(http_error(
            "response bounds",
            "headers or total response exceed limit",
        ));
    }
    let headers =
        std::str::from_utf8(&bytes[..end]).map_err(|error| http_error("header encoding", error))?;
    let mut lines = headers.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| http_error("status line", "missing status"))?;
    if !(status.starts_with("HTTP/1.0 200 ") || status.starts_with("HTTP/1.1 200 ")) {
        return Err(http_error(
            "status line",
            format!("expected HTTP/1.0 or HTTP/1.1 200, received {status:?}"),
        ));
    }
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| http_error("header framing", format!("missing colon in {line:?}")))?;
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(http_error(
                    "transfer framing",
                    format!("duplicate or unsupported Transfer-Encoding {value:?}"),
                ));
            }
            chunked = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(http_error("length framing", "duplicate Content-Length"));
            }
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|error| http_error("Content-Length parse", error))?,
            );
        }
    }
    let body = &bytes[end + 4..];
    if chunked {
        if content_length.is_some() {
            return Err(http_error(
                "transfer framing",
                "both Transfer-Encoding and Content-Length",
            ));
        }
        return decode_chunks(body);
    }
    if body.is_empty() || body.len() > trust::MAX_CRL_BYTES {
        return Err(http_error(
            "body bounds",
            format!(
                "received {} bytes; expected 1..={}",
                body.len(),
                trust::MAX_CRL_BYTES
            ),
        ));
    }
    if content_length.is_some_and(|n| n != body.len()) {
        return Err(http_error(
            "length framing",
            format!(
                "Content-Length={content_length:?}, received {} bytes",
                body.len()
            ),
        ));
    }
    Ok(body.to_vec())
}
fn decode_chunks(mut input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    loop {
        let end = input
            .windows(2)
            .position(|v| v == b"\r\n")
            .ok_or_else(|| http_error("chunk framing", "missing chunk size terminator"))?;
        if end > 1024 {
            return Err(http_error("chunk framing", "chunk size line exceeds limit"));
        }
        let line = std::str::from_utf8(&input[..end])
            .map_err(|error| http_error("chunk size encoding", error))?;
        let size = line
            .split(';')
            .next()
            .ok_or_else(|| http_error("chunk size", "missing size"))?;
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(http_error(
                "chunk size",
                format!("invalid hexadecimal size {size:?}"),
            ));
        }
        let size = usize::from_str_radix(size, 16)
            .map_err(|error| http_error("chunk size parse", error))?;
        input = &input[end + 2..];
        if size == 0 {
            if input != b"\r\n" || body.is_empty() {
                return Err(http_error(
                    "chunk framing",
                    "invalid final chunk, trailing data or empty body",
                ));
            }
            return Ok(body);
        }
        if size > trust::MAX_CRL_BYTES - body.len() {
            return Err(http_error("chunk bounds", "decoded CRL exceeds limit"));
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return Err(http_error(
                "chunk framing",
                "truncated chunk or missing data terminator",
            ));
        }
        body.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refresh_diagnostics_preserve_the_failed_step_and_cause_offline() {
        for (bytes, cause) in [
            (
                b"HTTP/1.0 503 Unavailable\r\n\r\nabc".as_slice(),
                "503 Unavailable",
            ),
            (
                b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nabc".as_slice(),
                "Content-Length=Some(4), received 3",
            ),
            (
                b"HTTP/1.0 200 OK\r\nContent-Length: nope\r\n\r\nabc".as_slice(),
                "Content-Length parse",
            ),
            (
                b"HTTP/1.0 200 OK\r\nBadHeader\r\n\r\nabc".as_slice(),
                "missing colon",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc\r\n0\r\n\r\n"
                    .as_slice(),
                "truncated chunk",
            ),
            (
                b"HTTP/1.0 200 OK".as_slice(),
                "missing CRLF header terminator",
            ),
        ] {
            let error = parse_http_crl(bytes).unwrap_err();
            assert!(matches!(error, Error::CrlPolicy { .. }));
            assert!(format!("{error:?}").contains(cause), "{error:?}");
        }
        // Invalid URLs fail before any DNS/network access in this offline test.
        let error = fetch_public_crl("https://example.invalid/crl").unwrap_err();
        let message = format!("{error:?}");
        assert!(message.contains("https://example.invalid/crl"));
        assert!(message.contains("URL validation"));
        let path = Path::new("/egis-offline-no-such-crl");
        let error = secure_read_for_owner(path, 0, 1024).unwrap_err();
        let message = format!("{error:?}");
        assert!(message.contains(path.to_str().unwrap()));
        assert!(message.contains("file open (O_NOFOLLOW)"));
        assert!(message.contains("os error"));
    }
    #[test]
    fn bounded_http_crl_parser_accepts_lengths_and_chunks_and_rejects_ambiguous_framing() {
        assert_eq!(
            parse_http_crl(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc").unwrap(),
            b"abc"
        );
        assert_eq!(parse_http_crl(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n").unwrap(), b"abc");
        for bytes in [
            &b"HTTP/1.0 301 Redirect\r\n\r\nabc"[..],
            &b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nabc"[..],
            &b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFFFFFFFFFFFF\r\n"
                [..],
        ] {
            assert!(parse_http_crl(bytes).is_err());
        }
        assert!(
            parse_http_crl(
                &[
                    b"HTTP/1.0 200 OK\r\n\r\n".as_slice(),
                    &vec![0; trust::MAX_CRL_BYTES + 1]
                ]
                .concat()
            )
            .is_err()
        );
    }
}
