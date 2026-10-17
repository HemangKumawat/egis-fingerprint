// SPDX-License-Identifier: LGPL-2.1-or-later
//! Root peers may be present during a LOCAL request. They never become local
//! callers. Native polkit still does not expose its original action subject.
//! Protocol/API reference: Joshua Grisham and the fprintd authors.
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs::{Metadata, OpenOptions},
    io::Read,
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const POLICY: &str = "/etc/egis-fingerprint/trusted-origins.json";
const CLI: &str = "/usr/bin/tailscale";
const SOCKET: &str = "/run/tailscale/tailscaled.sock";
const MAX_POLICY: usize = 16 * 1024;
const MAX_WHOIS: usize = 64 * 1024;
const MAX_ORIGINS: usize = 32;
const QUERY_BUDGET: Duration = Duration::from_millis(200);

fn refused(reason: &str) -> zbus::Error {
    zbus::Error::Failure(format!("trusted remote presence refused: {reason}"))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Origin {
    tailscale_stable_id: String,
    #[serde(default, deserialize_with = "optional_name")]
    dns_name: Option<String>,
}
fn optional_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u32,
    origins: Vec<Origin>,
}
fn stable_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|c| c.is_ascii_alphanumeric())
}
fn dns_name(value: &str) -> bool {
    value.len() <= 254
        && value.ends_with('.')
        && value[..value.len() - 1].split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn decode_policy(bytes: &[u8]) -> zbus::Result<Policy> {
    if bytes.len() > MAX_POLICY {
        return Err(refused("policy exceeds bound"));
    }
    let mut policy: Policy =
        serde_json::from_slice(bytes).map_err(|_| refused("invalid policy JSON"))?;
    if policy.schema != 1 || policy.origins.len() > MAX_ORIGINS {
        return Err(refused("unsupported schema or too many trusted nodes"));
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for origin in &policy.origins {
        if !stable_id(&origin.tailscale_stable_id)
            || !ids.insert(origin.tailscale_stable_id.clone())
            || origin
                .dns_name
                .as_ref()
                .is_some_and(|name| !dns_name(name) || !names.insert(name.clone()))
        {
            return Err(refused("invalid or duplicate trusted identity"));
        }
    }
    policy
        .origins
        .sort_by(|a, b| a.tailscale_stable_id.cmp(&b.tailscale_stable_id));
    Ok(policy)
}

// Check every parent, including /; no writable namespace or symlink may choose
// the policy, executable or daemon socket. Socket write permission only permits
// connecting: the protected parent and root owner bind the endpoint's name.
fn protected_path(path: &Path) -> zbus::Result<Metadata> {
    if !path.is_absolute() {
        return Err(refused("trusted path must be absolute"));
    }
    let mut current = PathBuf::from("/");
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) => current.push(part),
            _ => return Err(refused("invalid trusted path component")),
        }
        let metadata =
            std::fs::symlink_metadata(&current).map_err(|_| refused("trusted path unavailable"))?;
        if metadata.uid() != 0
            || metadata.file_type().is_symlink()
            || (components.peek().is_some() && (!metadata.is_dir() || metadata.mode() & 0o022 != 0))
        {
            return Err(refused("trusted path is not root protected"));
        }
        if components.peek().is_none() {
            return Ok(metadata);
        }
    }
    Err(refused("empty trusted path"))
}
fn file_metadata(metadata: &Metadata, executable: bool, max: u64) -> zbus::Result<()> {
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > max
        || (executable && metadata.mode() & 0o111 == 0)
    {
        return Err(refused(
            "trusted file ownership, type, mode, links or length invalid",
        ));
    }
    Ok(())
}
fn identity(metadata: &Metadata) -> (u64, u64, u64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}
fn read_policy() -> zbus::Result<Policy> {
    let path = Path::new(POLICY);
    // An absent list is the empty default. It cannot exempt a remote session.
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return decode_policy(br#"{"schema":1,"origins":[]}"#);
    }
    let before = protected_path(path)?;
    file_metadata(&before, false, MAX_POLICY as u64)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| refused("policy open failed"))?;
    let opened = file
        .metadata()
        .map_err(|_| refused("policy descriptor unavailable"))?;
    file_metadata(&opened, false, MAX_POLICY as u64)?;
    if identity(&before) != identity(&opened) {
        return Err(refused("policy changed during open"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_POLICY as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused("policy read failed"))?;
    let after = protected_path(path)?;
    file_metadata(&after, false, MAX_POLICY as u64)?;
    if identity(&before) != identity(&after)
        || identity(&opened)
            != identity(
                &file
                    .metadata()
                    .map_err(|_| refused("policy changed during read"))?,
            )
    {
        return Err(refused("policy changed during read"));
    }
    decode_policy(&bytes)
}

#[derive(Deserialize)]
struct Whois {
    #[serde(rename = "Node")]
    node: Node,
}
#[derive(Deserialize)]
struct Node {
    #[serde(rename = "StableID")]
    stable_id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Addresses")]
    addresses: Vec<String>,
}
fn node_matches(bytes: &[u8], ip: IpAddr, policy: &Policy) -> zbus::Result<()> {
    if bytes.len() > MAX_WHOIS {
        return Err(refused("whois exceeds bound"));
    }
    let whois: Whois = serde_json::from_slice(bytes).map_err(|_| refused("invalid whois JSON"))?;
    let node = whois.node;
    if !stable_id(&node.stable_id)
        || !dns_name(&node.name)
        || node.addresses.is_empty()
        || node.addresses.len() > 32
    {
        return Err(refused("invalid Tailscale node identity"));
    }
    let mut addresses = HashSet::new();
    for address in node.addresses {
        let (host, prefix) = address
            .split_once('/')
            .ok_or_else(|| refused("invalid Tailscale address"))?;
        let host: IpAddr = host
            .parse()
            .map_err(|_| refused("invalid Tailscale address"))?;
        let prefix: u32 = prefix
            .parse()
            .map_err(|_| refused("invalid Tailscale prefix"))?;
        if prefix != if host.is_ipv4() { 32 } else { 128 } || !addresses.insert(host) {
            return Err(refused("Tailscale address is not a unique host address"));
        }
    }
    if !addresses.contains(&ip)
        || !policy.origins.iter().any(|origin| {
            origin.tailscale_stable_id == node.stable_id
                && origin
                    .dns_name
                    .as_ref()
                    .is_none_or(|name| *name == node.name)
        })
    {
        return Err(refused(
            "remote IP is not the pinned trusted Tailscale node",
        ));
    }
    Ok(())
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn read_child(child: &mut Child, deadline: Instant) -> zbus::Result<Vec<u8>> {
    let mut pipe = child
        .stdout
        .take()
        .ok_or_else(|| refused("whois pipe unavailable"))?;
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(refused("whois pipe configuration failed"));
    }
    let mut bytes = Vec::new();
    let mut eof = false;
    loop {
        if Instant::now() >= deadline {
            return Err(refused("whois deadline exceeded"));
        }
        let mut buffer = [0; 2048];
        loop {
            if Instant::now() >= deadline {
                return Err(refused("whois deadline exceeded"));
            }
            match pipe.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    bytes.extend_from_slice(&buffer[..n]);
                    if bytes.len() > MAX_WHOIS {
                        return Err(refused("whois exceeds bound"));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(refused("whois read failed")),
            }
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|_| refused("whois process unavailable"))?
            && eof
        {
            return if status.success() {
                Ok(bytes)
            } else {
                Err(refused("whois command failed"))
            };
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}
async fn whois(ip: IpAddr, policy: &Policy, deadline: Instant) -> zbus::Result<()> {
    if policy.origins.is_empty() {
        return Err(refused("no trusted remote origins configured"));
    }
    let binary = protected_path(Path::new(CLI))?;
    file_metadata(&binary, true, u64::MAX)?;
    let socket = protected_path(Path::new(SOCKET))?;
    if !socket.file_type().is_socket() || socket.nlink() != 1 {
        return Err(refused("invalid root Tailscale socket"));
    }
    let mut child = ChildGuard(
        Command::new(CLI)
            .args([
                "--socket=/run/tailscale/tailscaled.sock",
                "whois",
                "--json",
                &ip.to_string(),
            ])
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| refused("Tailscale whois unavailable"))?,
    );
    let bytes = read_child(&mut child.0, deadline).await?;
    if identity(&binary) != identity(&protected_path(Path::new(CLI))?)
        || identity(&socket) != identity(&protected_path(Path::new(SOCKET))?)
    {
        return Err(refused("Tailscale endpoint changed during query"));
    }
    node_matches(&bytes, ip, policy)
}

#[derive(Clone)]
pub struct Inventory {
    connection: Connection,
    owner: String,
    uid: u32,
    policy: Policy,
}
impl Inventory {
    /// Return every authenticated safe removal path: another user's session,
    /// a local target session, or a trusted remote peer's target session.
    pub async fn start(
        connection: &Connection,
        owner: &str,
        uid: u32,
    ) -> zbus::Result<(Self, Vec<String>)> {
        let inventory = Self {
            connection: connection.clone(),
            owner: owner.into(),
            uid,
            policy: read_policy()?,
        };
        let trusted = tokio::time::timeout(
            QUERY_BUDGET,
            inventory.scan(Instant::now() + QUERY_BUDGET, &mut HashSet::new()),
        )
        .await
        .map_err(|_| refused("session inventory deadline exceeded"))??;
        Ok((inventory, trusted))
    }
    /// Re-read the protected policy and the live mapping, never a cached bare IP.
    pub async fn revalidate(&self) -> zbus::Result<()> {
        if read_policy()? != self.policy {
            return Err(refused("trusted-origin policy changed during request"));
        }
        tokio::time::timeout(
            QUERY_BUDGET,
            self.scan(Instant::now() + QUERY_BUDGET, &mut HashSet::new()),
        )
        .await
        .map_err(|_| refused("session inventory deadline exceeded"))?
        .map(|_| ())
    }
    /// Authenticate the exact SessionNew object before consulting the latest
    /// inventory. A transient unknown remote session cannot disappear unseen.
    pub async fn revalidate_added(&self, path: &str) -> zbus::Result<Vec<String>> {
        if read_policy()? != self.policy {
            return Err(refused("trusted-origin policy changed during request"));
        }
        tokio::time::timeout(QUERY_BUDGET, async {
            let deadline = Instant::now() + QUERY_BUDGET;
            let mut checked = HashSet::new();
            let values = self.session(path).await?;
            self.approve(&values, None, &mut checked, deadline).await?;
            let mut paths = self.scan(deadline, &mut checked).await?;
            if !paths.iter().any(|v| v == path) {
                paths.push(path.into());
            }
            Ok(paths)
        })
        .await
        .map_err(|_| refused("new-session inventory deadline exceeded"))?
    }
    async fn session(&self, path: &str) -> zbus::Result<HashMap<String, OwnedValue>> {
        path.strip_prefix("/org/freedesktop/login1/session/")
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            })
            .ok_or_else(|| refused("invalid session object path"))?;
        let properties: zbus::Proxy<'_> = zbus::proxy::Builder::new(&self.connection)
            .destination(self.owner.as_str())?
            .path(path)?
            .interface("org.freedesktop.DBus.Properties")?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        properties
            .call("GetAll", &"org.freedesktop.login1.Session")
            .await
    }
    async fn approve(
        &self,
        values: &HashMap<String, OwnedValue>,
        row_uid: Option<u32>,
        checked: &mut HashSet<IpAddr>,
        deadline: Instant,
    ) -> zbus::Result<bool> {
        let uid = values
            .get("User")
            .and_then(|v| <(u32, OwnedObjectPath)>::try_from(v.try_clone().ok()?).ok())
            .ok_or_else(|| refused("missing User session property"))?
            .0;
        if row_uid.is_some_and(|expected| expected != uid) {
            return Err(refused("session inventory credentials differ"));
        }
        let remote = values
            .get("Remote")
            .and_then(|v| bool::try_from(v).ok())
            .ok_or_else(|| refused("missing Remote session property"))?;
        if uid != self.uid || !remote {
            return Ok(false);
        }
        let ip: IpAddr = values
            .get("RemoteHost")
            .and_then(|v| <&str>::try_from(v).ok())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| refused("remote origin is not a literal IP"))?;
        // Only coalesce identical live IPs within this one bounded snapshot.
        if checked.insert(ip) {
            if checked.len() > MAX_ORIGINS {
                return Err(refused("remote inventory exceeds query bound"));
            }
            whois(ip, &self.policy, deadline).await?;
        }
        Ok(true)
    }
    async fn scan(
        &self,
        deadline: Instant,
        checked: &mut HashSet<IpAddr>,
    ) -> zbus::Result<Vec<String>> {
        let manager: zbus::Proxy<'_> = zbus::proxy::Builder::new(&self.connection)
            .destination(self.owner.as_str())?
            .path("/org/freedesktop/login1")?
            .interface("org.freedesktop.login1.Manager")?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
            manager.call("ListSessions", &()).await?;
        if sessions.len() > 256 {
            return Err(refused("session inventory exceeds bound"));
        }
        let mut paths = HashSet::new();
        let mut trusted = Vec::new();
        for (_, uid, _, _, path) in sessions {
            if !paths.insert(path.clone()) {
                return Err(refused("duplicate session path"));
            }
            if uid == self.uid {
                self.approve(
                    &self.session(path.as_str()).await?,
                    Some(uid),
                    checked,
                    deadline,
                )
                .await?;
            }
            // ListSessions is authenticated to the pinned root logind owner;
            // another user's presence is outside the target-account guard.
            trusted.push(path.to_string());
        }
        Ok(trusted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TRUSTED: &[u8] = br#"{"schema":1,"origins":[{"tailscale_stable_id":"nTEST1CNTRL","dns_name":"peer.example.invalid."}]}"#;
    const NODE: &[u8] = br#"{"Node":{"StableID":"nTEST1CNTRL","Name":"peer.example.invalid.","Addresses":["192.0.2.10/32","2001:db8::10/128"]},"UserProfile":{}}"#;
    #[test]
    fn stable_node_and_exact_ip_are_both_required() {
        let policy = decode_policy(TRUSTED).unwrap();
        node_matches(NODE, "192.0.2.10".parse().unwrap(), &policy).unwrap();
        node_matches(NODE, "2001:db8::10".parse().unwrap(), &policy).unwrap();
        assert!(node_matches(NODE, "192.0.2.11".parse().unwrap(), &policy).is_err());
        let text = std::str::from_utf8(NODE).unwrap();
        for changed in [
            text.replace("nTEST1CNTRL", "anotherNode"),
            text.replace("peer.example", "other.example"),
            text.replace("/32", "/24"),
        ] {
            assert!(
                node_matches(changed.as_bytes(), "192.0.2.10".parse().unwrap(), &policy).is_err()
            );
        }
        let empty = decode_policy(br#"{"schema":1,"origins":[]}"#).unwrap();
        assert!(node_matches(NODE, "192.0.2.10".parse().unwrap(), &empty).is_err());
    }
    #[test]
    fn policy_is_strict_bounded_and_cannot_pin_only_an_ip_or_name() {
        for text in [
            r#"{"schema":2,"origins":[]}"#,
            r#"{"schema":1,"origins":[],"extra":true}"#,
            r#"{"schema":1,"origins":[{"ip":"192.0.2.10"}]}"#,
            r#"{"schema":1,"origins":[{"dns_name":"peer.example.invalid."}]}"#,
            r#"{"schema":1,"origins":[{"tailscale_stable_id":""}]}"#,
            r#"{"schema":1,"origins":[{"tailscale_stable_id":"one"},{"tailscale_stable_id":"one"}]}"#,
            r#"{"schema":1,"origins":[{"tailscale_stable_id":"one","dns_name":"PEER.example.invalid."}]}"#,
            r#"{"schema":1,"origins":[{"tailscale_stable_id":"one","dns_name":null}]}"#,
        ] {
            assert!(decode_policy(text.as_bytes()).is_err(), "{text}");
        }
        assert!(decode_policy(&vec![b' '; MAX_POLICY + 1]).is_err());
        let too_many = serde_json::json!({"schema":1,"origins":(0..=MAX_ORIGINS).map(|n|serde_json::json!({"tailscale_stable_id":format!("node{n}")})).collect::<Vec<_>>()});
        assert!(decode_policy(&serde_json::to_vec(&too_many).unwrap()).is_err());
    }
    #[test]
    fn malformed_unknown_and_ambiguous_whois_fail_closed() {
        let policy = decode_policy(TRUSTED).unwrap();
        for bytes in [b"{}".as_slice(),b"null",b"{\"Node\":null}",b"{\"Node\":{\"ID\":1}}",
            br#"{"Node":{"StableID":"nTEST1CNTRL","Name":"peer.example.invalid.","Addresses":["192.0.2.10/32","192.0.2.10/32"]}}"#,
            br#"{"Node":{"StableID":"nTEST1CNTRL","StableID":"other","Name":"peer.example.invalid.","Addresses":["192.0.2.10/32"]}}"#] {
            assert!(node_matches(bytes,"192.0.2.10".parse().unwrap(),&policy).is_err());
        }
        assert!(
            node_matches(
                &vec![b' '; MAX_WHOIS + 1],
                "192.0.2.10".parse().unwrap(),
                &policy
            )
            .is_err()
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn failed_and_expired_children_are_reaped() {
        let mut child = ChildGuard(
            Command::new("/usr/bin/false")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        assert!(
            read_child(&mut child.0, Instant::now() + QUERY_BUDGET)
                .await
                .is_err()
        );
        let mut child = ChildGuard(
            Command::new("/usr/bin/sleep")
                .arg("10")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        assert!(
            read_child(&mut child.0, Instant::now() + Duration::from_millis(5))
                .await
                .is_err()
        );
        drop(child);
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn excessive_child_output_is_rejected_and_reaped() {
        let mut child = ChildGuard(
            Command::new("/usr/bin/head")
                .args(["-c", &(MAX_WHOIS + 1).to_string(), "/dev/zero"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        assert!(
            read_child(&mut child.0, Instant::now() + QUERY_BUDGET)
                .await
                .is_err()
        );
        drop(child);
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_future_kills_and_reaps_its_child() {
        let child = ChildGuard(
            Command::new("/usr/bin/sleep")
                .arg("10")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), async move {
                let mut child = child;
                read_child(&mut child.0, Instant::now() + QUERY_BUDGET).await
            })
            .await
            .is_err()
        );
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    }
    #[test]
    fn writable_and_symlink_namespaces_are_rejected() {
        assert!(
            protected_path(Path::new("/tmp"))
                .and_then(|m| file_metadata(&m, false, MAX_POLICY as u64))
                .is_err()
        );
        assert!(protected_path(Path::new("/tmp/egis-untrusted-policy.json")).is_err());
        assert!(protected_path(Path::new("/var/run/tailscale/tailscaled.sock")).is_err());
    }
}
