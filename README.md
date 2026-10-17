# egis-fingerprint

A Rust fingerprint stack for the Egis ETU905A80-E, USB **1c7a:0582**, using
Microsoft Secure Device Connection Protocol (SDCP). It supplies the fprintd D-Bus
API, a `pam_fprintd.so` adapter and the headless `egisctl` CLI. The driver uses
nusb directly; it does not load libfprint. Other Egis product IDs are unsupported.

This is an experimental replacement for **fprintd and its PAM module** on Linux
x86_64, with origin policies for Omarchy's native lock and local sudo in kitty
(including tmux when every attached client is proven local).
Installation does not establish that your sensor, firmware or desktop is qualified.
The package preserves existing PAM configuration and ships no replacement locker
or polkit agent. Fingerprint authentication for native `polkit-1` is disabled:
the original action subject/cookie cannot be bound through that PAM path. Admin
popups continue through their platform password policy.

## Security and defaults

A match requires a fresh, single-use SDCP nonce and a verified response MAC,
a complete certificate chain to pinned Microsoft roots, verified signatures,
current signed CRLs and approved model/firmware hashes. Enrollment metadata is
atomic, root-owned and mode 0600, bound to the account, device key and signed
firmware hash. Biometric templates remain on the sensor. Unknown chip IDs are
never adopted or automatically deleted. Explicit deletion is restricted to the
selected authorized enrollment and confirmed against the complete inventory;
if that ID is already absent, its exact metadata binding can be retired.

**The shipped firmware allowlist is empty.** Authentication remains disabled
until an administrator deliberately approves the signed firmware SHA-256 from
an attended `egisctl attest` inspection in `/etc/egis-fingerprint/policy.json`.
The diagnostic does not approve anything; the reported firmware version string
is unauthenticated. Compare the attested hash against evidence you trust, retain
that evidence, then edit `approved_firmware` as root. Do not approve a hash merely
to clear an error. Policy changes require restarting the daemon; CRLs reload at
each operation.

**One model certificate's expiry exception is enabled in the shipped policy.**
It applies only to certificate SHA-256:

```text
3d054403606d061dc469673fd1fee6a6f8a55a3e48933eac23567d4e00b0dbae
```

That certificate expired on 2023-04-04. Its historical leaf revocation status is
**UNKNOWN**: current CRLs may omit certificates that expired earlier. The exception
does not waive issuer validity, path constraints, signatures, current revocation
checks or device/firmware approval, and cannot authorize another model certificate.
Remove `model_expiry_exception` to refuse this expired model entirely.

Certificate dates and CRL freshness are evaluated at **operation start**, including
warm sessions. A request accepted just before expiry can complete afterwards;
there is no completion-time certificate/CRL revalidation. The clock must be trusted.
CRL Number/TBS high-water marks survive restarts, but cannot resist rollback of
both the cache and floor in a complete filesystem snapshot.

Fresh nonzero challenges are the default. The zero-nonce firmware fallback is
disabled; enabling it requires explicit root-owned, hash-pinned evidence and a
new fully attested session key for every attempt. Session secrets stay in
zeroizing memory. Requester credentials, process identity, local session/terminal
or actual native-lock identity and revocation events gate authorization. Enroll
and delete are own-account operations; verification retains its privileged origin
gates, including the existing native-lock exception. Unknown origins fail closed.

## Build and install

Use Arch Linux build tools, Rust/Cargo 1.89 or newer, and a versioned source
archive matching [packaging/PKGBUILD](packaging/PKGBUILD). Review the recipe and
its pinned SHA-256 before building as an unprivileged user:

```sh
cd packaging
makepkg --cleanbuild --check
```

The recipe fetches locked crates in `prepare()`, then builds and runs USB-free
checks from its extracted sources with a private target directory. See
[development checks](prototype/README.md) for the larger isolated test suites.
The package conflicts with stock `fprintd`. Existing desktop packages such as
kitty, Hyprland, Quickshell and tmux are optional; unsupported or missing origin
components refuse fingerprint and leave the configured password path available.

Before installing, keep a working root/recovery terminal open, preserve your
current package and PAM configuration, and confirm password authentication works.
Install the reviewed package in an attended terminal:

```sh
sudo pacman -U ./egis-fingerprint-0.4.0-3-x86_64.pkg.tar.zst
```

Do not remove or make password modules conditional on fingerprint success.
First test the password route with fingerprint unavailable, from another terminal,
while keeping the recovery terminal open. For sudo, `sudo -k` invalidates its
cached credential before the attended password check. Inspect your actual PAM
stack: this package cannot guarantee fallback in an arbitrary custom configuration.
Only then qualify firmware, enroll and test the native lock with a recovery route.
A passing build or mock-bus test does not prove a physical match or unlock.

Enable signed CRL maintenance deliberately, and verify its first successful run:

```sh
sudo systemctl start egis-crl-refresh.service
sudo systemctl enable --now egis-crl-refresh.timer
systemctl status egis-crl-refresh.service egis-crl-refresh.timer
```

The timer runs hourly with up to ten minutes of jitter, is persistent across
suspend, and retries failures after ten minutes. The service is bounded to thirty
seconds and can write only the CRL directory. Its DNS-stub restriction permits
127.0.0.53; qualify resolver/endpoint compatibility on your system. Stale or invalid
CRLs stop authentication; there is no grace period. `egisctl offline-policy-check
/etc/egis-fingerprint/policy.json` checks signed policy data without touching USB,
but does not establish production file ownership or sensor readiness.

To roll back, disable `egis-crl-refresh.timer` from the recovery terminal first.
Then reinstall your saved stock `fprintd` and `libfprint` packages, or use
`sudo pacman -S fprintd libfprint` from the trusted repositories. Resolve the package
conflict by removing `egis-fingerprint`, and restart the stock fprintd service.
Restore the saved
PAM configuration if you changed it separately, then verify password first.
Egis metadata is not a stock libfprint enrollment; do not assume templates transfer.
Preserve sensor contents and metadata for review rather than clearing them as a
rollback shortcut.

## Headless CLI

```sh
egisctl --json status
egisctl --json list alice
egisctl --json verify alice
egisctl --json enroll alice right-index-finger
egisctl --json delete alice right-index-finger
egisctl --json watch --seconds 30 --events 128
```

JSON does not bypass authorization. Status reports existing D-Bus properties;
list returns enrollment labels. Verify requires the existing privileged requester
proof, so an arbitrary headless/remote agent cannot authenticate by asking the CLI.
Enroll/delete use only their own claimed operation. Ctrl-C cancels that CLI's
operation and releases its own claim; it cannot cancel another caller's work.
Claim, enrollment start, deletion and nonroot listing with a named user allow up to
120 seconds per call for attended polkit authorization; a denial or cancelled dialog remains an authorization error.
Named own-account lists use the same bound, avoiding a client-side account lookup.
Root or empty-username lists and other startup calls retain their three-second bound.
Watch emits a JSON event stream without claiming or arming the device, bounded
by duration (1–3600 seconds) and event count (1–1024). Human prompts/progress go to
stderr in JSON mode; actions return nonzero on failure. See `egisctl` usage for
root-only attended diagnostics, which can access the sensor.

## Limits and credits

The native lock classifier targets Omarchy/Hyprland/Quickshell; this is not a
portable policy for every desktop. Plain kitty/sudo is eligible only when the
foreground requester is bound to the exact PTY master and local session. Local
tmux additionally requires a proven pane master and every attached client to be
a foreground local kitty client; remote, detached or unclassified clients refuse.
Both a devpts `/dev/ptmx` symlink and the standard devtmpfs character node are
supported. The latter requires the host mount namespace, a root-protected mount
layout and the exact master mount ID paired with the requesting slave. The
devtmpfs proof refuses foreign mount namespaces; unmatched PTYs refuse fingerprint. Multiple stock kitty tabs
remain eligible only with an exact requesting PTY; the legacy strict terminal
classifier still refuses multiple-PTY ambiguity. These eligibility rules require
attended qualification on the target machine. Unsupported terminals and direct
remote requests refuse fingerprint. Explicitly trusted root-capable
remote peers are optional and disabled by an empty `trusted-origins.json`.
Same-account malware, compositor/process-memory compromise, historical detached
service provenance and complete filesystem rollback remain limitations. The PTY
proof trusts root not to change the host mount topology during a PTY lifetime. PID plus
start-time checks are used instead of pidfds; some bounded blocking queries run
on the runtime thread; a claim may be held while authorization is pending.
The conservative heat budget estimates duty rather than measuring temperature.
Suspend, thermal behavior, matching and recovery require attended hardware tests.

Protocol constants, framing and command ordering credit **Joshua Grisham** and
contributors' libfprint egismoc work ([MR !547](https://gitlab.freedesktop.org/libfprint/libfprint/-/merge_requests/547));
**Benjamin Berg** and **Microsoft** are credited for SDCP work and the specification.
The API and PAM behavior also credit the fprintd authors, including Daniel Drake
and Bastien Nocera. See [provenance](prototype/PROVENANCE.md),
[LGPL-2.1](prototype/COPYING), [GPL-2.0](COPYING.GPL-2.0), and
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES) for attribution and complete dependency
notices. Joshua's Python prototypes are research references, not a redistribution
permission. Any identified translated implementation needs permission before release.
