# Linux-PAM adapter

The Rust `pam_fprintd.so` preserves the Linux-PAM ABI and existing PAM files.
Reviewed services are `sudo`, `sudo-i` and `omarchy-lock-fingerprint`.
`polkit-1`, unknown services and every nonempty `PAM_RHOST` refuse fingerprint
locally. Ordinary consumers must be root; the existing native lock worker has a
separate exact daemon-side process proof. Password fallback remains the caller's
PAM-stack responsibility.

The adapter connects to the fixed system bus and pins the root-owned service.
The daemon classifies requester origin; PAM does not infer it from environment
variables. A failed conversation never arms. Each of at most three attempts has
a thirty-second finger wait, with bounded startup and stop/release cleanup.
`catch_unwind` guards the C ABI and the build rejects panic-abort configuration.
Its `pam_sm_setcred` hook is a no-op and creates no host credentials.

The real-libpam fixture uses disposable unprivileged namespaces and a mock daemon,
without host credentials, PAM configuration, system bus or sensor. Its results
cover control flow, not installed desktop qualification. See
[offline checks](../../README.md) and [provenance](../../PROVENANCE.md).
This adapter's stock messages and retry behavior retain fprintd attribution under
GPL-2.0-or-later.
