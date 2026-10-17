# Authentication policy

Production loads `/etc/egis-fingerprint/policy.json`. Policy, certificates, CRLs
and fallback evidence must be root-owned regular single-link files, with safe
root-owned parents and no group/other write permission. Symlinks, unknown fields
and oversized input reject. The [root README](../README.md) explains firmware
approval and the exact enabled model-expiry concession.

CRLs reload for every operation and are checked at operation start. Pinned issuer
certificates, signatures, validity windows and CRL Number/TBS high-water marks
remain mandatory. A different valid ECDSA signature over identical TBS content
is not equivocation. A root-owned mode-0600 `.crl-high-water.json` persists accepted
floors across restarts. Complete filesystem rollback of both floor and cache is
outside that guarantee; do not reset floors to repair a refusal.

The independently invoked `egisctl refresh-crls` serializes writers. Each issuer
updates independently after signature/freshness/floor checks. Durable floor writes
precede cache writes using temporary files, fsync, rename and directory fsync.
Interrupted updates fail closed until a valid cache meets the floor. A corrupt
floor cannot be reset by maintenance. Microsoft distribution transport does not
authenticate CRLs: pinned signatures and monotonic floors do. There is no stale
CRL bypass; enable and verify the packaged refresh timer as described at the root.

`approved_firmware` is empty by default. Fresh nonzero identify challenges are
mandatory unless `zero_nonce_firmware_fallback` explicitly supplies a reason and
root-owned hash-pinned hardware evidence. That mode consumes at most one attempt
per newly attested key, including cancellation/failure, and never activates from
an error automatically. Session secrets are not persisted.

`trusted-origins.json` is a separate bounded strict policy, empty by default, for
peers that already possess root authority. It pins a Tailscale StableID and
optional exact node DNS identity, resolved against the authenticated session's
literal address through a fixed local socket/CLI. Failure preserves refusal.
It permits explicitly trusted remote presence during local enrollment policy;
direct remote authentication and native `polkit-1` remain refused.
