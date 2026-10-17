# Egis driver actor

This LGPL-2.1-or-later crate implements the Egis `1c7a:0582` wire protocol over
nusb usbfs. Command framing and ordering credit Joshua Grisham's libfprint egismoc
driver. Test transport injection never changes production trust policy.

Each cold open resets once before claiming the same bus/port, then establishes a
fresh SDCP session. Initial Connect permits one bounded stale-reply recovery with
fresh randomness/key material. Certificate, signature and MAC failures do not
trigger recovery. Mutations never replay after an ambiguous response. Warm
sessions revalidate signed identity under current operation-start policy.

CHECK carries the complete chip inventory in LIST order, including foreign slots;
only metadata-authorized IDs can produce a match. Contact interrupts, reply
lengths/types, inventory uniqueness and enrollment commit status are checked.
Enrollment confirms ten captures and the final inventory; deletion confirms only
the exact selected ID. Foreign templates are not automatic garbage collection.
Every transfer and operation is bounded. Cancellation/sleep invalidate the session
and close transport; suspend requests bounded disarm first.

Fresh nonzero identify challenges are normal. Explicit zero-nonce firmware mode
requires a new trusted Connect for every attempt, never automatic fallback. The
conservative 30-second-active/90-second-cooling heat budget estimates duty, not
temperature. `inspect_attestation` reports signed identity/firmware hashes without
approving firmware or retaining an authentication session.

Diagnostics omit templates, IDs, nonces, MACs and secrets. Offline replay checks
recorded command bytes and cryptography; physical held-finger behavior, heat,
reset/suspend recovery and matching still need attended qualification. See
[offline checks](../../README.md) and [provenance](../../PROVENANCE.md).
