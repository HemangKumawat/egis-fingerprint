# Provenance and licences

The Rust core, driver, store and daemon are LGPL-2.1-or-later; see COPYING.
Wire constants, framing and protocol ordering derive from Joshua Grisham's
LGPL libfprint egismoc driver. His Galaxy Book Python prototypes were consulted
as protocol research references. Protocol facts are distinct from implementation
permission; any identified translated prototype implementation requires its
owner's permission before publication. The daemon implements the fprintd API
independently; API compatibility alone is not a claim to the upstream code.

The D-Bus configuration and polkit action policy derive from fprintd (GPL-2.0-or-later).
The PAM adapter preserves stock messages/retry behavior credited to Daniel Drake
and Bastien Nocera and is GPL-2.0-or-later. See ../COPYING.GPL-2.0.
Reference fprintd !232 commit: 1f5b4c1e75b49ec60d29ac205efe3544e860efa7.

Recorded fixtures derive from Joshua Grisham and contributors' libfprint MR !547,
commit 2d7c5277de08c6b29b3fac7447f17a516fbc4d1c (LGPL-2.1-or-later repository).
fixtures/manifest.json records original pcapng hashes. Recorded frames, connect
and model-certificate slices retain that attribution and licence. Public reference
PEMs come from that commit's sdcp/truststore and establish no production trust.
Run fixtures/extract.py with the upstream checkout to regenerate frame records.

Microsoft SDCP KDF vectors come from its MIT-licensed specification; the published
emulation private key is test-only. See LICENSE.microsoft-sdcp. Benjamin Berg's
SDCP work is also credited. Synthetic keys are never production trust anchors.

The Hyprland lock-notify wire declarations credit Maximilian Seidler (2025),
BSD-3-Clause; protocols/LICENSE.hyprland-lock-notify retains the complete notice.
No C fingerprint implementation, OpenSSL, libusb or Python prototype is shipped.
Platform libc/PAM remain operating-system dependencies.

../THIRD-PARTY-NOTICES contains complete cached-source notices for the locked
Linux normal/build dependency closure, including build tools conservatively.
Regenerate with ../packaging/generate-notices.py using the locked Cargo sources.
The package installs these notices with the binaries.
