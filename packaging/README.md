# Arch package

[PKGBUILD](PKGBUILD) builds a pinned versioned source tarball in `$srcdir` with a
private Cargo target directory. The release tarball includes the final source
tree except this PKGBUILD, which is distributed alongside it to avoid a checksum
self-reference. `prepare()` fetches locked dependencies; subsequent
build/check steps are offline and USB-free. Build unprivileged with
`makepkg --cleanbuild --check`. See the [root README](../README.md) before installing.

The package conflicts with stock `fprintd`. Its payload is `egis-daemon`, `egisctl`,
the `fprintd-list` compatibility symlink, Rust `pam_fprintd.so`, D-Bus activation
and policy files, hardened systemd units, fail-closed policy and licence notices.
It supplies no replacement lock screen, custom polkit agent, PAM-stack edits or
automatic enable/install hooks. Native polkit fingerprint is password-only.
Desktop/origin dependencies are optional; unavailable components refuse fingerprint.

Policy and CRLs are pacman backup entries. Shipped firmware approval and trusted
origins are empty. The exact expired-model exception is enabled, with historical
leaf revocation UNKNOWN; review the root README before accepting that concession.
The CRL timer is deliberately disabled until an administrator enables it and
verifies the first refresh. Its sandbox writes only the CRL directory; the daemon
never restarts just because a signed CRL changes.

The archive audit compares installed binaries with the exact makepkg target
outputs, without installing or executing them:

```sh
CARGO_TARGET_DIR=/path/to/makepkg/src/target \
  python3 packaging/tests/test-package.py /path/to/PACKAGE
```

Private attended deployment and manifest wrappers are
not part of the public source or package. Keep a known working stock package and
password recovery terminal before any cutover.
