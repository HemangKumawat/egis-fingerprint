# Development and offline checks

This workspace contains the SDCP core, USB driver actor, root-private enrollment
store, fprintd-compatible daemon/CLI and Linux-PAM adapter. See the
[root README](../README.md) for supported hardware, policy and installation.
These tests do not establish physical sensor or installed desktop qualification.

Use a private target directory for each source tree. Sharing targets across frozen
snapshots can reuse stale artifacts with identical Cargo identities and older
mtimes. From `prototype/`, with the locked crates already cached:

```sh
export CARGO_TARGET_DIR="$(mktemp -d /tmp/egis-check.XXXXXXXX)"
cargo test --workspace --locked --offline
cargo test -p egis-offline-core --test recorded_sdcp --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo fmt --all --check
```

The ignored D-Bus tests need `dbus-daemon`, `dbus-run-session`, bubblewrap and
working unprivileged user namespaces. Run the ordinary private-bus group with the
activation fixture; it creates a temporary bus and a PID namespace so ancestry
checks stay within the fixture, never the host system bus:

```sh
python3 crates/daemon/tests/run-private-bus.py cargo test -p egis-daemon \
  --test private_bus --test phase2_bus --test origin_events --test stock_watch \
  --locked --offline -- --ignored --test-threads=1 \
  --skip production_root_origin_gate_single_arm_and_signal_revocation \
  --skip production_origin_recheck_withholds_late_match_and_enrollment_completion
python3 crates/daemon/tests/run-private-bus.py cargo test -p egis-daemon \
  --test stock_native --locked --offline -- \
  --ignored --exact stock_full_native_policy --nocapture
```

The JSON CLI fixture executes the built `egisctl` against a disposable fake system
bus and requires Python PyGObject. It covers actions, own-claim cancellation and
passive bounded events without hardware:

```sh
cargo test -p egis-daemon --test cli_json --locked --offline -- \
  --ignored --exact json_cli_private_bus_contract --nocapture
```

Select only the `stock_full_native_policy` parent: its child tests require the
namespace and fixture it creates. The two legacy scoped production tests skipped
above require a separate unprivileged UID-0 user/mount/PID namespace, synthetic
`/dev`, isolated `/run` and private bus. They mount read-only synthetic terminal
fields over their own process stat; there is no production policy override.
Never run them as host root or with host USB visible. Run the following as your
ordinary user, using this source tree's own target directory (not another
snapshot's target). UID 0 and mount authority exist only inside the namespace:

```sh
mkdir -p target
for test in \
  production_root_origin_gate_single_arm_and_signal_revocation \
  production_origin_recheck_withholds_late_match_and_enrollment_completion
do
  bwrap --cap-add CAP_SYS_ADMIN --unshare-user --uid 0 --gid 0 --unshare-pid \
    --ro-bind / / --bind "$PWD/target" "$PWD/target" --tmpfs /tmp --dev /dev \
    --proc /proc --tmpfs /run/dbus --tmpfs /run/user \
    python3 crates/daemon/tests/run-private-bus.py cargo test \
    --manifest-path "$PWD/Cargo.toml" -p egis-daemon --test phase2_bus \
    --locked --offline --target-dir "$PWD/target" -- \
    --ignored --test-threads=1 --exact "$test" || exit
done
```

The PAM fixture uses real libpam against a mock daemon in disposable fake-root
namespaces. Build the release module first; Python needs PyGObject (`python-gobject`
on Arch):

```sh
cargo build --workspace --release --locked --offline
python3 crates/pam/tests/native-consumer.py
python3 crates/pam/tests/panic-strategy.py
```

The recorded oracle includes 1,314 frames from four upstream recordings; see
[manifest](fixtures/manifest.json) and [provenance](PROVENANCE.md). Emulation keys
and synthetic signed devices are test-only. To regenerate fixture records, supply
the upstream libfprint checkout explicitly:

```sh
python3 fixtures/extract.py /path/to/libfprint-checkout
```

The driver tests do not enumerate or open USB. Full end-to-end acceptance still
requires attended native-lock, app test, enrollment and password-fallback checks
with the previous working package available for recovery.
