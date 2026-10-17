// SPDX-License-Identifier: LGPL-2.1-or-later
//! Exercise the shipped CLI without a host bus, privileges or sensor.
#[test]
#[ignore = "requires bwrap, private user namespaces and Python Gio"]
fn json_cli_private_bus_contract() {
    assert!(
        !rustix::process::geteuid().is_root(),
        "never run as host root"
    );
    let result = std::process::Command::new("/usr/bin/python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cli-json.py"))
        .arg(env!("CARGO_BIN_EXE_egisctl"))
        .status()
        .expect("start isolated CLI fixture");
    assert!(result.success());
}
