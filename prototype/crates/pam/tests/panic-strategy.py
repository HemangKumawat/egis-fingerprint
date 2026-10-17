#!/usr/bin/env python3
"""An abort override must fail compilation before it can reach a PAM host."""
from pathlib import Path
import subprocess
import tempfile

project = Path(__file__).resolve().parents[4]
with tempfile.TemporaryDirectory(prefix="egis-panic-strategy-") as target:
    result = subprocess.run([
    "cargo", "rustc", "--manifest-path", str(project / "prototype/Cargo.toml"),
    "-p", "pam-egis", "--lib", "--release", "--offline", "--locked", "--target-dir",
    target, "-j2", "--", "-C", "panic=abort",
], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
print(result.stdout, end="")
assert result.returncode != 0, "PAM must not compile under panic=abort"
assert "the Rust PAM module requires panic=unwind" in result.stdout
print("PASS: abort strategy rejected by the PAM compile guard; rebuild normally before packaging")
