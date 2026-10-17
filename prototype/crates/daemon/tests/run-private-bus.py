#!/usr/bin/env python3
"""Provide a temporary activation entry to isolated private-bus contract tests.

No files are installed. A running fake service returns AlreadyRunning; an absent
fake service's /usr/bin/false fails activation, matching the unavailable case.
A private PID namespace keeps ancestry checks within this fixture process tree.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="egis-private-bus-") as directory:
    services = Path(directory) / "dbus-1/services"
    services.mkdir(parents=True)
    (services / "net.reactivated.Fprint.service").write_text(
        "[D-BUS Service]\nName=net.reactivated.Fprint\nExec=/usr/bin/false\n")
    environment = dict(os.environ, XDG_DATA_HOME=directory, XDG_DATA_DIRS=directory,
        EGIS_PRIVATE_TEST_BUS="1")
    namespace = ["bwrap", "--bind", "/", "/", "--unshare-pid", "--proc", "/proc", "--dev", "/dev",
        "--die-with-parent"]
    # Preserve the mount capability already granted by the documented disposable
    # UID-0 harness; production-origin tests overlay synthetic /proc fields.
    if os.geteuid() == 0:
        namespace += ["--cap-add", "CAP_SYS_ADMIN"]
    result = subprocess.run([*namespace, "--", "dbus-run-session", "--", *sys.argv[1:]], env=environment, check=False)
    raise SystemExit(result.returncode)
