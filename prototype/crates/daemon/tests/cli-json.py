#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Actual egisctl consumer against a synthetic-root, hardware-free private bus."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve()
DEVICE = "/net/reactivated/Fprint/Device/0"
INTERFACE = "net.reactivated.Fprint.Device"
SERVICE = "net.reactivated.Fprint"


def oracle():
    from gi.repository import Gio, GLib
    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    retained = []
    info = Gio.DBusNodeInfo.new_for_xml("""<node><interface name='net.reactivated.Fprint.Device'>
      <method name='ListEnrolledFingers'><arg type='s' direction='in'/><arg type='as' direction='out'/></method>
      <method name='Claim'><arg type='s' direction='in'/></method><method name='Release'/>
      <method name='EnrollStart'><arg type='s' direction='in'/></method><method name='EnrollStop'/>
      <method name='DeleteEnrolledFinger'><arg type='s' direction='in'/></method>
      <signal name='VerifyStatus'><arg type='s'/><arg type='b'/></signal>
      <signal name='EnrollStatus'><arg type='s'/><arg type='b'/></signal>
      <signal name='VerifyFingerSelected'><arg type='s'/></signal>
      <property name='name' type='s' access='read'/><property name='scan-type' type='s' access='read'/>
      <property name='num-enroll-stages' type='i' access='read'/>
      <property name='finger-present' type='b' access='read'/><property name='finger-needed' type='b' access='read'/>
      </interface></node>""").interfaces[0]

    def emit(member, signature, values, sender=connection):
        sender.emit_signal(None, DEVICE, INTERFACE, member, GLib.Variant(signature, values))
        return False

    def method(_connection, sender, _path, _interface, name, params, invocation):
        with open("/tmp/calls", "a") as calls:
            calls.write(json.dumps([name, sender]) + "\n")
        mode = Path("/tmp/mode").read_text()
        if name == "ListEnrolledFingers" and mode != "delay-list":
            fingers = ["invalid-finger"] if mode == "invalid-list" else ["right-index-finger"]
            invocation.return_value(GLib.Variant("(as)", (fingers,)))
        elif (name, mode) in [("Claim", "deny-claim"), ("EnrollStart", "deny-enroll"),
                               ("DeleteEnrolledFinger", "deny-delete")]:
            invocation.return_dbus_error("net.reactivated.Fprint.Error.PermissionDenied", "polkit authorization denied or cancelled")
        elif (name, mode) in [("Claim", "delay-claim"), ("EnrollStart", "delay-enroll"),
                               ("DeleteEnrolledFinger", "delay-delete")]:
            def complete():
                invocation.return_value(None)
                if name == "EnrollStart":
                    emit("EnrollStatus", "(sb)", ("enroll-completed", True))
                return False
            GLib.timeout_add(3600, complete)
        elif name == "ListEnrolledFingers" and mode == "delay-list":
            GLib.timeout_add(3600, lambda: invocation.return_value(GLib.Variant("(as)", (["right-index-finger"],))))
        elif (name, mode) in [("Claim", "hang-claim"), ("DeleteEnrolledFinger", "hang-delete")]:
            retained.append(invocation)
        else:
            invocation.return_value(None)
            if name == "EnrollStart" and mode != "hang-enroll":
                GLib.timeout_add(20, lambda: emit("EnrollStatus", "(sb)", ("enroll-stage-passed", False)))
                GLib.timeout_add(40, lambda: emit("EnrollStatus", "(sb)", ("enroll-completed", True)))

    def property_value(_connection, _sender, _path, _interface, name):
        kind, value = {"name": ("s", "Synthetic Egis device"), "scan-type": ("s", "press"),
                       "num-enroll-stages": ("i", 10), "finger-present": ("b", False),
                       "finger-needed": ("b", False)}[name]
        return GLib.Variant(kind, value)

    foreign = Gio.DBusConnection.new_for_address_sync(os.environ["DBUS_SESSION_BUS_ADDRESS"],
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)

    def tick():
        mode = Path("/tmp/mode").read_text()
        if mode == "watch":
            emit("VerifyStatus", "(sb)", ("verify-no-match", True), foreign)
            emit("VerifyFingerSelected", "(s)", ("right-index-finger",))
            emit("EnrollStatus", "(sb)", ("enroll-stage-passed", False))
            emit("VerifyStatus", "(sb)", ("verify-no-match", True))
        elif mode == "owner-loss":
            connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "ReleaseName",
                                 GLib.Variant("(s)", (SERVICE,)), None, 0, -1, None)
            Path("/tmp/mode").write_text("idle")
        elif mode == "malformed-event":
            emit("VerifyStatus", "(sb)", ("verify-match ", True))
        return True

    connection.register_object(DEVICE, info, method, property_value, None)
    connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                         GLib.Variant("(su)", (SERVICE, 4)), None, 0, -1, None)
    GLib.timeout_add(100, tick)
    Path("/tmp/oracle-ready").touch()
    GLib.MainLoop().run()


def wait_for(predicate, process):
    deadline = time.monotonic() + 3
    while not predicate():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise AssertionError("fixture did not become ready")
        time.sleep(0.01)


def worker(binary):
    assert os.geteuid() == 0 and os.environ.get("EGIS_CLI_SANDBOX") == "1"
    assert not Path("/dev/bus/usb").exists() and not Path("/run/dbus/system_bus_socket").exists()
    records = []

    def run(*arguments, ok=True):
        result = subprocess.run([binary, "--json", *arguments], capture_output=True, text=True, timeout=8)
        values = [json.loads(line) for line in result.stdout.splitlines()]
        assert values and values[-1]["ok"] is ok, (arguments, result.returncode, result.stdout, result.stderr)
        assert (result.returncode == 0) is ok
        records.append(arguments)
        return values

    # A missing bus must not hide malformed input behind connection errors.
    for args in [("watch", "--seconds", "0"), ("watch", "--events", "1025"), ("status", "extra"), ("--json",)]:
        value = run(*args, ok=False)[0]
        assert "connect" not in value["error"].lower()
    Path("/run/dbus").mkdir()
    services = Path("/tmp/services")
    services.mkdir()
    (services / "net.reactivated.Fprint.service").write_text("[D-BUS Service]\nName=net.reactivated.Fprint\nExec=/usr/bin/false\n")
    address = "unix:path=/run/dbus/system_bus_socket"
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = address
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=/tmp/attacker-bus"
    config = Path("/tmp/bus.conf")
    config.write_text(f"""<busconfig><type>session</type><listen>{address}</listen><servicedir>{services}</servicedir>
      <policy context='default'><allow send_destination='*'/><allow receive_sender='*'/><allow own='*'/></policy></busconfig>""")
    Path("/tmp/mode").write_text("idle")
    Path("/tmp/calls").touch()
    processes = []
    try:
        bus = subprocess.Popen(["dbus-daemon", "--nofork", f"--config-file={config}"], stdout=subprocess.DEVNULL)
        processes.append(bus)
        wait_for(lambda: Path("/run/dbus/system_bus_socket").exists(), bus)
        server = subprocess.Popen(["/usr/bin/python3", str(HERE), "--oracle"])
        processes.append(server)
        wait_for(lambda: Path("/tmp/oracle-ready").exists(), server)
        value = run("status")[0]
        assert value["device"]["name"] == "Synthetic Egis device"
        assert Path("/tmp/calls").read_text() == "", "status must not Claim or touch hardware"
        assert run("list", "alice")[0]["fingers"] == ["right-index-finger"]
        Path("/tmp/mode").write_text("invalid-list")
        assert "invalid enrolled" in run("list", "alice", ok=False)[0]["error"]
        Path("/tmp/mode").write_text("idle")
        assert run("enroll", "alice", "right-index-finger")[0]["status"] == "enroll-completed"
        assert run("delete", "alice", "right-index-finger")[0]["finger"] == "right-index-finger"
        # Each actual CLI method survives the old 3-second startup deadline.
        for mode, action in [("delay-claim", "enroll"), ("delay-enroll", "enroll"), ("delay-delete", "delete")]:
            Path("/tmp/mode").write_text(mode)
            started = time.monotonic()
            run(action, "alice", "right-index-finger")
            assert 3.4 <= time.monotonic() - started < 8
        for mode, action in [("deny-claim", "enroll"), ("deny-enroll", "enroll"), ("deny-delete", "delete")]:
            Path("/tmp/mode").write_text(mode)
            error = run(action, "alice", "right-index-finger", ok=False)[0]["error"]
            assert "PermissionDenied" in error and "denied or cancelled" in error and "timed out" not in error
        Path("/tmp/mode").write_text("delay-list")
        started = time.monotonic()
        assert "setup operation timed out" in run("list", "alice", ok=False)[0]["error"]
        assert 2.8 <= time.monotonic() - started < 3.6
        Path("/tmp/mode").write_text("idle")
        Path("/tmp/mode").write_text("hang-claim")
        Path("/tmp/calls").write_text("")
        process = subprocess.Popen([binary, "--json", "enroll", "alice", "right-index-finger"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(process)
        wait_for(lambda: "Claim" in Path("/tmp/calls").read_text(), process)
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode != 0 and "cancelled" in json.loads(stdout)["error"], (stdout, stderr)
        records.append(("claim", "SIGINT"))
        Path("/tmp/mode").write_text("idle")
        # No fake logind: existing origin checks must refuse before a claim.
        before = Path("/tmp/calls").read_text()
        run("verify", "alice", ok=False)
        assert Path("/tmp/calls").read_text() == before
        for action, method in [("enroll", "EnrollStart"), ("delete", "DeleteEnrolledFinger")]:
            Path("/tmp/mode").write_text("hang-" + action)
            Path("/tmp/calls").write_text("")
            process = subprocess.Popen([binary, "--json", action, "alice", "right-index-finger"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            processes.append(process)
            wait_for(lambda: method in Path("/tmp/calls").read_text(), process)
            process.send_signal(signal.SIGINT)
            stdout, stderr = process.communicate(timeout=3)
            value = json.loads(stdout)
            assert process.returncode != 0 and value["ok"] is False and "cancelled" in value["error"], (stdout, stderr)
            calls = [json.loads(line) for line in Path("/tmp/calls").read_text().splitlines()]
            assert calls[-1][0] == "Release" and len({sender for _, sender in calls}) == 1
            if action == "enroll": assert calls[-2][0] == "EnrollStop"
            records.append((action, "SIGINT"))
        Path("/tmp/calls").write_text("")
        Path("/tmp/mode").write_text("watch")
        events = run("watch", "--seconds", "3", "--events", "3")
        assert [event["event"] for event in events[:-1]] == ["VerifyFingerSelected", "EnrollStatus", "VerifyStatus"]
        assert events[-1]["events"] == 3
        assert Path("/tmp/calls").read_text() == "", "watch must be passive"
        Path("/tmp/mode").write_text("idle")
        started = time.monotonic()
        assert run("watch", "--seconds", "1")[0]["events"] == 0
        assert 0.9 <= time.monotonic() - started < 3
        process = subprocess.Popen([binary, "--json", "watch", "--seconds", "3"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(process)
        time.sleep(0.15)
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode == 0 and json.loads(stdout)["events"] == 0, (stdout, stderr)
        assert Path("/tmp/calls").read_text() == ""
        records.append(("watch", "SIGINT"))
        Path("/tmp/mode").write_text("malformed-event")
        assert "invalid status" in run("watch", "--seconds", "3", ok=False)[0]["error"]
        Path("/tmp/mode").write_text("idle")
        process = subprocess.Popen([binary, "--json", "watch", "--seconds", "3"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(process)
        time.sleep(0.15)
        Path("/tmp/mode").write_text("owner-loss")
        stdout, stderr = process.communicate(timeout=3)
        value = json.loads(stdout)
        assert process.returncode != 0 and "owner changed" in value["error"], (stdout, stderr)
        assert Path("/tmp/calls").read_text() == ""
        records.append(("watch", "owner-loss"))
        print(f"JSON CLI: {len(records)} consumer cases passed")
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=3)


if __name__ == "__main__":
    if sys.argv[1] == "--oracle":
        oracle()
    elif sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        assert os.geteuid() != 0, "never run this fixture as host root"
        raise SystemExit(subprocess.call(["bwrap", "--unshare-user", "--uid", "0", "--gid", "0",
            "--ro-bind", "/", "/", "--tmpfs", "/run", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc",
            "--unshare-net", "--unshare-ipc", "--unshare-pid", "--new-session", "--die-with-parent",
            "--setenv", "EGIS_CLI_SANDBOX", "1", "/usr/bin/python3", str(HERE), "--worker", sys.argv[1]]))
