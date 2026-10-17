#!/usr/bin/env python3
"""Real libpam -> Rust adapter -> mock daemon contract, entirely offline.

The mock's classification decisions are explicit fixture inputs; real daemon
origin policy is covered by separate kernel/logind fixtures. No host bus,
credentials, sensor, PAM configuration or package state are used.
"""
import ctypes
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve()
PROJECT = HERE.parents[4]
LIBRARY = Path(os.environ.get("CARGO_TARGET_DIR", PROJECT / "prototype/target")) / "release/libpam_egis.so"
TOUCH_PROMPT = "Place your finger on the power-button sensor."
POSITIVE = {
    "local-kitty-sudo", "local-tmux-sudo", "sudo-i-match",
    "activation", "uwsm-kitty-no-session", "lock-native-quickshell",
    "lock-uwsm-no-session", "local-with-unrelated-ssh",
    "retry-second-match", "retry-third-match",
}
DAEMON_REFUSAL = {
    "local-vt-sudo",  # Native Phase7 permits reviewed kitty/tmux; scoped VT is optional.
    "ssh-sudo", "ssh-tmux-remote-client", "ssh-user-service",
    "ssh-user-service-disconnected", "unknown-origin", "inactive-session",
    "wrong-seat", "wrong-user", "lock-not-locked", "lock-wrong-client",
    "not-ready",
}
LOCAL_REFUSAL = {"polkit-native-socket", "polkit-remote-agent", "polkit-active-ssh-session", "polkit-no-socket", "rhost", "rhost-localhost", "unknown-service", "sshd-service", "login-service", "non-root"}
SCENARIOS = tuple(sorted(POSITIVE | DAEMON_REFUSAL | LOCAL_REFUSAL | {
    "unenrolled", "hung", "environment-only", "conversation-cancel",
    "lock-unenrolled", "lock-not-ready", "non-root-lock", "malformed-match",
    "nonfinal-match", "foreign-status", "old-status-before-start",
    "retries-exhausted", "retry-failure-message-cancel", "retry-second-prompt-cancel",
    "retry-disconnected", "finger-timeout", "lock-no-match",
}))


def service_for(mode):
    if mode.startswith("lock-") or mode == "non-root-lock":
        return "omarchy-lock-fingerprint"
    if mode.startswith("polkit-"):
        return "polkit-1"
    return {"unknown-service": "egis-offline", "sshd-service": "sshd", "login-service": "login", "sudo-i-match": "sudo-i"}.get(mode, "sudo")


def oracle(mode, role):
    from gi.repository import Gio, GLib
    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    retained = []
    generations = 0
    interface = Gio.DBusNodeInfo.new_for_xml("""<node><interface name='net.reactivated.Fprint.Device'>
    <method name='ListEnrolledFingers'><arg type='s' direction='in'/><arg type='as' direction='out'/></method>
    <method name='Claim'><arg type='s' direction='in'/></method><method name='Release'/>
    <method name='VerifyStartForService'><arg type='s' direction='in'/><arg type='s' direction='in'/></method>
    <method name='VerifyStartForServiceSocket'><arg type='s' direction='in'/><arg type='s' direction='in'/><arg type='h' direction='in'/></method>
    <method name='VerifyStop'/><signal name='VerifyStatus'><arg type='s'/><arg type='b'/></signal>
    </interface></node>""").interfaces[0]

    def emit(status="verify-match", done=True, sender=connection):
        sender.emit_signal(None, "/net/reactivated/Fprint/Device/0", "net.reactivated.Fprint.Device", "VerifyStatus", GLib.Variant("(sb)", (status, done)))
        return False

    def record(method):
        with open("/tmp/native-pam-calls", "a") as output:
            output.write(method + "\n")

    def call(_connection, _sender, _path, _interface, method, params, invocation):
        nonlocal generations
        record(method)
        if method == "ListEnrolledFingers":
            invocation.return_value(GLib.Variant("(as)", ([] if mode in {"unenrolled", "lock-unenrolled"} else ["right-index-finger"],)))
        elif method == "Claim" and mode == "hung":
            retained.append(invocation)
        elif method.startswith("VerifyStartForService"):
            generations += 1
            record(f"generation-{generations}")
            record("classify-once")
            values = params.unpack()
            assert values[:2] == ("any", service_for(mode)), (mode, values)
            if method == "VerifyStartForServiceSocket":
                descriptor = invocation.get_message().get_unix_fd_list().get(values[2])
                try:
                    with socket.socket(fileno=descriptor) as peer:
                        credentials = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        assert credentials[0] > 0
                        record("kernel-native-agent-socket")
                except OSError:
                    invocation.return_dbus_error("net.reactivated.Fprint.Error.PermissionDenied", "native agent socket missing")
                    return
            if mode in DAEMON_REFUSAL or mode == "lock-not-ready":
                invocation.return_dbus_error("net.reactivated.Fprint.Error.PermissionDenied", "fixture: origin or readiness refused")
                return
            if mode == "old-status-before-start":
                emit()
                GLib.timeout_add(20, lambda: (invocation.return_value(None), GLib.timeout_add(5, lambda: emit("verify-no-match")), False)[2])
                return
            invocation.return_value(None)
            if mode in {"retries-exhausted", "retry-failure-message-cancel", "retry-second-prompt-cancel", "lock-no-match"}:
                GLib.timeout_add(5, lambda: emit("verify-no-match"))
            elif mode == "retry-second-match":
                GLib.timeout_add(5, lambda: emit("verify-no-match" if generations < 2 else "verify-match"))
            elif mode == "retry-third-match":
                GLib.timeout_add(5, lambda: emit("verify-no-match" if generations < 3 else "verify-match"))
            elif mode == "retry-disconnected":
                GLib.timeout_add(5, lambda: emit("verify-no-match" if generations < 2 else "verify-disconnected"))
            elif mode == "finger-timeout":
                pass
            elif mode == "malformed-match":
                GLib.timeout_add(5, lambda: emit("verify-match "))
            elif mode == "nonfinal-match":
                GLib.timeout_add(5, lambda: emit("verify-match", False))
            elif mode == "foreign-status":
                # A distinct bus connection cannot authenticate the root service.
                foreign = Gio.DBusConnection.new_for_address_sync(os.environ["DBUS_SESSION_BUS_ADDRESS"], Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
                retained.append(foreign)
                GLib.timeout_add(5, lambda: emit(sender=foreign))
                GLib.timeout_add(20, lambda: emit("verify-no-match"))
            else:
                GLib.timeout_add(5, emit)
        else:
            invocation.return_value(None)

    connection.register_object("/net/reactivated/Fprint/Device/0", interface, call, None, None)
    connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", GLib.Variant("(su)", ("net.reactivated.Fprint", 4)), None, 0, -1, None)
    Path(f"/tmp/oracle-{role}-ready").touch()
    GLib.MainLoop().run()


def wait_for(path, process):
    deadline = time.monotonic() + 3
    while not Path(path).exists():
        if process.poll() is not None or time.monotonic() > deadline:
            raise AssertionError(f"fixture did not become ready: {path}")
        time.sleep(0.01)


def worker(mode):
    assert os.geteuid() == (1000 if mode in {"non-root", "non-root-lock"} else 0)
    assert os.environ.get("EGIS_NATIVE_PAM_SANDBOX") == "1"
    assert not Path("/dev/bus/usb").exists()
    assert not Path("/run/dbus/system_bus_socket").exists()
    Path("/run/dbus").mkdir()
    processes = []
    address = "unix:path=/tmp/fake-environment-bus" if mode == "environment-only" else "unix:path=/run/dbus/system_bus_socket"
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = address
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = address if mode == "environment-only" else "unix:path=/tmp/attacker-chosen-socket"
    services = Path("/tmp/services")
    services.mkdir()
    executable = f"/usr/bin/python3 {HERE} --oracle {mode} finger" if mode == "activation" else "/usr/bin/false"
    (services / "net.reactivated.Fprint.service").write_text(f"[D-BUS Service]\nName=net.reactivated.Fprint\nExec={executable}\n")
    config = Path("/tmp/bus.conf")
    config.write_text(f"""<busconfig><type>session</type><listen>{address}</listen><servicedir>{services}</servicedir>
    <policy context='default'><allow send_destination='*'/><allow receive_sender='*'/><allow own='*'/></policy></busconfig>""")
    peers = []
    saved_stdin = None
    try:
        bus = subprocess.Popen(["dbus-daemon", "--nofork", f"--config-file={config}"], stdout=subprocess.DEVNULL)
        processes.append(bus)
        wait_for(address.split("path=", 1)[1], bus)
        if mode != "activation":
            server = subprocess.Popen(["/usr/bin/python3", str(HERE), "--oracle", mode, "both"])
            processes.append(server)
            wait_for("/tmp/oracle-both-ready", server)
        if mode.startswith("polkit-") and mode != "polkit-no-socket":
            # Model the installed system helper's actual connected stdin socket.
            peers = list(socket.socketpair())
            saved_stdin = os.dup(0)
            os.dup2(peers[0].fileno(), 0)
        conf = Path("/tmp/pam-conf")
        conf.mkdir()
        service = service_for(mode)
        (conf / service).write_text(f"auth required {LIBRARY}\n")
        pam = ctypes.CDLL("libpam.so.0")
        libc = ctypes.CDLL("libc.so.6")
        libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        libc.calloc.restype = ctypes.c_void_p

        class Message(ctypes.Structure):
            _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]

        class Response(ctypes.Structure):
            _fields_ = [("text", ctypes.c_void_p), ("code", ctypes.c_int)]

        callback_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)), ctypes.POINTER(ctypes.POINTER(Response)), ctypes.c_void_p)

        class Conversation(ctypes.Structure):
            _fields_ = [("callback", callback_type), ("context", ctypes.c_void_p)]

        prompts, before_prompts, styles = [], [], []

        def conversation(count, messages, responses, _context):
            before_prompts.append(Path("/tmp/native-pam-calls").read_text().splitlines())
            for index in range(count):
                styles.append(messages[index].contents.style)
                prompts.append(messages[index].contents.text.decode())
            if mode == "conversation-cancel" or (
                mode == "retry-failure-message-cancel" and styles[-1] == 3
            ) or (
                mode == "retry-second-prompt-cancel" and prompts.count(TOUCH_PROMPT) == 2
            ):
                return 19
            responses[0] = ctypes.cast(libc.calloc(count, ctypes.sizeof(Response)), ctypes.POINTER(Response))
            return 0

        callback = callback_type(conversation)
        conv = Conversation(callback, None)
        handle = ctypes.c_void_p()
        assert pam.pam_start_confdir(service.encode(), b"alice", ctypes.byref(conv), str(conf).encode(), ctypes.byref(handle)) == 0
        rhost = ctypes.create_string_buffer(b"localhost" if mode == "rhost-localhost" else b"remote-host")
        if mode in {"rhost", "rhost-localhost"}:
            assert pam.pam_set_item(handle, 4, rhost) == 0
        started = time.monotonic()
        result = pam.pam_authenticate(handle, 0)
        elapsed = time.monotonic() - started
        pam.pam_end(handle, result)
        calls = Path("/tmp/native-pam-calls").read_text().splitlines() if Path("/tmp/native-pam-calls").exists() else []
        start = "VerifyStartForServiceSocket" if service == "polkit-1" else "VerifyStartForService"
        exhausted = {"retries-exhausted", "lock-no-match", "foreign-status", "old-status-before-start"}
        expected = 0 if mode in POSITIVE else (11 if mode in exhausted else (7 if mode in {"malformed-match", "nonfinal-match"} else 9))
        assert result == expected, (mode, result, elapsed, calls)
        for before, prompt, style in zip(before_prompts, prompts, styles):
            if prompt == TOUCH_PROMPT:
                assert style == 4 and "Claim" in before, (mode, before, style)
                assert before.count("Claim") == before.count(start) + 1, (mode, before)
            elif prompt == "Failed to match fingerprint":
                assert style == 3, (mode, styles)
            elif prompt == "Verification timed out":
                assert style == 4, (mode, styles)
            else:
                assert prompt == "An unknown error occurred" and style == 3, (mode, prompts, styles)
        attempts = calls.count("classify-once")
        assert attempts <= 3, (mode, calls)
        assert [name for name in calls if name.startswith("generation-")] == [f"generation-{n}" for n in range(1, attempts + 1)], (mode, calls)
        starts = [index for index, name in enumerate(calls) if name == start]
        for previous, current in zip(starts, starts[1:]):
            between = calls[previous + 1:current]
            assert between.index("VerifyStop") < between.index("Release") < between.index("Claim"), (mode, calls)
        # No logind service exists in this bus: PAM must not classify/recheck.
        assert not any(name in calls for name in ("GetSessionByPID", "ListUsers", "ListSessions", "Display"))
        if mode in POSITIVE:
            wanted = {"retry-second-match": 2, "retry-third-match": 3}.get(mode, 1)
            assert prompts == [item for _ in range(wanted - 1) for item in (TOUCH_PROMPT, "Failed to match fingerprint")] + [TOUCH_PROMPT], (mode, prompts)
            assert attempts == wanted, (mode, calls)
        if mode in exhausted:
            assert prompts == [item for _ in range(3) for item in (TOUCH_PROMPT, "Failed to match fingerprint")], (mode, prompts)
            assert attempts == 3, (mode, calls)
        if mode in {"retry-failure-message-cancel", "retry-second-prompt-cancel"}:
            assert attempts == 1, (mode, calls)
            assert calls[-2:] == ["VerifyStop", "Release"], (mode, calls)
        if mode == "retry-disconnected":
            assert attempts == 2 and prompts.count("Failed to match fingerprint") == 1, (mode, prompts, calls)
        if mode.startswith("polkit-"):
            assert not calls and not prompts, (mode, calls, prompts)
        if mode in LOCAL_REFUSAL | {"unenrolled", "lock-unenrolled", "environment-only", "non-root-lock"}:
            assert "Claim" not in calls and start not in calls, (mode, calls)
        if mode == "conversation-cancel":
            assert start not in calls and "Release" in calls
        if mode == "finger-timeout":
            assert attempts == 1 and prompts == [TOUCH_PROMPT, "Verification timed out"], (mode, calls, prompts)
            assert 29.9 <= elapsed < 32, (mode, elapsed)
        else:
            assert elapsed < (3.6 if mode == "hung" else 2.5), (mode, elapsed)
        if service == "omarchy-lock-fingerprint":
            assert elapsed < 0.8, (mode, elapsed)
        print(json.dumps({"test": mode, "pam_service": service, "pam_result": result, "seconds": round(elapsed, 3), "prompts": len(prompts), "daemon_classifications": calls.count("classify-once"), "methods": calls, "real_consumer_qualified": False}), flush=True)
    finally:
        if saved_stdin is not None:
            os.dup2(saved_stdin, 0)
            os.close(saved_stdin)
        for peer in peers:
            peer.close()
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--oracle":
        oracle(sys.argv[2], sys.argv[3])
    elif len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        assert LIBRARY.is_file(), "build the release Rust PAM module first"
        for scenario in SCENARIOS:
            fixture_uid = "1000" if scenario in {"non-root", "non-root-lock"} else "0"
            command = ["bwrap", "--unshare-user", "--uid", fixture_uid, "--gid", fixture_uid, "--ro-bind", "/", "/", "--tmpfs", "/run", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--unshare-ipc", "--unshare-pid", "--new-session", "--die-with-parent", "--setenv", "EGIS_NATIVE_PAM_SANDBOX", "1", "/usr/bin/python3", str(HERE), "--worker", scenario]
            subprocess.run(command, check=True, timeout=40 if scenario == "finger-timeout" else 12)
        print(f"{len(SCENARIOS)} isolated real-libpam consumer scenarios passed")
