#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Capture provenance: libfprint egismoc recordings, Joshua Grisham and contributors.
# This only reads repository fixture files. It never opens USB or runs a driver.
import argparse
import hashlib
import json
from pathlib import Path
import struct

base = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description="Extract recorded frames from a libfprint checkout; no device access.")
parser.add_argument("libfprint_checkout", type=Path)
source = parser.parse_args().libfprint_checkout.resolve()
records, manifest = [], []
for name in ("egismoc", "egismoc-05a1", "egismoc-0586", "egismoc-0587"):
    path = source / "tests" / name / "custom.pcapng"
    data = path.read_bytes()
    offset, sequence, last_command, count = 0, 0, b"", 0
    while offset < len(data):
        block_type, length = struct.unpack_from("<II", data, offset)
        if length < 12 or offset + length > len(data) or length % 4:
            raise ValueError("malformed pcapng block")
        if struct.unpack_from("<I", data, offset + length - 4)[0] != length:
            raise ValueError("pcapng block length mismatch")
        if block_type == 1:
            if struct.unpack_from("<H", data, offset + 8)[0] != 220:
                raise ValueError("expected USB_LINUX_MMAPPED")
        elif block_type == 6:
            sequence += 1
            captured = struct.unpack_from("<I", data, offset + 20)[0]
            packet = data[offset + 28:offset + 28 + captured]
            if len(packet) > 64 and packet[9] == 3:
                payload = packet[64:]
                if packet[8] == ord("S") and packet[10] == 2 and payload[:4] == b"EGIS":
                    last_command = payload[14:]
                    kind = "command"
                elif packet[8] == ord("C") and packet[10] == 0x81 and payload[:4] == b"SIGE":
                    kind = "list" if last_command.startswith(bytes.fromhex("50190400000140")) else "response"
                else:
                    offset += length
                    continue
                records.append(f"{name}:{sequence} {kind} {payload.hex()}")
                count += 1
        offset += length
    manifest.append({"source": str(path.relative_to(source)), "sha256": hashlib.sha256(data).hexdigest(), "frames": count})
(base / "recorded-frames.txt").write_text("\n".join(records) + "\n")
(base / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"Extracted {len(records)} frames, four upstream recordings; no device access.")
