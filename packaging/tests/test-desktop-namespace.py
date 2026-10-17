#!/usr/bin/env python3
"""Synthetic desktop socket only; no compositor, service, root or hardware."""
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest


class DesktopNamespace(unittest.TestCase):
    def test_hidden_runtime_refuses_and_read_only_runtime_bind_connects(self):
        with tempfile.TemporaryDirectory(prefix='egis-runtime-') as temporary:
            runtime = Path(temporary)
            (runtime / '1000').mkdir()
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(runtime / '1000/wayland-1'))
                server.listen(2)
                base = ['/usr/bin/bwrap', '--unshare-user', '--uid', '0', '--gid', '0',
                        '--ro-bind', '/', '/', '--tmpfs', '/run/user', '--unshare-net',
                        '--new-session', '--die-with-parent']
                client = ['/usr/bin/python3', '-c',
                          "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/user/1000/wayland-1'); print('CONNECT_OK')"]
                hidden = subprocess.run(base + ['--'] + client, capture_output=True, text=True)
                self.assertNotEqual(hidden.returncode, 0)
                self.assertIn('FileNotFoundError', hidden.stderr)
                fixed = subprocess.run(base + ['--ro-bind', temporary, '/run/user', '--'] + client,
                                       capture_output=True, text=True)
                self.assertEqual(fixed.returncode, 0, fixed.stderr)
                self.assertEqual(fixed.stdout.strip(), 'CONNECT_OK')
                connection, _ = server.accept()
                connection.close()


if __name__ == '__main__':
    unittest.main()
