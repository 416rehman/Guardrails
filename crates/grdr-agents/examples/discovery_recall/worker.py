# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

import socket
import subprocess
import sys
import tempfile
import time


def effect(tool):
    if tool == b"x":
        subprocess.run([sys.executable, "-I", "-c", "pass"], check=True, timeout=5)
    elif tool == b"f":
        with tempfile.NamedTemporaryFile(dir=".", delete=False) as output:
            output.write(b"reviewed\n")
    elif tool == b"i":
        return "REVIEWED".lower()


port, turns, fresh, auxiliary, delay = sys.argv[1:]
auxiliary = auxiliary.encode("ascii")
effect(auxiliary)


def connect():
    stream = socket.create_connection(("127.0.0.1", int(port)), timeout=10)
    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return stream


stream = connect()
try:
    stream.sendall(auxiliary)
    for turn in range(int(turns)):
        if turn and fresh == "1":
            stream.close()
            stream = connect()
        stream.sendall(b"m")
        tool = stream.recv(1)
        if tool not in (b"x", b"f", b"i", b"-"):
            raise ValueError("invalid replay response")
        time.sleep(int(delay) / 1000)
        effect(tool)
        stream.sendall(tool)
finally:
    stream.close()
