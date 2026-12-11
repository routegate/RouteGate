"""Keep one loopback SOCKS stream open across the disposable Hybrid update."""
import json
from pathlib import Path
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def read_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        chunk = stream.recv(size - len(result))
        if not chunk:
            raise RuntimeError("sing-box stream disconnected during Hybrid update")
        result.extend(chunk)
    return bytes(result)


def allocate_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def probe(binary, fixture):
    port = allocate_port()
    cfg = fixture / "rollback-proxy.json"
    cfg.write_text(json.dumps({
        "log": {"disabled": True},
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [{"type": "direct", "tag": "local"}],
        "route": {"final": "local"},
    }))
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as origin:
        origin.daemon_threads = True
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        proxy = subprocess.Popen([binary, "run", "-c", str(cfg)])
        try:
            connect_deadline = time.monotonic() + 5
            while True:
                try:
                    stream = socket.create_connection(("127.0.0.1", port), timeout=1)
                    break
                except ConnectionRefusedError:
                    if proxy.poll() is not None or time.monotonic() >= connect_deadline:
                        raise
                    time.sleep(0.1)
            with stream:
                stream.settimeout(2)
                stream.sendall(b"\x05\x01\x00")
                if read_exact(stream, 2) != b"\x05\x00":
                    raise RuntimeError("unexpected SOCKS authentication reply")
                stream.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                               + struct.pack("!H", origin.server_address[1]))
                version, status, _, address_type = read_exact(stream, 4)
                if (version, status) != (5, 0) or address_type not in (1, 3, 4):
                    raise RuntimeError("sing-box could not open the loopback echo stream")
                address_length = {1: 4, 4: 16}.get(address_type)
                if address_length is None:
                    address_length = read_exact(stream, 1)[0]
                read_exact(stream, address_length + 2)

                deadline = time.monotonic() + 65
                count = 0
                while True:
                    payload = struct.pack("!I", count)
                    stream.sendall(payload)
                    if read_exact(stream, len(payload)) != payload:
                        raise RuntimeError("sing-box stream returned unexpected data")
                    if count == 0:
                        (fixture / "proxy-ready").touch()
                    if (fixture / "proxy-finished").exists():
                        print(f"sing-box stream stayed open across Hybrid upgrade and rollback ({count + 1} echoes)")
                        return
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Hybrid update did not finish before the proxy deadline")
                    count += 1
                    time.sleep(0.1)
        finally:
            if proxy.poll() is None:
                proxy.terminate()
                try:
                    proxy.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proxy.kill()
                    proxy.wait()


if __name__ == "__main__":
    # Let the finally block stop sing-box if the enclosing fixture exits first.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    probe(sys.argv[1], Path(sys.argv[2]))
