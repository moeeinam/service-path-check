#!/usr/bin/env python3
"""Demonstrate the two-family loopback controls without touching host configuration."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import subprocess
import sys
import threading
from pathlib import Path

import service_path_check as check

SCRIPT = Path(check.__file__).resolve()


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


class V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def begin(server, stack):
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05},
                              daemon=True)
    worker.start()
    stack.callback(worker.join, 2)
    stack.callback(server.shutdown)


def main():
    addresses = check.resolve("localhost", 443, 3).get("addresses", {})
    if {key: value[0] for key, value in addresses.items()} != {
            "ipv4": "127.0.0.1", "ipv6": "::1"}:
        print("SKIP: the first localhost address in each family is not 127.0.0.1 / ::1")
        return 77
    with ExitStack() as stack:
        try:
            v4 = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
            port = v4.server_address[1]
            v6 = stack.enter_context(V6Server(("::1", port), Handler,
                                             bind_and_activate=False))
            v6.server_bind()  # Reserve exactly this port without listening yet.
        except OSError as exc:
            print(f"SKIP: unable to bind both loopback families: {exc}")
            return 77
        begin(v4, stack)
        command = [sys.executable, str(SCRIPT), "localhost", str(port),
                   "--mode", "http", "--require-all"]
        print("1) IPv4 listening; IPv6 address resolves but socket is not listening", flush=True)
        before = subprocess.run(command, timeout=15, check=False).returncode
        print(f"exit={before}", flush=True)
        v6.server_activate()
        begin(v6, stack)
        print("2) Same host and port; now each family has a listener", flush=True)
        after = subprocess.run(command, timeout=15, check=False).returncode
        print(f"exit={after}", flush=True)
        return 0 if (before, after) == (3, 0) else 1


if __name__ == "__main__":
    sys.exit(main())
