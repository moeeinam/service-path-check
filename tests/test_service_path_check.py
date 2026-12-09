import argparse
from contextlib import contextmanager, ExitStack
from io import BytesIO
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import service_path_check as check

SCRIPT = Path(check.__file__).resolve()
OK = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
ERROR = b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"


@contextmanager
def serve(sock, response=OK, tls=None, delay=0, repeat=1):
    sock.listen()
    sock.settimeout(3)
    problems = []
    requests = []

    def worker():
        try:
            for _ in range(repeat):
                connection, _ = sock.accept()
                with connection:
                    connection.settimeout(2)
                    try:
                        if tls:
                            connection = tls.wrap_socket(connection, server_side=True)
                        requests.append(connection.recv(4096))
                        if delay:
                            time.sleep(delay)
                        connection.sendall(response)
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                        pass
                    finally:
                        connection.close()
        except OSError as exc:
            problems.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        yield requests
    finally:
        thread.join(4)
        if thread.is_alive() or problems:
            raise RuntimeError(f"unhealthy loopback fixture: {problems}")


def invoke(host, port, *flags):
    finished = subprocess.run([sys.executable, str(SCRIPT), host, str(port), "--json", *flags],
                              text=True, capture_output=True, timeout=12, check=False)
    return finished.returncode, json.loads(finished.stdout)


class DNSUnit(unittest.TestCase):
    def test_native_dual_stack_fixture_preserves_first_address(self):
        infos = [
            (socket.AF_INET, 0, 0, "", ("127.0.0.1", 80)),
            (socket.AF_INET, 0, 0, "", ("127.0.0.2", 80)),
            (socket.AF_INET6, 0, 0, "", ("::1", 80, 0, 0)),
        ]
        with patch.object(socket, "getaddrinfo", return_value=infos) as gai:
            found = check.resolve_worker("example.invalid", 80)
        self.assertEqual(found["addresses"], {"ipv4": ("127.0.0.1", 80),
                                               "ipv6": ("::1", 80, 0, 0)})
        self.assertEqual(gai.call_args.args[2], socket.AF_UNSPEC)

    def test_missing_ipv6_family_distinct_from_failed_lookup(self):
        infos = [(socket.AF_INET, 0, 0, "", ("127.0.0.1", 80))]
        with patch.object(socket, "getaddrinfo", return_value=infos):
            self.assertNotIn("ipv6", check.resolve_worker("example.invalid", 80)["addresses"])
        with patch.object(socket, "getaddrinfo",
                          side_effect=socket.gaierror(socket.EAI_NONAME, "not found")):
            self.assertEqual(check.resolve_worker("example.invalid", 80)["status"],
                             "name-not-found")

    def test_temporary_is_not_timeout(self):
        self.assertEqual(check.classify_dns(socket.gaierror(socket.EAI_AGAIN, "temporary")),
                         {"status": "temporary-failure"})
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", .1)):
            self.assertEqual(check.resolve("example.invalid", 80, .1)["status"], "timeout")

    def test_numeric_literal_does_not_run_resolver(self):
        with patch.object(socket, "getaddrinfo") as resolver:
            result = check.resolve("::1", 80, 1)
        resolver.assert_not_called()
        self.assertEqual(result["source"], "numeric-literal")

    def test_input_rejects_line_injection_and_urls(self):
        for target in ["http://localhost/", "a\n.example", "a..", "x:80"]:
            with self.subTest(target=target), self.assertRaises(argparse.ArgumentTypeError):
                check.host_arg(target)
        for path in ["/hi\r\nX-Test: foo", "//other-host", "/space bar", "/hash#1"]:
            with self.subTest(path=path), self.assertRaises(argparse.ArgumentTypeError):
                check.path_arg(path)

    def test_http_status_parser_rejects_invalid(self):
        data = BytesIO(b"garbage\r\n\r\n")
        with patch.object(socket, "socket") as constructor:
            s = constructor.return_value
            s.recv.side_effect = lambda limit: data.read(limit)
            self.assertEqual(check.http_status(s, "localhost", 80, "/", 1),
                             {"status": "invalid-response"})


class LoopbackCLI(unittest.TestCase):
    @staticmethod
    def server_v4(stack):
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        sock.bind(("127.0.0.1", 0))
        return sock, sock.getsockname()[1]

    def test_real_native_localhost_https_control_precondition(self):
        found = check.resolve("localhost", 443, 3)
        self.assertEqual(found["source"], "os-getaddrinfo")
        self.assertIn("ipv4", found["addresses"])

    def test_real_http_204_and_request(self):
        with ExitStack() as stack:
            sock, port = self.server_v4(stack)
            requests = stack.enter_context(serve(sock))
            code, result = invoke("127.0.0.1", port, "--mode", "http", "--path", "/health")
        self.assertEqual(code, 0)
        self.assertEqual(result["families"]["ipv4"]["http"], {"status": "ok", "code": 204})
        self.assertIn(b"HEAD /health HTTP/1.1\r\n", requests[0])

    def test_real_http_error_is_not_a_tcp_failure(self):
        with ExitStack() as stack:
            sock, port = self.server_v4(stack)
            stack.enter_context(serve(sock, ERROR))
            code, result = invoke("127.0.0.1", port, "--mode", "http")
        self.assertEqual(code, 3)
        self.assertEqual(result["families"]["ipv4"]["tcp"]["status"], "ok")
        self.assertEqual(result["families"]["ipv4"]["http"],
                         {"status": "unexpected-status", "code": 503})

    def test_real_http_timeout(self):
        with ExitStack() as stack:
            sock, port = self.server_v4(stack)
            stack.enter_context(serve(sock, delay=.5))
            code, result = invoke("127.0.0.1", port, "--mode", "http", "--timeout", ".2")
        self.assertEqual(code, 3)
        self.assertEqual(result["families"]["ipv4"]["http"]["status"], "timeout")

    def test_loopback_dual_stack_negative_then_positive_control(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 sockets unavailable")
        found = check.resolve("localhost", 443, 3)
        if set(found.get("addresses", {})) != {"ipv4", "ipv6"}:
            self.skipTest("native resolver did not return both localhost families")
        with ExitStack() as stack:
            sock4, port = self.server_v4(stack)
            try:
                sock6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
                sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock6.bind(("::1", port))
            except OSError:
                self.skipTest("unable to bind IPv6 loopback fixture")
            stack.enter_context(serve(sock4, repeat=2))
            code, broken = invoke("localhost", port, "--mode", "http", "--require-all")
            self.assertEqual(code, 3)
            self.assertEqual(broken["families"]["ipv6"]["resolution"]["status"], "ok")
            self.assertEqual(broken["families"]["ipv6"]["tcp"]["status"], "refused")
            self.assertEqual(broken["families"]["ipv4"]["http"]["status"], "ok")
            stack.enter_context(serve(sock6))
            code, healthy = invoke("localhost", port, "--mode", "http", "--require-all")
            self.assertEqual(code, 0)
            self.assertEqual(healthy["successful_families"], ["ipv4", "ipv6"])

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI not installed")
    def test_real_tls_cert_rejected_then_trusted_and_wrong_name_rejected(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            cert, key = tmp / "cert.pem", tmp / "test-only.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", str(key), "-out", str(cert)],
                capture_output=True, check=True, timeout=10,
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            sock, port = self.server_v4(stack)
            stack.enter_context(serve(sock, tls=ctx, repeat=3))
            code, untrusted = invoke("localhost", port, "--mode", "https", "--family", "ipv4")
            self.assertEqual(code, 3)
            self.assertEqual(untrusted["families"]["ipv4"]["tls"]["status"], "certificate-error")
            code, trusted = invoke("localhost", port, "--mode", "https", "--family", "ipv4",
                                   "--ca-file", str(cert))
            self.assertEqual(code, 0)
            self.assertEqual(trusted["families"]["ipv4"]["tls"]["status"], "ok")
            self.assertEqual(trusted["families"]["ipv4"]["http"]["code"], 204)
            code, wrong = invoke("127.0.0.1", port, "--mode", "https", "--family", "ipv4",
                                 "--ca-file", str(cert))
            self.assertEqual(code, 3)
            self.assertEqual(wrong["families"]["ipv4"]["tls"]["status"], "certificate-error")


if __name__ == "__main__":
    unittest.main()
