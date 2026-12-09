#!/usr/bin/env python3
"""Check one authorised service endpoint; see --help and README."""
import argparse
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time

VERSION = "1.0.0"
SCHEMA_VERSION = 1
MAX_HEADER = 16_384
FAMILIES = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}
STATUSES = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n")


def step(status, **extra):
    return {"status": status, **extra}


def host_arg(raw):
    """Accept an IP literal or an IDNA hostname, not a URL."""
    try:
        if "%" not in raw:
            return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    try:
        name = raw.encode("idna").decode("ascii").lower()
        labels = name.rstrip(".").split(".")
        pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if (not name.endswith("..") and len(name.rstrip(".")) <= 253
                and all(re.fullmatch(pattern, x) for x in labels)):
            return name
    except UnicodeError:
        pass
    raise argparse.ArgumentTypeError("use an IP literal or a hostname, not a URL")


def path_arg(raw):
    if (len(raw) > 2048 or not raw.startswith("/") or raw.startswith("//")
            or any(ord(c) < 33 or ord(c) > 126 or c in "#\\" for c in raw)):
        raise argparse.ArgumentTypeError("use an ASCII origin-form path, e.g. /health")
    return raw


def classify_dns(exc):
    if exc.errno == socket.EAI_AGAIN:
        return step("temporary-failure")
    if exc.errno == socket.EAI_NONAME:
        return step("name-not-found")
    if getattr(socket, "EAI_NODATA", None) == exc.errno:
        return step("no-address-returned")
    return step("resolver-error", code=exc.errno)


def resolve_worker(host, port):
    try:
        items = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                   socket.IPPROTO_TCP)
        by_family = {}
        for family, _, _, _, addr in items:
            for label, kind in FAMILIES.items():
                if family == kind and label not in by_family:
                    by_family[label] = addr
        return step("ok", addresses=by_family)
    except socket.gaierror as exc:
        return classify_dns(exc)


def resolve(host, port, timeout):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.version == 4:
            addresses = {"ipv4": (str(ip), port)}
        else:
            addresses = {"ipv6": (str(ip), port, 0, 0)}
        return step("ok", source="numeric-literal", addresses=addresses)

    # getaddrinfo may block longer than socket timeouts. One killable child,
    # whose stdout is only our small JSON envelope, bounds the resolver phase.
    command = [sys.executable, "-I", __file__, "--_resolve", host, str(port)]
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, check=True)
        return {"source": "os-getaddrinfo", **json.loads(result.stdout)}
    except subprocess.TimeoutExpired:
        return step("timeout", source="os-getaddrinfo")
    except (OSError, ValueError, subprocess.CalledProcessError):
        return step("resolver-error", source="os-getaddrinfo")


def socket_error(exc):
    if isinstance(exc, TimeoutError):
        return step("timeout")
    if isinstance(exc, ConnectionRefusedError):
        return step("refused")
    return step("io-error", code=exc.errno)


def http_status(sock, host, port, path, timeout):
    authority = f"[{host}]" if ":" in host else host
    request = (f"HEAD {path} HTTP/1.1\r\nHost: {authority}:{port}\r\n"
               "User-Agent: service-path-check/1\r\nConnection: close\r\n\r\n")
    deadline = time.monotonic() + timeout

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        sock.settimeout(seconds)

    remaining()
    sock.sendall(request.encode("ascii"))
    header = bytearray()
    while b"\r\n\r\n" not in header and len(header) < MAX_HEADER:
        remaining()
        chunk = sock.recv(min(4096, MAX_HEADER - len(header)))
        if not chunk:
            break
        header.extend(chunk)
    match = STATUSES.match(header)
    if not match or b"\r\n\r\n" not in header:
        return step("invalid-response")
    code = int(match[1])
    return step("ok" if 200 <= code < 400 else "unexpected-status", code=code)


def check_family(label, address, args):
    tcp = step("not-run")
    tls = step("not-run" if args.mode == "https" else "not-requested")
    http = step("not-run" if args.mode != "tcp" else "not-requested")
    if address is None:
        return {"address": None, "resolution": step("no-address-returned"),
                "tcp": tcp, "tls": tls, "http": http}
    row = {"address": address[0], "resolution": step("ok"),
           "tcp": tcp, "tls": tls, "http": http}
    sock = None
    try:
        try:
            sock = socket.socket(FAMILIES[label], socket.SOCK_STREAM)
            sock.settimeout(args.timeout)
            sock.connect(tuple(address))
            row["tcp"] = step("ok")
        except OSError as exc:
            row["tcp"] = socket_error(exc)
            return row
        if args.mode == "https":
            try:
                context = ssl.create_default_context(cafile=args.ca_file)
                hostname = args.host.rstrip(".")
                sock = context.wrap_socket(sock, server_hostname=hostname)
                row["tls"] = step("ok", protocol=sock.version())
            except ssl.SSLCertVerificationError as exc:
                row["tls"] = step("certificate-error", code=exc.verify_code)
                return row
            except ssl.SSLError:
                row["tls"] = step("protocol-error")
                return row
            except OSError as exc:
                row["tls"] = socket_error(exc)
                return row
        if args.mode != "tcp":
            try:
                row["http"] = http_status(sock, args.host, args.port, args.path, args.timeout)
            except OSError as exc:
                row["http"] = socket_error(exc)
        return row
    finally:
        if sock is not None:
            sock.close()


def run(args):
    result = resolve(args.host, args.port, args.timeout)
    addresses = result.pop("addresses", {})
    wanted = list(FAMILIES) if args.family == "both" else [args.family]
    rows = {label: check_family(label, addresses.get(label), args) for label in wanted}
    if result["status"] != "ok":
        for row in rows.values():
            row["resolution"] = step("not-run")
    final_stage = "tcp" if args.mode == "tcp" else "http"
    successful = [label for label, row in rows.items() if row[final_stage]["status"] == "ok"]
    if not any(row["resolution"]["status"] == "ok" for row in rows.values()):
        code = 2
    elif not successful or (args.require_all and len(successful) != len(wanted)):
        code = 3
    else:
        code = 0
    return {"schema_version": SCHEMA_VERSION, "target": {"host": args.host, "port": args.port},
            "mode": args.mode, "resolution": result, "families": rows,
            "successful_families": successful, "exit_code": code}


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def cli(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 3 and argv[0] == "--_resolve":
        print(json.dumps(resolve_worker(host_arg(argv[1]), int(argv[2]))))
        return 0
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("host", type=host_arg)
    parser.add_argument("port", type=int)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--mode", choices=("tcp", "http", "https"), default="tcp")
    parser.add_argument("--family", choices=("both", *FAMILIES), default="both")
    parser.add_argument("--timeout", type=float, default=3.0, metavar="SECONDS",
                        help="deadline per stage, 0.1–10 seconds")
    parser.add_argument("--path", type=path_arg, default="/")
    parser.add_argument("--ca-file", help="explicit trust bundle for HTTPS; never disables validation")
    parser.add_argument("--require-all", action="store_true", help="require every selected family")
    parser.add_argument("--json", action="store_true", help="emit stable schema version 1")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")
    if not 0.1 <= args.timeout <= 10:
        parser.error("timeout must be in 0.1..10 seconds")
    if args.ca_file and args.mode != "https":
        parser.error("--ca-file requires HTTPS")
    result = run(args)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        origin = result["resolution"]
        print(f"{args.host}:{args.port} ({args.mode}) | {origin['source']}: {origin['status']}")
        for label, row in result["families"].items():
            states = [f"{k}={row[k]['status']}" for k in ("resolution", "tcp", "tls", "http")]
            suffix = f" ({row['http']['code']})" if "code" in row["http"] else ""
            print(f"{label} {row['address'] or '-'} | {'  '.join(states)}{suffix}")
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(cli())
