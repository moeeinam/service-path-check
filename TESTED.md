# Verification — v1.0.0

## Executed on 9 December 2026

Debian GNU/Linux 13 (x86-64), CPython 3.12.16; loopback only. No external
network host was probed. The test-only TLS certificate and private key were
generated in a disposable directory and removed by the test. They are not
included in the repository or release archive.

| Check | Result | Context |
| --- | --- | --- |
| Python compile and tab indentation checks | Pass | Source, demo, tests |
| Unit/integration suite | 12 passed, 0 skipped | Standard-library unittest |
| IPv4 HTTP 204, IPv6 TCP refusal, IPv6 restored to 204 | Pass | Real dual-stack loopback, OS resolver and same TCP port |
| HTTP 503 vs TCP success; HTTP read timeout | Pass | Real loopback fixtures |
| Reject untrusted certificate, trust explicit CA for localhost, reject IP SAN mismatch | Pass | Real loopback TLS |
| Missing host, missing IPv6 result, temporary resolver failure, resolver deadline | Pass | Deterministic unit fixtures; no packet-level DNS claim |
| Native Windows, WSL, Ubuntu 24.04 | Not run locally | CI jobs target Ubuntu 24.04 and Windows Server 2022; a configured workflow is not evidence that it passed |
| Routed IPv6, a corporate proxy or production endpoint | Not tested | Out of scope |

## Captured loopback output

```text
1) IPv4 listening; IPv6 address resolves but socket is not listening
localhost:38517 (http) | os-getaddrinfo: ok
ipv4 127.0.0.1 | resolution=ok  tcp=ok  tls=not-requested  http=ok (204)
ipv6 ::1 | resolution=ok  tcp=refused  tls=not-requested  http=not-run
exit=3
2) Same host and port; now each family has a listener
localhost:38517 (http) | os-getaddrinfo: ok
ipv4 127.0.0.1 | resolution=ok  tcp=ok  tls=not-requested  http=ok (204)
ipv6 ::1 | resolution=ok  tcp=ok  tls=not-requested  http=ok (204)
exit=0
```

The port varies by run. For inspection in your own environment, run
`python demo.py` and `python -m unittest discover -s tests -v`.
