# Service Path Check

A small, no-dependency CLI that tells you whether **one service endpoint** gets stuck at name resolution, TCP, TLS or HTTP. See IPv4 and IPv6 side by side before reaching for resolver or network configuration. Only use it on local systems or services you are authorised to troubleshoot.

## Quick start

Requires Python 3.10+ and the Python SSL module for HTTPS. Download/extract the repository source and open a terminal in that folder. There is no package to install and the CLI does not need admin permissions.

**Ubuntu shell**
```bash
python3 service_path_check.py --version
python3 demo.py
python3 -m unittest discover -s tests -v
```

**Windows PowerShell**
```powershell
py -3 service_path_check.py --version
py -3 demo.py
py -3 -m unittest discover -s tests -v
```

If `py` is unavailable but Python is installed and on PATH, use `python`. The demo starts disposable HTTP listeners **only** on loopback, uses an ephemeral port, and requires that your resolver return both `127.0.0.1` and `::1` for `localhost`. It changes no host settings and shuts down both listeners on exit.

On the test host, both families resolved, but IPv6 initially refused TCP; adding an IPv6 listener on the same port made both sides return HTTP 204. That demonstrates a difference in service listening, not a DNS or routed IPv6 outage. See [the captured lab output](TESTED.md).

## Check an owned endpoint

Supply exactly one hostname or IP literal and one TCP port. Examples below assume a service you've already started on your loopback interface. Replace `8765` with that service's port.

| Check | Ubuntu | Windows PowerShell |
| --- | --- | --- |
| TCP only | `python3 service_path_check.py localhost 8765` | `py -3 service_path_check.py localhost 8765` |
| Require both, expose HTTP status | `python3 service_path_check.py localhost 8765 --mode http --path /health --require-all --json` | `py -3 service_path_check.py localhost 8765 --mode http --path /health --require-all --json` |
| HTTPS with a local CA | `python3 service_path_check.py localhost 8443 --mode https --ca-file lab-ca.pem` | `py -3 service_path_check.py localhost 8443 --mode https --ca-file lab-ca.pem` |

Exit codes: **0** = at least one requested family completed the selected mode (all if `--require-all`); **2** = no usable address for selected families; **3** = a usable address exists but the chosen probe did not meet its success policy; **64** = bad CLI input. JSON schema 1 reports `resolution`, then per-family `resolution`, `tcp`, `tls` and `http` states; the exit code also appears in the JSON record. Use `--family ipv4` or `--family ipv6` to check only that family.

| Observation | What it says | What it doesn't say |
| --- | --- | --- |
| OS lookup `ok`, IPv6 `no-address-returned` | Native app resolution returned no IPv6 address for the name | An authoritative AAAA record does not exist |
| `name-not-found`, `temporary-failure`, `timeout` | OS reported name unavailable, temporary failure, or the worker reached its deadline, respectively | Raw DNS RCODE, DNSSEC result or which resolver failed |
| TCP `refused`, TLS and HTTP `not-run` | TCP did not connect | Which firewall, listener or route caused it |
| TLS `certificate-error` | Trust or identity verification failed | That the service should be used with verification disabled |
| HTTP 503 | TCP and, for HTTPS, TLS completed; the HTTP responder returned 503 | Whether another path or a browser session would pass |

## Scope and limitations

- The resolution phase calls the OS `getaddrinfo(AF_UNSPEC)` in a bounded child process, not a raw DNS client. Local names, aliases, split DNS, hosts entries, and caches can affect it. A/AAAA are DNS record types, not direct observations of this tool. Numeric IP input skips the name resolver.
- Probes the **first address per selected family only**, sequentially, not in Happy Eyeballs order. No port ranges, retries, redirect following, proxy use, discovery, network configuration changes, or telemetry. A name with more endpoints needs a separate authorised check on the address of interest.
- Uses one TCP connection per returned family. HTTPS validates trust and hostname/IP with the platform trust setup, or with the explicitly supplied CA bundle. It never disables verification.
- Sends an HTTP/1.1 HEAD request and reads a capped 16 KiB header under a deadline. An HTTP 2xx/3xx response counts as an HTTP response success; redirects are not followed. HEAD 405 is an observed response, not proof a GET would fail. No authenticated requests, HTTP/2, HTTP/3, body checks or distributed load tests.
- Deadline is per resolution/TCP/TLS/HTTP stage, not for the entire CLI; process launch and local trust-store loading add overhead. Only first-family probes are bounded by design. One local endpoint is not a test of all IPv6 access.
- Tested environments and skipped/untested items are explicitly recorded in [TESTED.md](TESTED.md).

## Primary references

- [Python: `socket.getaddrinfo`](https://docs.python.org/3/library/socket.html#socket.getaddrinfo) and [Python: TLS wrapping and verification](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.wrap_socket)
- [RFC 3596: AAAA records](https://www.rfc-editor.org/rfc/rfc3596.html) and [RFC 8305: Happy Eyeballs v2](https://www.rfc-editor.org/rfc/rfc8305.html)
