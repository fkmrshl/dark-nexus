# CLI reference

```text
dark-nexus --MODULE TARGET [module options] [global options]
```

Choose exactly one module. Arguments can be reordered; options that take values accept `--key value` or `--key=value`, and short value options (`-o`, `-p`, `-T`) accept attached values including paths containing `=` (for example `-oout=1.json`). Running without arguments shows help and exits. The CLI never prompts for input. Domain targets accept an optional single trailing dot (normalized to lowercase without the trailing dot for subdomain reports and WHOIS queries); malformed double dots and trailing-dot IP literals are rejected.

```sh
dark-nexus --help
dark-nexus --help portscan
dark-nexus --portscan --help
dark-nexus --list-modules
dark-nexus --version
```

`dark-nexus doctor` is a separate local diagnostic command and takes no target.

Unknown options, missing values, repeated or conflicting flags, and options that do not apply to the selected module are usage errors. Validation happens before the scan starts. Options such as `--timeout` and `--threads` configure only the modules listed below; they are not global limits for every operation. `--` ends option parsing.

## Modules and targets

| Flag | Target | Purpose |
| --- | --- | --- |
| `--portscan` | Hostname or IP | TCP/UDP port discovery and service inspection |
| `--subdomain` | Domain | Subdomain enumeration and optional enrichment |
| `--dns` | Domain or IP | DNS records, bounded inspection and reverse PTR for IPs |
| `--whois` | Domain or IP | WHOIS registration/allocation fields |
| `--netscan` | IPv4 address | Host discovery and fixed-port inspection of the containing /24. A host counts as alive when it answers `ping`, or accepts or refuses a TCP connection on one of the ports. A warning tells when `ping` does not work |
| `--os-detect` | Hostname or IPv4 | OS fingerprint estimate |
| `--traceroute` | Hostname or IP | Network path probes |
| `--ip-intel` | Hostname or IP | IP context and quick port checks |
| `--site` | HTTP(S) URL or hostname | Resolve a website host and run IP intelligence |
| `--recon` | Hostname or IPv4 | Sequential IP intelligence, DNS, OS, and port checks |

The IPv4 network scanner takes an address and scans hosts `.1` through `.254` in its containing /24. CIDR notation and three-octet prefixes are unsupported.

```sh
dark-nexus --netscan 127.0.0.1
```

### External services used by IP intelligence

`--ip-intel`, `--site` and `--recon` (its IP intelligence step) contact third-party services for public targets:

- `ip-api.com`: IP geolocation.
- `whois -h whois.radb.net`: ASN and BGP route information.
- `whois`: abuse contacts.
- DNS blocklist (DNSBL) lookups: Spamhaus, SpamCop, SORBS and Barracuda.

These lookups are skipped for non-public targets, so no data about them leaves the host: loopback, unspecified, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local, benchmarking (`198.18.0.0/15`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), multicast and reserved addresses, IPv6 unique local (`fc00::/7`) and IPv6 link-local (`fe80::/10`) ranges, and IPv4-mapped IPv6 forms of those. Reverse DNS (`host`) still runs through the local resolver.

## Global options

| Option | Behavior |
| --- | --- |
| `-h`, `--help [module]` | Show general help or help for a module |
| `-V`, `--version` | Show version |
| `--list-modules` | List available module flags |
| `-q`, `--quiet` | Suppress the human-readable module report |
| `--color auto\|always\|never` | Set color behavior; default `auto` |
| `--no-color` | Alias for `--color never` |
| `-o`, `--output PATH` | Export the result; `-` selects stdout |
| `--format json\|csv\|txt` | Select export format; requires `--output` |
| `--json PATH` | Export JSON; shorthand for `--output PATH --format json` |
| `--log-file PATH` | Enable JSONL diagnostic logging to a writable regular file without multiple hard links |
| `--no-log` | Disable diagnostic logging |

Logging is disabled unless requested. `--no-log` and `--log-file` cannot be combined. `--log-file` appends single-line UTF-8 JSONL records (`O_APPEND`, mode `0600` when created). Empty files (including write-only empty files) and existing JSONL files ending at a completed line boundary are accepted; non-empty existing files require read permission on the opened file descriptor so the trailing record boundary can be verified without path re-lookup.

Console and TXT formatting remove the Unicode `Bidi_Control` set (U+061C, U+200E–U+200F, U+202A–U+202E and U+2066–U+2069) from sanitized display fields. The default internal mode retains U+061C, U+200E and U+200F for existing callers. Both modes turn supported line controls into spaces, strip the remaining C0/C1 controls, DEL and supported escape sequences, and replace unhandled malformed UTF-8 bytes with U+FFFD. Ordinary right-to-left text and join controls are preserved. Byte limits apply to the filtered output and preserve whole code points.

JSONL escapes these bidi controls in `mod` and `msg` as `\uXXXX`. A JSON parser restores the original characters, so a viewer that decodes the JSONL must sanitize the resulting text for display. Malformed input bytes are escaped individually as `\u00xx`. Logger diagnostics in stderr remove the bidi controls, replace C0/C1, DEL and Unicode line separators with `?`, and replace malformed UTF-8 bytes with U+FFFD. The 512-byte limit applies to each filtered diagnostic field.

Runtime log write failures emit a diagnostic warning to stderr and are recorded in report `warnings` rather than being silently ignored. **JSONL integrity guarantees:**

- **Zero-byte transient failures** (no bytes written before an error such as `ENOSPC` or `EFBIG`) leave the record boundary intact, so logging can continue once space or limits recover.
- **Partial-write failures** (`0 < written < record_size`) immediately close and disable the log stream for the remainder of the run with an explicit diagnostic on stderr and in report `warnings`, without calling `ftruncate` or deleting previously written bytes, so later log calls never append onto an incomplete line or confirm a corrupted record.
- **Reopening and CLI restarts:** `Logger::init` verifies the trailing record boundary of any non-empty file on the opened descriptor and refuses fail-closed when the file ends with an incomplete or corrupted JSONL record (or when a non-empty file cannot be read to verify its boundary); the CLI exits `1` with `cannot open log file` without modifying existing file contents. After a partial-write failure, rotate the log or pass a new `--log-file` path.
- **Concurrent writers:** Logging is thread-safe within a single process and detects pre-existing damaged tails at open time. Without external coordination between separate processes holding the same log file open simultaneously (or on network filesystems without atomic `O_APPEND`), the operating system cannot prevent an uncoordinated external writer from interleaving non-atomic writes or leaving a partial record mid-run; use distinct `--log-file` paths per concurrent process.

`--quiet` does not suppress errors or an explicitly selected export.

Automatic subdomain report filenames are reserved across modules, including when accessed through a symbolic link. The subdomain CLI accepts an explicit output at its current run's automatic path when the format matches. Logging rejects automatic report paths and regular files with multiple hard links.

The hidden `.<prefix>_subdomains.lock` file persists between runs. The open file descriptor holds the advisory lock, so an idle file can be reused. Leave it in place while a publisher is active. Direct C++ callers retain the scan result through the final export and release the result and its copies before starting an independent run.

Automatic color follows terminal detection, `NO_COLOR`, and `TERM=dumb`. `--no-color` and `NO_COLOR` disable ANSI color escapes while preserving interactive live progress on capable terminals (`TERM != dumb`). Redirected output is plain by default; `--color always` explicitly enables color styling without cursor controls.

## Local diagnostics

```sh
dark-nexus doctor
dark-nexus --doctor
dark-nexus --help doctor
dark-nexus doctor --json -
dark-nexus doctor --output - --format json
```

Doctor checks the running version, core runtime helpers (`dig`, `whois`, `host`, `ping`, `curl`, `openssl`, `getent`), known external DNS wordlist paths and the process's effective `CAP_NET_RAW`. It performs local file and capability checks only: no network requests, socket probes, helper execution, package installation or log files.

`ok` means a local prerequisite was detected. Missing core helpers are marked `fail`, with the affected workflows and suggested remedies. A missing external wordlist or raw capability is a `warn`. Subdomain fast mode and TCP connect mode remain available. Deep mode requires an external list unless `--passive-only` is selected. The raw check reports effective `CAP_NET_RAW` before any scan-specific privilege drop. It covers IPv4 TCP SYN port scanning, TCP traceroute and other raw probes; ICMP and UDP traceroute fall back to an unprivileged mode without it. Host or container policy can still deny raw sockets. UDP port scanning uses ordinary UDP sockets.

Core executables are resolved using the runtime `PATH`. Executables must be regular files with execute permission; symlinks to suitable files are accepted. Wordlists must be regular, readable and nonempty. Doctor searches known paths without invoking `locate`.

Default output is a compact text report. `--output -` defaults to JSON; `--json -` is shorthand. The independent JSON schema includes `schema_version`, `version`, aggregate `status` and `checks`. Each check has a stable `id`, `status`, `detail`, `remedy` and `workflows`. It does not use the scan-result schema.

Doctor accepts color options and `--no-log`. Targets, scan options, `--quiet`, `--log-file`, file exports and CSV/TXT formats are usage errors. Redirect stdout if you need to save the report: `dark-nexus doctor --json - > doctor.json`.

Exit `0` means no core prerequisite was missing (warnings may remain); `1` means a core helper is missing or diagnostics/output failed; `2` means invalid arguments. Check the exit code before treating the report as complete.

## DNS and WHOIS

```sh
dark-nexus --dns example.test --timeout 3000
dark-nexus --dns 192.0.2.10 --timeout 1000
dark-nexus --whois example.test --timeout 5000 --json whois.json
```

`--timeout MS` accepts `1..60000` and limits each helper invocation. Defaults are 6000 ms for DNS and 10000 ms for WHOIS. DNS also has a 60-second total budget and checks at most eight PTR addresses, eight distinct SPF references and eight name servers for AXFR. Those optional inspections can be skipped with a warning when their limits are reached. No recursive SPF expansion or policy validation is performed.

DNS uses `dig -r` to ignore personal `.digrc` settings and parses status headers and full answer records. A CNAME is retained as a CNAME, never relabeled as an IP address. Returned owners must match the question or its CNAME chain (at most 16 links); a reply accepts at most 4096 records. Literal IPv4/IPv6 targets use reverse PTR lookup. Remote SPF and NS names are validated before becoming helper arguments.

Parsing checks reply structure, record owners, TTLs and the syntax of selected record types, including addresses, name references, MX, SRV, SOA, quoted TXT, CAA, DS and DNSKEY data. This is not a universal resource-record validator. Other record data can be retained as text without type-specific validation; an accepted record does not establish policy correctness or cryptographic validity.

NOERROR without matching data and NXDOMAIN are valid negative responses. SERVFAIL, malformed or truncated replies, nonzero helper exits and timeouts are operational failures; they do not establish that SPF/DMARC or other records are absent. DNSSEC output describes DS/DNSKEY observations, without claiming cryptographic validation. This interpretation also accounts for [dig's documented exit codes](https://bind9.readthedocs.io/en/stable/manpages.html#return-codes): a zero exit code alone does not establish a positive DNS answer.

AXFR is confirmed only after successful completion with parsed records and matching opening/closing SOA records. The same record-validation limits apply to transferred data. Refusal, timeout and incomplete or diagnostic-only output are distinct outcomes. Optional AXFR failures produce warnings and do not invalidate otherwise completed primary queries. A refusal does not certify the zone's overall security.

WHOIS retains sanitized non-comment stdout lines in `whois_records`, including unfamiliar fields and repeated keys. Recognized negative registry replies are retained as meaningful results. Known access-denial and rate-limit messages on stdout or stderr fail the operation, even with helper exit zero. WHOIS is free-form text: this checks common messages and process completion, rather than validating every registry's response format. Output beyond the capture limit (1 MiB per stream for WHOIS, 256 KiB for DNS) is reported as incomplete. WHOIS data already captured before a failure remains available in the requested export.

Both commands stop their helper process groups on cancellation. Cleanup also terminates descendants that remain in the helper's group; processes that create a separate session or group are outside this mechanism. SIGINT and SIGTERM during lookup return `130`. A requested export retains collected data with status `cancelled`. Partial or failed primary lookups return `1` and retain errors in the export. Invalid arguments return `2` before helpers run.

## Port scan

```sh
dark-nexus --portscan 127.0.0.1 --ports 22,80,8000-8010 --connect
dark-nexus --portscan ::1 --ports 8080 --ipv6 --connect
dark-nexus --portscan 127.0.0.1 --top-ports 100 --exclude 21-25,80
```

| Option | Values / default |
| --- | --- |
| `-p`, `--ports SPEC` | Comma-separated ports and inclusive ranges, e.g. `22,80,8000-8010` |
| `--top-ports 100\|1000` | Built-in legacy preset (`46`/`268` ports, `100` ⊂ `1000`); default `1000` |
| `--udp` | Use UDP probes instead of TCP (0 retries; skips TCP enrichment) |
| `--connect` | Force TCP connect probes |
| `--timing 0..5`, `-T0` … `-T5` | Timing profile; default `3` |
| `--exclude SPEC` | Exclude comma-separated ports and inclusive ranges |
| `--ipv4`, `--ipv6` | Select address family; mutually exclusive |
| `--threads N` | Worker count, `1..512`; otherwise derived from timing profile |
| `--timeout MS` | Probe timeout, `1..60000`; otherwise derived from timing profile |
| `--banner-timeout MS` | Banner/inspection timeout, `1..60000`; otherwise derived from timing profile |
| `--retries N` | TCP probe retry count, `0..10`; TCP only, otherwise derived from timing profile |
| `--rate N` | Maximum discovery probes per second, `1..100000` (TCP and UDP); otherwise derived from timing profile. Burst equals one second of the rate. Keeps rate limiting on even for large `-T3`..`-T5` scans |
| `--tls` / `--no-tls` | Enable/disable optional TLS inspection (TCP only; default on) |
| `--http` / `--no-http` | Enable/disable optional HTTP inspection (TCP only; default on) |

A target address in a published Cloudflare or Fastly range gets a warning before the first probe, on the terminal and in the report's `warnings`: such an address serves many sites, so its open ports are those of the CDN, not of the server behind the site, and the site's owner cannot permit the scan. The scan continues. The ranges are built in (`include/shared_edge.hpp`), nothing is looked up; other CDNs are not recognized.

Port numbers must be in `1..65535`. Lists are deduplicated, ranges must be ascending, and exclusions are applied after selection. Selecting no ports is an error. `--ports` and `--top-ports` are alternative selectors. `--udp` and `--connect` are mutually exclusive. Explicit `--retries`, `--tls`, and `--http` apply to TCP scans and cannot be combined with `--udp`; `--tls`/`--no-tls` and `--http`/`--no-http` are mutually exclusive pairs. Pairing an IPv4 literal with `--ipv6` or an IPv6 literal with `--ipv4` is rejected as a usage error (exit `2`) before opening `--log-file` or starting the scan.

The preset names are historical, not port counts: `100` and `1000` select the existing built-in sorted lists (`46` and `268` ports, respectively, with `100` strictly included in `1000`). Use `--ports 1-65535` for an explicit complete port range. Higher timing profiles use more concurrency, higher per-scan rate limits, and shorter timeouts. Exact effective values depend on the profile and engine calibration.

TCP timing calibration samples up to five selected ports in service-priority order after exclusions. A successful connection or a connection refusal can supply a latency sample. The calibration has a shared 1,500 ms budget. Each probe also respects `--timeout` when set. UDP uses preset timing without TCP calibration.

A hostname target is resolved before calibration: local hosts entries first, then c-ares, then DNS over HTTPS (IPv4 only), and finally the system resolver (`getaddrinfo()` with the configured NSS modules, such as mDNS or systemd-resolved). Each system resolver lookup has a 2,000 ms budget, and cancellation is checked at least every 25 ms while it waits. `SIGINT`/`SIGTERM` during resolution ends the run with status `cancelled` and exit `130` before calibration or discovery starts, without a `cannot resolve target` error. A lookup blocked in the kernel or in a third-party NSS module cannot be interrupted: it keeps one of at most four background lookup threads until it returns, and process exit ends that thread. While four such lookups are stuck, further system resolver lookups fail at once instead of starting new threads.

Each scan uses a local, cancellable per-scan rate limiter paced by the timing profile (`-T0`..`-T5`). `-T0` and `-T1` keep their defaults of five and ten workers, respectively, and keep rate limiting enabled at every range size. Other profiles can use automatic large-range tuning. UDP always uses zero retries. For selections of up to 1,000 ports after exclusions, the default UDP timeout is at least 1,200 ms, with at most 100 workers. For 1,001–5,000, 5,001–10,000 and more than 10,000 ports, the default timeout is 1,000, 600 and 400 ms, with up to 100, 75 and 50 workers, respectively. Explicit `--timeout` and `--threads` override the timing defaults. The file descriptor limit is applied last.

UDP probes use non-blocking sockets. Sending the probe datagram, including retries after `EAGAIN` or `EINTR`, and waiting for the reply share one deadline: the probe timeout. Cancellation is checked at least every 25 ms. A datagram that cannot be sent before the deadline is reported as a UDP probe error (`ETIMEDOUT`) in `errors`, not as `open|filtered`.

Automatic IPv4 TCP discovery tries to open one shared raw SYN socket. If access is denied or the socket is unsupported, the scan switches to TCP connect and records one warning in the requested log and exported report. The CLI also prints the warning to stderr unless `--quiet` is set. A resource error such as an exhausted file-descriptor limit is reported as a scan error. IPv6 TCP and explicit `--connect` go directly to TCP connect. A SYN timeout remains filtered.

`--http`/`--no-http` and `--tls`/`--no-tls` control the dedicated TCP enrichment stages (`--no-http` also suppresses HTTP requests in generic banner probes, and combining `--no-tls --no-http` skips reverse DNS PTR lookups). UDP scans skip TCP Phase 2 enrichment and run protocol-aware UDP probes only. Basic non-HTTP service/banner detection on TCP may still exchange application data. OS fingerprints and CVE hints are heuristics, and TCP SYN/ACK OS fingerprinting requires a complete non-zero local and remote IPv4 4-tuple endpoint, returning undetermined otherwise. UDP silence cannot reliably distinguish an open port from filtering; UDP terminal output and text reports therefore label unanswered probes `open|filtered` (while JSON retains `port_scan.filtered_ports` / `filtered_count` for schema `3.0` compatibility). On UDP, unverified port-number service guesses carry a trailing `?` across the full built-in UDP guess set — `53` (`DNS?`), `111` (`RPC?`), `123` (`NTP?`), `161` (`SNMP?`), `2049` (`NFS?`), `5353` (`mDNS?`), and `11211` (`Memcached?`); the trailing `?` means the port responded on UDP without protocol-level confirmation and is stripped (`Memcached?` to `Memcached`) only when an implemented protocol check verifies the response (currently only valid unauthenticated `Memcached` UDP framing on port `11211`). Any other responding UDP port (including TCP-associated numbers such as `22` or `27017`), as well as any unmapped TCP port, reports `service` as `unknown`, meaning the scan did not identify the protocol rather than that no service is present.

`ports[].risk` and `ports[].vulns` have distinct contracts and also differ between TCP and UDP. On TCP, `risk` (`LOW`, `MED`, `HIGH`) is a baseline port-number triage category from the static port table, not an aggregated severity of detected vulnerabilities; `LOW` on TCP can therefore coexist with `HIGH` or `CRIT` entries in `vulns`. On UDP, `risk` reflects only the bounded confirmation level of implemented UDP protocol checks: it stays `LOW` by default and is elevated only when an implemented UDP protocol check confirms exposure — currently only unauthenticated `Memcached` UDP responses on port `11211` (`HIGH`); no protocol-level vulnerability or exposure verification is performed for `53`, `111`, `123`, `161`, `2049`, `5353`, or other UDP ports (non-empty UDP replies on `161` and unverified replies on `11211` record `MED` `Port heuristic:` hints in `vulns` while keeping `risk` at `LOW`). `vulns` is a separate list of matched vulnerability and port-heuristic hints, each carrying its own severity (`MED`, `HIGH`, `CRIT`). Neither `risk: "LOW"` (on TCP or UDP) nor an empty `vulns` list (or the console notice that no vulnerability hints were matched by bounded probes) establishes that a service is safe, properly configured, or free of vulnerabilities.

### HTTP enrichment and active requests

Unless `--no-http` is given, TCP scans send HTTP requests to the following 29 ports (`port_presets::HTTP_PORTS`, `include/port_presets.hpp`): `80`, `443`, `2052`, `2053`, `2082`, `2083`, `2086`, `2087`, `2095`, `2096`, `3000`, `3001`, `4000`, `4443`, `5000`, `6001`, `7000`, `7443`, `8000`, `8008`, `8080`, `8081`, `8181`, `8443`, `8880`, `8888`, `9000`, `9090`, `10000`.

- On the 8 HTTP ports that are also TLS ports (`443`, `2053`, `2083`, `2087`, `2096`, `4443`, `7443`, `8443`) with TLS inspection enabled, the scanner opens a TLS connection and sends `GET /`, following up to 3 same-host, same-port redirects.
- On the other 21 ports, it sends a plain-text `GET /`.
- If that plain-text `GET /` returns status `200`, `401` or `403` (without a preceding informational response), the scanner sends five additional requests, one per connection: `/.git/HEAD`, `/admin`, `/.env`, `/api/v1` and `/swagger-ui.html`. These requests check whether such resources are exposed. They are not sent over TLS.

HTTP requests always carry a `Host` header with the port when it is not the scheme default (RFC 9110 §7.2), for example `Host: [2001:db8::11]:8080`. For a hostname target, that hostname is used for `Host` and TLS SNI. For an IP-literal target, the scanner uses the address's reverse DNS (PTR) name for `Host` and SNI when one exists and is not a generic loopback name such as `localhost`; otherwise it sends the bracketed IP literal in `Host` and no SNI (RFC 6066 forbids IP literals in SNI). Scan by hostname when a specific virtual host matters.

These are active requests that the target will log and that intrusion detection systems may flag. They run by default. `--no-http` disables all of them, including HTTP requests in generic banner probes. `--no-tls` disables TLS inspection; the 8 TLS+HTTP ports then receive no HTTP request, because the plain-text HTTP probe skips TLS ports. Only scan hosts you own or are authorized to test.

### Timing profiles

| Profile | Rate limit (probes/s) | Burst | Connect timeout | Banner timeout | Retries | Workers |
| --- | --- | --- | --- | --- | --- | --- |
| `-T0` | 10 | 5 | 5000 ms (minimum) | 10000 ms (minimum) | 3 | 5 |
| `-T1` | 50 | 10 | 2000 ms (minimum) | 5000 ms (minimum) | 2 | 10 |
| `-T2` | 250 | 30 | 1500 ms (minimum) | 3000 ms (minimum) | 2 | 30 |
| `-T3` (default) | 1000 | 200 | calibrated | calibrated | calibrated | calibrated |
| `-T4` | 5000 | 500 | calibrated, halved (min. 100 ms) | calibrated, halved (min. 500 ms) | at least 1 | calibrated x 2 |
| `-T5` | 10000 | 2000 | 50 ms (raised toward 3x median RTT, up to 800 ms) | 300 ms | 0 | calibrated x 4, max 1000 |

For `-T0`..`-T2`, the listed timeouts are lower bounds: the effective value is the larger of the profile value and the calibrated value. Calibrated values come from the TCP latency calibration described above. Explicit `--timeout`, `--banner-timeout`, `--retries`, `--threads` and `--rate` override the profile. For large selections (more than 1,000 ports) `-T3`..`-T5` adjust retries and workers, and above 5,000 ports they also disable rate limiting unless `--rate` is given. The calibration phase prints the effective `rate:` and `burst:` (or that the limiter is disabled). `--rate` limits Phase 1 discovery probes; Phase 2 enrichment runs only on open ports and is bounded by its worker count. UDP scans use their own timeout and worker rules described above.

For compatibility, the positional port argument remains available:

```sh
dark-nexus --portscan 127.0.0.1 22,80
dark-nexus --portscan 127.0.0.1 0
dark-nexus --portscan 127.0.0.1 0-1
dark-nexus --portscan 127.0.0.1 0U
```

`0` selects the `1000` preset, `0-1` selects `100`, and `0U` selects the UDP preset. Prefer named flags for new scripts; do not combine a positional selector with `--ports` or `--top-ports`, and do not combine the `U`/`u` suffix with `--udp`, `--connect`, `--retries`, `--tls`, or `--http`.

## Subdomains

```sh
dark-nexus --subdomain example.test --mode fast --wordlist ./hosts.txt --no-enrich
dark-nexus --subdomain example.test --mode deep --threads 64
dark-nexus --subdomain example.test --mode deep --passive-only --no-enrich
dark-nexus --subdomain example.test --mode fast --cname --tech
dark-nexus --subdomain example.test --mode deep --no-js --full-addresses
```

| Option | Values / default |
| --- | --- |
| `--mode fast\|deep` | Enumeration profile; default `fast`; `F` and `D` are compatibility aliases |
| `--wordlist PATH` | Explicit candidate wordlist; supported in both profiles |
| `--bruteforce` | Select a discovered external DNS wordlist in fast mode; already the default in deep; `--wordlist` takes priority |
| `--passive-only` | Skip wordlists, generated permutations and JavaScript discovery; conflicts with `--wordlist` and `--bruteforce` |
| `--threads N` | Enrichment worker count, `1..512`; default `200` |
| `--dns-concurrency N` | Maximum active candidate A/AAAA queries, `16..2000`; default `256` fast, `64` deep (unified across CLI and engine); adapts on temporary DNS failures |
| `--dns-retries N` | Additional attempts for temporary DNS failures, `0..2`; defaults to `1` fast, `2` deep; `0` disables retries |
| `--dns-timeout MS` | Initial query timeout, `100..5000` ms; defaults to `500` fast, `1500` deep; retries use longer timeouts, capped at `5000` ms |
| `--permutations` / `--no-permutations` | Enable/disable bounded candidate permutations; deep default on |
| `--deep-passive` / `--no-deep-passive` | Enable/disable the additional passive-source set; deep default on |
| `--http` / `--no-http` | Enable/disable HTTP probes and metadata; both profiles default on |
| `--cname` / `--no-cname` | Enable/disable CNAME inspection; deep default on |
| `--tech` / `--no-tech` | Enable/disable technology and WAF detection; requires HTTP; deep default on |
| `--js` / `--no-js` | Enable/disable bounded page/script discovery; requires HTTP; deep default on |
| `--js-workers N` | Parallel page/script fetches, `1..8`; default `4`; does not enable the JS stage by itself |
| `--js-budget SEC` | Shared JS discovery time budget, `1..300` seconds; default `30`; subsequent DNS verification is separate |
| `--service-hints` / `--no-service-hints` | Enable/disable CNAME service hints; requires HTTP and enables CNAME; deep default on |
| `--no-enrich` | Disable HTTP, CNAME, technology/WAF, JavaScript and service-hint stages |
| `--full-addresses` | Display every observed IPv4/IPv6 address in the terminal; exports always keep all |

Fast mode uses 322 built-in words, crt.sh and lighter enrichment. Deep mode automatically selects and streams an external wordlist, plus additional passive sources, bounded permutations and richer enrichment. The installer supplies the large list. If none is readable, deep and `--bruteforce` report an actionable error before DNS work; neither silently falls back to the built-in list. `--passive-only` needs no wordlist. An explicit `--wordlist` always takes priority, including a deliberately small custom list. Passive candidates are checked first. Streaming processes the entire valid list in bounded batches; DNS batch size is not a total candidate limit. Wildcard-scope suppression can skip generation work.

Stage switches override profile defaults regardless of argument order and can enable individual deep features in fast mode. Opposite switches for the same stage are rejected. `--no-http` conflicts with explicit `--tech`, `--js` and `--service-hints`; `--no-cname` conflicts with explicit `--service-hints`; `--no-enrich` conflicts with explicitly enabled enrichment stages. `--passive-only` conflicts with explicit `--permutations` and `--js` as well as wordlist selection. Disabled dependencies also disable dependent default stages. `--threads` sets the enrichment pool, not DNS concurrency; the DNS pipeline manages its own concurrency.

Both profiles perform active DNS resolution. `--passive-only` restricts candidate discovery to passive sources, but still contacts their APIs and resolves their candidate names; optional enrichment remains enabled unless `--no-enrich` is set. `--no-enrich` does not disable candidate DNS queries or requests to passive-source APIs. Additional passive sources, enabled by deep or `--deep-passive`, can read optional `VT_API_KEY`, `ST_API_KEY`, `SHODAN_API_KEY`, and `CENSYS_API_ID`/`CENSYS_API_SECRET` environment variables. Missing credentials skip the corresponding sources. External services may be unavailable or rate limited.

In `--passive-only` mode, if every enabled source fails, the command records an error in the report and exits with code `1`. A valid empty response counts as a successful source response. Discovery continues with any successful sources, and individual source failures are recorded as warnings.

The additional passive DNS queries (MX, TXT, NS and SRV) use the first healthy endpoint in the scanner's selected resolver pool, including its configured port. A failed query produces a warning and stays within that DNS view.

DNS retries use longer query timeouts, short cancellable backoff and a shifted resolver order. Candidate and wildcard calls use one resolver per channel, so c-ares does not multiply the explicit retry budget by the resolver shard size. Only retryable A/AAAA families are queried again; completed address families and valid negative replies are preserved. Timeouts, SERVFAIL and connection refusal are eligible for retry; malformed replies and NXDOMAIN/NODATA are not. Candidate batches with actual temporary DNS failures affecting at least 5% of names halve concurrency down to 16 (and double the cooldown threshold up to 8 clean slices when a concurrency increase immediately triggers failures). After consecutive clean slices (initially 2), concurrency steps up gradually by `clamp(current / 4, 8, 32)` toward the configured maximum. Locally expired queued queries do not lower resolver concurrency. Retry concurrency uses the current limit capped at 256.

The 10,000-name input buffer is split into smaller DNS calls sized for concurrency and query timeout: at most five seconds of worst-case query waves, with a deadline allowing twice that time plus one second (capped at 30 seconds). Retries and wildcard probes are split independently for their timeout and concurrency. Thus decreasing concurrency also decreases the amount of queued work. This is a per-call guard, not a total scan time limit. Slow resolvers, large wordlists and optional HTTP enrichment can still take substantial time.

After three consecutive candidate batches of at least eight names each have at least 95% failed, addressless observations after retries, DNS discovery stops. Remaining wordlist/permutation/JS discovery is skipped, existing enrichment is drained, and reports preserve observations with an explicit error and `partial` or `failed` status. Cancellation remains distinct. Successful NXDOMAIN/NODATA replies do not trigger this guard; neither do partial positive address observations. After restoring resolver connectivity, start a new scan; checkpoints do not resume unfinished work.

Final unresolved checks produce one aggregate error with partial/empty counts before optional DoH fallback. These count candidate checks, not unique missing names. JSON, checkpoints and CSV metadata include `subdomain_dns` diagnostics and a `subdomain_coverage` summary (`status`, `complete`, `checked_candidates`, `incomplete_dns_checks`, `wildcard_filtered_candidates`, `unchecked_candidates`, `unchecked_reasons`, `stopped_early`); see [DNS degradation validation](subdomain-dns-degradation.md) for field definitions and local benchmark results. Concurrency bounds active candidate queries, not queries per second or enrichment lookups. Wildcard probes respect the configured maximum (at most 64 active queries) and retry count; inconclusive scopes remain uncertain, while scopes with two positive probes need no retry. When wildcard probe failures cause generated candidates to be skipped, the scan records an explicit error and exits `1` with status `partial` or `failed` (unless cancelled with `130`), while confirmed wildcards, scope-budget exhaustion, inconsistent complete probes, unprobeable names, and recovered retries remain warnings and record pre-check skips in `subdomain_dns.skipped_candidates` separately from `incomplete_checks`. `subdomain_coverage.complete` is `false` whenever any candidate remained unchecked due to unverified scopes (`partial_unchecked_scopes`), failed DNS lookups (`incomplete_dns`), early stop, or cancellation, while keeping `status` and exit codes tied to operational errors and distinguishing intentional confirmed-wildcard filtering.

The coverage summary describes DNS checks. The overall report status also reflects retention limits. For example, a scan can have `subdomain_coverage.complete: true` and `status: partial` when all candidate checks finished and the per-family address cap discarded some answers. The `subdomain_dns.dropped_addresses` counter records those discards.

Subdomain scans automatically write `<domain>_subdomains.json`, `<domain>_subdomains.csv`, and `<domain>_subdomains_checkpoint.json` in the working directory. When `<domain>_subdomains_checkpoint.json` would exceed the 255-byte filename limit (domains longer than 228 characters), all three automatic subdomain files use a deterministic shortened prefix `<truncated-domain>_<sha256-16>` while preserving the full normalized `target` inside every export and recording a warning; `write_atomic_file` also supports explicit output filenames up to 255 bytes. Final files are written after the CLI determines the run status and timing, including failed and cancelled runs. Automatic JSON uses the same schema `3.0` object as `--output report.json` and `--output -`: `status`, `errors`, `warnings`, metadata, `subdomains`, `subdomain_candidates`, `subdomain_counts` (`resolved`, `candidates`, `total`), and `subdomain_coverage`. Automatic CSV uses the common `record_type,target,identifier,value,details` table, including metadata, errors and warnings. Requested output files are also replaced atomically. If `--output` names an automatic file, a compatible format reuses that file; an incompatible format is rejected before scanning. Requested checkpoint paths preserve checkpoint metadata.

Migration from the previous automatic exports: JSON is now an object instead of a bare array; read confirmed observations from `report["subdomains"]` and review candidates from `report["subdomain_candidates"]`. Rows use `sub` and `ips` instead of `subdomain` and `ipv4`. In CSV, filter `record_type` for `subdomain` / `subdomain_candidate` and decode `details` for the row fields. Common CLI schema `3.0` remains compatible; newly added fields default to empty when reading older common reports. The unversioned legacy module-array and checkpoint layouts are no longer written.

Every row retains `stack`, `doh_fallback`, `http_observations` and `discovery_sources` in all structured exports. Discovery tags are `passive`, `brute` (wordlist), `permutation` and `js`; repeated observations merge their tags. The legacy summary `source` is the single tag or `both` for multiple tags. `doh_fallback` records only actual DoH providers; a JavaScript discovery is tagged `js` and does not claim DoH use. Passive tags do not distinguish individual providers.

DNS discovery checks both A and AAAA records. Each subdomain row also records separate `ipv4_status` and `ipv6_status` (`resolved`, `no_records`, `failed`, or `not_checked`, defaulting to empty when reading older schema `3.0` reports) plus `ipv4_error` / `ipv6_error` when a family lookup fails. A family that had not started when the scan was cancelled is `not_checked`. An IPv4-only or IPv6-only host with a clean negative reply remains distinct from a partial family failure. `subdomain_dns` tracks `ipv4_failed_checks` and `ipv6_failed_checks` separately. IPv6-only names remain available with `--no-enrich`; common JSON and CSV details include `ipv6`. Common JSON `subdomains` contains address observations whose relevant wildcard checks completed without positive random-name replies, with `dns_status: "resolved"`. Passive and JavaScript observations under wildcard or inconclusive scopes appear separately in `subdomain_candidates`, with `dns_status: "wildcard"` or `"uncertain"`; they are not counted as discoveries or used for HTTP enrichment and generated follow-ups. CSV uses separate `subdomain_candidate` rows. Module JSON/CSV retain both groups with `dns_status`. A missing row does not establish that a DNS name is nonexistent, and `resolved` does not certify a distinct website. Resolver errors are distinguished from NXDOMAIN and successful empty answers. Failed candidate lookups make the common report partial or failed and return `1`; optional passive-source and HTTP failures produce bounded warnings. A completed command does not guarantee coverage of every passive source.

DNS observations are saved before optional enrichment. SIGINT and SIGTERM during a scan stop new work and cancel active DNS/HTTP operations. The common report retains observations with status `cancelled` and exit code `130`. The HTTP queue is bounded and is discarded on cancellation without losing DNS observations already returned by the current batch. Worker failures retain base records and appear in report errors.

Wildcard checks use random names in the relevant parent scopes rather than matching candidates against a sampled IP list. Two or more observed positive probes mark a scope as wildcard even when addresses rotate or other probe replies fail; `wildcard_match` identifies this parent-scope condition. A scope is clear only when every probe completes with a valid negative or empty answer. With fewer than two positive probes, any positive, missing or failed reply makes the check inconclusive. Generated names in wildcard or inconclusive scopes are suppressed regardless of their IP addresses, and the affected generation work is skipped with aggregate diagnostics. This deliberately favors conservative output and may omit real names sharing such scopes; independently sourced observations remain available as candidates for manual review. Checks are bounded to 64 parent scopes, with six probes for the scan root and three per additional scope; untested scopes remain inconclusive. Newly encountered scopes are probed together with the bounded per-batch deadline and retry policy above, separately from resolver health checks. A finite probe sample cannot prove that wildcard DNS is absent everywhere. HTTP redirects, including status 308, do not promote a candidate to a discovery. CNAME service hints record the matched provider in `cname_service` and the observed check outcome in `cname_service_status`. `FINGERPRINT_MATCH` means an HTTP error contained a provider marker, `HTTP_404` means a bare 404, and `DNS_NO_ADDRESS` means the DNS check returned no A or AAAA records. The legacy `takeover_possible` field is retained for older reports. WAF and stack detection inspect parsed final-response headers, `Set-Cookie` names, and structural HTML markers. WAF observations include `waf_confidence`.

Enabled permutations use at most 64 sorted resolved seeds and 5000 unique generated candidates per run. Variants preserve the seed's parent branch: `api.dev.example.test` can produce `api-test.dev.example.test`. Wildcard and uncertain candidates never become seeds. `--passive-only` disables this stage and JavaScript discovery.

Interactive subdomain output accents address values, IPv6, CNAME, HTTP status and metadata in green; uncertain counts and service hints remain warnings. By default the terminal shows the first address per family with `(+N)` for additional observations. `--full-addresses` displays every address on separate detail lines. Both live results and the summary table attribute HTTP status and transfer/TLS/timeout diagnostics to the protocol that produced them (`HTTPS` vs `HTTP`, including fallback transitions such as HTTPS TLS errors followed by HTTP responses). DNS retries and wildcard probe retries are suppressed from per-batch output and summarized via rate-limited `[dns progress]` lines and final `STATISTICS` lines with explicit unit labels (`candidate name checks`, `retry attempts`, `A/AAAA queries submitted`, and `adaptive query limit`). Common reports and module JSON/CSV/checkpoints retain up to 16 distinct addresses per family for each name. Batch progress uses complete lines so worker results do not overwrite it. `--no-color`, `NO_COLOR` and redirected output preserve plain text in automatic mode; `--color always` explicitly enables colors. Structured reports never include these terminal styles.

Explicit wordlists must be readable regular files and must have a different file identity from each report destination. A list without valid candidates is an error and does not silently switch to the built-in list; a list skipped because wildcard checks prevented generation is reported as skipped. Automatic report files use independent atomic replacements. If one automatic file fails, the remaining writable files are refreshed with the resulting errors and status. A failure before replacement preserves the previous content at that destination. Checkpoint publication syncs the containing directory and requires read permission on that directory. A directory sync failure after replacement reports that the file was published but durability could not be confirmed. A requested-output failure is also reflected in writable automatic reports. Checkpoints use the same canonical rows and metadata plus `checkpoint.final` and UTC `checkpoint.saved_at`. In-progress snapshots have `status: "running"`, an empty `end_time` and `checkpoint.final: false`; final snapshots carry the final run status and `checkpoint.final: true`. Subdomain scans stale-replace any prior checkpoint after validating input and before checking resolvers, write non-decreasing monotonic elapsed `duration_ms` into running checkpoints (matching final report timing across CLI and direct module calls), refresh running checkpoints when progress changes (including skipped candidates and long enrichment stages), check cancellation immediately before replacing the file, and keep the final report status aligned with the process exit code. Counts use `subdomain_counts`, and `results`, `count`, `resolved_count` and `candidate_count` aliases are no longer written. Checkpoints do not implement scan resumption. Concurrent subdomain scans for the same normalized domain in the same working directory are serialized/rejected via an advisory inter-process lock (`.<prefix>_subdomains.lock`) held from before the first write until all final exports complete or the process exits, preventing mixed JSON, CSV and checkpoint outputs across processes.

Passive APIs and DoH use verified TLS, bounded response capture (1 MiB), and strict SAX JSON limits (nesting depth `32`, `65,536` total elements). Streams of explicit wordlists cap line reads at `4096` bytes, merged passive names are capped at `50,000`, retained subdomain observations are capped at `100,000`, and the DNS engine cache is bounded to `1024` entries per shard (`65,536` total). Retention caps mark the report incomplete and report the number of discarded observations and addresses as `subdomain_dns.dropped_observations` and `subdomain_dns.dropped_addresses`. Repeated attempts to retain a discarded value can contribute multiple times. DoH answers must have a valid DNS status, matching address type and owner/CNAME chain. Fallback is restricted to passive candidates with operational DNS failures and no native addresses, at most 500 candidates per run. A partial native answer retains its successful family and reports the failed family; it is not combined with addresses from another DNS view. DoH addresses remain in `subdomain_candidates` with `dns_status: "uncertain"`, even when native wildcard probes were clear: those probes cannot establish wildcard behavior at the DoH provider. These candidates receive no HTTP enrichment and do not seed generated follow-ups. If a later native lookup succeeds in a clear scope, the name is moved to `subdomains`, its DoH addresses and provider label are replaced by the native observation, and enrichment can proceed. Earlier lookup failures remain in run diagnostics. JavaScript inspection uses up to 32 useful HTML pages, 64 page attempts, 50 unique script URLs and 5000 candidate names under the scan domain, including apex URLs as page or script sources; extracted names must be strict subdomains. Complete enrichment HTML is reused from a cache capped at 64 entries and 2 MiB. Cached pages and successful HTTP responses are prioritized; error responses such as 404 do not consume target slots. The successful HTTP/HTTPS scheme is preserved. Relative, root-relative, protocol-relative and absolute script links are resolved against the final page URL. HTML attribute scanning is bounded and does not execute scripts. CNAME service inspection checks at most 64 matching candidates. These limits produce warnings when remaining optional work is skipped.

The JS page/script fetch pool defaults to four workers and shares one 30-second monotonic budget. `--js-workers` and `--js-budget` adjust these limits when JS is enabled. Each request receives at most five seconds and no more than the remaining stage budget; timeout callbacks do not set the scan cancellation token. A budget stop retains names already collected for subsequent DNS verification. Progress shows page attempts, usable HTML pages, cached pages, settled script jobs and candidates. It also counts successful and failed downloads separately for pages and scripts. Cached HTML does not count as a download. A complete 2xx response counts as a successful download even when its body is empty or is not usable HTML. The report groups failed downloads into one warning and records rejected redirects separately. A script-limit warning indicates that an additional eligible URL was omitted. The JS stage manually follows at most three redirect hops, validating domain scope, HTTP/S scheme, credentials and loops before each request; foreign redirects are rejected. Other HTTP probes and passive APIs continue to report their requested endpoint without following redirects.

HTTP enrichment and API requests do not automatically follow redirects; their reported status and metadata describe the requested endpoint. JS discovery uses the separate scoped redirect policy above. HTTP bodies are capped at 1 MiB for API/JS requests and 50000 bytes for target probes, with a total 64 KiB header limit across response blocks. Target probes retain a bounded body prefix when the capture limit is reached. A received final HTTP status remains available even if the body is oversized, times out or is interrupted; the terminal marks such transfers as incomplete. An incomplete response is not treated as a completed download. Titles and body-based fingerprints require a complete body; header metadata requires complete final headers. Passive APIs, DoH and JavaScript discovery reject incomplete responses.

Common JSON/CSV details, module JSON/CSV and checkpoints include `http_observations`: up to two enrichment attempts in order, with `requested_url`, `effective_url`, `method`, numeric `http_code`, libcurl `transport_code`, `headers_complete`, `body_complete`, `success`, failure flags and `error`. The existing string `http_code` describes the selected attempt. `success` requires a complete 2xx response; a complete 404 therefore has `body_complete: true` and `success: false`. For HEAD, `body_complete` means the requested HEAD transfer completed; it does not mean that a GET body was downloaded. HTTPS is tried first. HTTP fallback occurs only when HTTPS produced no final HTTP status; a received HTTPS status with a truncated body is retained. HTTP enrichment remains optional: its incomplete attempts do not invalidate DNS observations or change the scan exit code. Rather than emitting per-host warning lines for unreachable non-web services or complete 4xx/5xx responses, the scanner reports separate aggregate warnings when captures reach the 64 KiB header limit, reach the 50000-byte body limit, or fail mid-response after receiving headers, and retains per-host details in `http_observations`. Older reports without `http_observations` remain readable.

Target HTTP enrichment connects directly to the A/AAAA addresses retained by the scanner, using a libcurl resolve entry while preserving the original hostname for HTTP Host, TLS SNI and certificate verification. It does not resolve the target again through the system resolver and does not use proxy environment variables; system routing, including VPN routing, still applies. Both HTTPS and HTTP fallback use the same observed address set. `http_observations[].dns_pinned` records that this binding was configured, and `primary_ip` records the connected peer when available. A failed connection can have `dns_pinned: true` and an empty `primary_ip`. One selected address is probed, not every address in the DNS answer. CNAME service HTTP checks use the same observed address set. Uncached JS fetches bypass proxies and check the destination IP before opening a socket on each request, including redirects. They allow public destinations only. Cached enrichment responses remain available for JS inspection. Older observations default to an empty `primary_ip` and `dns_pinned: false`.

A DNS address observation does not promise a working website. HTTP 404 means the server responded but the requested path was not found; 301/302/307/308 indicate redirects, which enrichment reports without following. A TLS or connection failure describes the HTTP attempt and does not erase an independently observed DNS address. Wildcard and inconclusive names remain separate candidates regardless of HTTP status.

The existing resolver-file search includes `./resolvers.txt` and `./resolvers_trusted.txt`. Files must be readable regular files, at most 2 MiB and 100000 lines, containing IPv4/IPv6 resolver addresses with optional ports (`127.0.0.1:5353` or `[::1]:5353`); blank lines and full-line `#` comments are accepted. Resolver health checks require a positive `example.com` A response and a successful negative probe. Only passing resolvers are used; an empty or malformed file or no passing custom resolver is an error. When no custom resolver file is present and all 16 built-in public resolvers fail health checks (for example, when outbound port 53 to public resolvers is blocked), the engine automatically falls back to valid `nameserver` entries from `/etc/resolv.conf` and records a warning; if none pass either, the scan stops cleanly before candidate checks. When every address in a readable custom `resolvers.txt` fails health checks, `subdomain_dns.stopped_early`, `subdomain_dns.stop_reason` and `subdomain_coverage.status: "stopped_early"` record the early stop uniformly with an empty default resolver pool; user cancellation takes priority and exits `130` with status `cancelled`. Resolver setup has its own bounded health-check phase; candidate batches have a 30-second deadline.

The system fallback accepts IPv6 link-local nameservers with an interface name or index, such as `fe80::1%eth0` or `fe80::1%2`. The interface must exist. Health checks, A/AAAA and CNAME lookups, and the additional passive DNS queries preserve the scope.

## Traceroute

```sh
dark-nexus --traceroute 127.0.0.1 --protocol tcp --destination-port 8080 \
  --max-hops 5 --probes 2 --timeout 500 --no-rdns --no-asn
```

| Option | Values / default |
| --- | --- |
| `--protocol icmp\|udp\|tcp` | Probe protocol; default `icmp` |
| `--ipv4`, `--ipv6` | Force the address family; mutually exclusive |
| `--max-hops N` | `1..255`; default `40` |
| `--probes N` | Probes per hop, `1..10`; default `3` |
| `--parallel-hops N` | Hops probed at the same time, `1..32`; default `16` |
| `--probe-interval MS` | Pause between probes to the same hop, `0..60000`; default `1000` |
| `--rate N` | Maximum probes per second for the whole trace, `1..1000`; default `25` |
| `--gap-limit N` | Stop after this many silent hops in a row, `1..255`; default `5` |
| `--destination-port N` | UDP/TCP destination port, `1..65535`; default `33434` for UDP, `80` for TCP |
| `--timeout MS` | Per-probe timeout, `1..60000`; default `2000` |
| `--dns-timeout MS` | Deadline of one reverse DNS or ASN lookup, `100..5000`; default `2000` |
| `--no-rdns` | Skip all reverse DNS requests and omit the hostname column |
| `--no-asn` | Skip all ASN requests and omit the ASN column |
| `--paths` | After the trace, look for parallel paths behind load balancers; off by default |
| `--filtermap` | Trace with ICMP, UDP and TCP in turn and show where each is filtered; conflicts with `--paths`, `--continuous` and `--compare` |
| `--continuous` | After the trace keep probing every hop and show live statistics until Ctrl-C |
| `--cycles N` | End `--continuous` after `1..1000000000` rounds; default: no limit |
| `--compare FILE` | Compare the result with an earlier trace, a JSON report |
| `--no-mtu` | Do not set the DF bit and skip path MTU discovery |
| `--unprivileged` | Trace without raw sockets (ICMP or UDP only); chosen automatically without `CAP_NET_RAW` |

Traceroute works best with raw socket access through effective `CAP_NET_RAW`. Run the installed executable as a regular user with the file capability. Traceroute also keeps raw socket access when started with `sudo`. TCP probes are always sent, and their replies received, on raw sockets.

Without `CAP_NET_RAW`, ICMP and UDP traces switch to the unprivileged mode on their own; `--unprivileged` selects it even with the capability. The mode works like `ping` and `traceroute` without root:
- **ICMP probes** go through a Linux ping socket. This needs your group in `net.ipv4.ping_group_range`. Most distributions allow it, but a new network namespace or container may not; the trace then stops with an error that names the setting.
- **UDP probes** need nothing extra. Each probe uses its own socket and source port, as `traceroute -U` does. Load balancers can therefore send probes of one trace down different paths. For the same reason `--paths` with UDP needs raw sockets and is refused here.
- **Router errors** are read from the sockets' error queues, so hops, `!X`/`!N` marks, the path MTU, `--continuous` and `--filtermap` work as usual. `--filtermap` leaves TCP out.
- **What is lost:** MPLS labels, RFC 5837 interface data and the middlebox checks, because the kernel does not pass the router's quote on. With IPv6, ICMP probes get the kernel's flow label, so `--paths` varies only the ICMP checksum and may find fewer IPv6 paths.

The terminal summary says when the mode is active. JSON reports set `trace_info.unprivileged`; `trace_info.unmatched` also counts errors that the mode could not match to a probe.

Traceroute works over IPv4 and IPv6. An address literal selects its own family. A hostname uses IPv4 when it has an A record and IPv6 otherwise; `--ipv4` or `--ipv6` forces the family. A literal that contradicts the flag is a usage error (exit `2`). Targets with a zone, such as `fe80::1%eth0`, are not supported.

```sh
dark-nexus --traceroute ::1 --ipv6 --max-hops 5 --no-asn
```

UDP and TCP probes keep one flow for the whole trace: the destination port is fixed and so is the source port, so routers that balance per flow (ECMP) keep every probe on the same path. ICMP probes keep a fixed identifier and checksum for the same reason. ICMP probes do not use the destination port.

Probing runs in one thread. Up to `--parallel-hops` hops are probed at the same time, the probes of one hop are `--probe-interval` apart (plus a random jitter of up to one eighth of the interval), and `--rate` caps the probes per second for the whole trace. Only a few hops beyond the last answering hop are started (three; two for UDP, whose destination replies are rate limited too). Linux routers send about one ICMP error per second per destination after a burst of six; sending all probes of a hop at once would show this as loss that the path does not have.

A probe without a reply first counts as lost after an adaptive wait derived from the RTTs measured so far (at least 500 ms, at most `--timeout`), so that later hops can start. The row is final only after every unanswered probe has waited the full `--timeout`; a reply before that still counts. Rows are printed in hop order as soon as they are final and their names are resolved, or `--dns-timeout` has passed. A reply that arrives after its row was printed is counted as `late` in the report.

The trace stops when:
- the destination answers (ICMP echo reply, UDP port unreachable or data, TCP SYN-ACK or RST);
- a router or the target reports Destination Unreachable. The row shows `!N` (network), `!H` (host), `!P` (protocol), `!F` (fragmentation needed), `!S` (source route failed), `!X` (administratively prohibited), `!V`, `!C` or `!<code>`. Port unreachable means the destination in UDP mode; in ICMP and TCP mode a router sends it as a firewall reject (`!3` for IPv4, `!4` for IPv6). The letters follow the meaning of the ICMP or ICMPv6 code; in IPv6, `!S` means beyond the scope of the source address;
- `--gap-limit` hops in a row stay silent (the silent rows are printed and then the trace ends);
- `--max-hops` is reached, Ctrl-C is pressed (rows measured so far are printed) or a probe cannot be sent.

JSON reports keep the ICMP type and code of each responder as received. IPv6 replies use ICMPv6 numbering: time exceeded is type `3` (IPv4: `11`), destination unreachable is type `1` with port unreachable as code `4`, and echo reply is type `129`.

After the hops the trace measures the path MTU with a few full-size probes of the same flow, one at a time: they start at the MTU of the outgoing interface and follow the size that routers report ("fragmentation needed", ICMPv6 Packet Too Big). One probe is enough on a path without a smaller link. The summary shows the result, for example `Path MTU 1400 (limited after hop 2)`, and that hop's row in the report gets `mtu`, the MTU of the link after the router. When the destination did not answer the trace, the path is measured up to the last answering hop. If large probes vanish without an ICMP error while smaller ones are answered, common sizes in between are tried (at most 48 probes, normally 10 to 30 seconds) and the result is a black hole, `Path MTU 1400-1411: larger packets vanish without an ICMP error`, with a warning in the analysis. A filter that drops large probes looks the same; when nothing above the size of a normal trace probe passes, the MTU is reported as unknown. JSON reports keep `trace_info.path_mtu`: `status` (`ok`, `black_hole`, `unknown`, `incomplete` after Ctrl-C or a send error, `skipped`), `mtu`, `failed` (smallest size that did not pass, `0` for none), `interface_mtu`, `ttl` (measured up to this hop), `probes` and `limits` (`addr`, `ttl`, `mtu` of each router that reported a limit). `--no-mtu` skips this phase.

One trace follows one flow and shows one path. `--paths` then looks for the others: every hop up to the destination is probed with more flows until all its addresses are known with 95% confidence (6 flows for one address, 11 for two, 16 for three, at most 96; the stopping rule of the Multipath Detection Algorithm, applied per hop). A flow is a different source port (UDP, TCP) or ICMP checksum, plus the IPv6 flow label; the destination port stays the same. Many routers do not use the ICMP checksum for balancing, so UDP or TCP finds more. Probes of one hop stay `--probe-interval` apart and `--rate` applies, so the search takes about 6 to 20 seconds with the defaults and sends at most 2048 probes. The summary lists the hops with several addresses, how many flows passed each and where they went next:

```text
Paths: at least 2 routes seen with 11 flows
  hop 2  192.0.2.6   6/11 flows  -> 192.0.2.10
         192.0.2.18  5/11 flows  -> 192.0.2.22
```

JSON reports keep it in `trace_info.paths`: `status` (`complete`, `partial`, `failed`, `skipped`), `error`, `flows`, `probes`, `routes` and `hops` with their `nodes` (`addr`, `hostname`, `asn`, `flows`, `reached`, `min_rtt_ms`, `next`, and every distinct MPLS stack and RFC 5837 interface the address reported). `routes` is a lower bound: the routes of the flows that were answered at every hop, or the number of addresses at the widest hop if that is more. `partial` means that some hop got fewer answers than the rule asks for, or that the search was stopped. After `failed` (no free sockets for the flows) the trace itself is reported, with status `partial` and exit code `1`. An address without `next` that is not the destination: no flow through it was answered at the hop after.

`--filtermap` traces the target with ICMP, UDP (`--destination-port` with `--protocol udp`, otherwise 33434) and TCP 80 and 443 (plus `--destination-port` with `--protocol tcp`) one after another, without the path MTU, and compares where each protocol ends. The runs never overlap, because routers limit their ICMP errors. A run takes about as long as a normal trace. The table has one row per hop and one column per protocol: `ok` (the address in the row answered), `other` (another address answered), `*` (silent), `!X` and similar (the hop rejected it), `target`, or `-` (the run ended before this hop):

```text
HOP  ADDRESS       ICMP       UDP 33434  TCP 80     TCP 443
1    192.0.2.2     ok         ok         ok         ok
2    192.0.2.6     ok         ok         ok         ok
3    192.0.2.10    ok         *          ok         !X
4    203.0.113.10  target     *          target     -

Filter map: ICMP and TCP 80 reach the target; UDP 33434 and TCP 443 do not.
  ! UDP 33434: nothing answers after hop 2 (192.0.2.6), while others get answers up to hop 4: a filter there drops it.
  ! TCP 443: hop 2 (192.0.2.6) rejects it (!X).
```

A router rejects the probes meant for the hops after it, so the mark stands one row below the hop that the finding names. Silence is not proof of a filter: a target that ignores a protocol looks the same as a filter right before it. JSON reports keep the comparison in `trace_filter` (`summary`, `findings` and `runs`, each with `protocol`, `port`, `outcome`, `ttl`, `addr`, `annotation` and `hops`; `outcome` is `reached`, `rejected`, `unreachable`, `silent`, `not_reached`, `no_reply` or `incomplete`). `trace` and `trace_info` hold the first run that reached the target, or the ICMP run.

`--continuous` keeps going after the trace (and after `--paths`): every hop up to the destination gets one probe of the same flow per `--probe-interval` (at least 100 ms here), and a table with loss, last, average, best and worst RTT and standard deviation is redrawn twice a second. When the output is not a terminal only the final table is printed. The mode follows the path when it gets longer or shorter, records every hop that starts to answer from another address, and counts probes as lost while the network is down. (Data from an open UDP port does not tell which probe it answers, so with such a target a path that gets shorter shows as loss at the last router.) Intervals below the default 1000 ms show loss that the path does not have, because Linux routers and targets send only about one ICMP error per second. Memory use does not grow with the run time. On a terminal, keys work while the table runs: `q` ends the mode normally (exit code `0`), `p` pauses the table while probing continues, `r` starts the statistics over (the report then holds the totals since the reset), and `n` hides or shows the hostname column. The terminal gets its settings back when the mode ends. Ctrl-C or `--cycles` ends it; as in every module, Ctrl-C gives status `cancelled` and exit code `130`, and the report is written. The report's hop table then holds the totals of this mode, without single RTTs, and `trace_info.monitor` has `cycles`, `seconds`, `change_count`, `changes` (the first 100: `cycle`, `ttl`, `before`, `after`) and `error`.

`--compare FILE` reads a JSON report of an earlier trace (at most 64 MiB) before the first probe and lists what changed: hops that are new, gone, silent or answer from another address, a router that starts or stops refusing the probes, the path length, whether the target answers, RTT steps of at least 10 ms and 50%, target loss that differs by 20 points or more, and the path MTU. Hops are aligned by address, so one inserted router is one difference. A different target address or protocol is reported first. JSON reports keep the result in `trace_diff` (`summary`, `baseline`, the start time of the earlier trace, and `changes` with `kind`, `ttl_before`, `ttl_after` and `text`). `FILE` must not be the output or log file of the same run.

```sh
dark-nexus --traceroute 192.0.2.1 --output before.json
dark-nexus --traceroute 192.0.2.1 --compare before.json --output after.json
```

JSON reports record the reason in `trace_info.stop_reason`. After `--continuous` it describes the final table; `target_lost` there means that the destination was reached before and does not answer any more. Routers limit Destination Unreachable messages too, and Linux charges a routing error twice against that limit, so repeated traces to an unreachable network can show loss on the last row.

After the summary the trace prints an `Analysis` block: a one-line summary and the findings, `!` for a warning and `-` for information. The verdict is one of `clean` (target reached, no loss), `loss` (probes are lost up to the target; the finding says when most of them were lost in one short interval, which points to an interruption or a device limiting the probes, and for ICMP suggests a comparison with `--protocol udp`, because some networks limit only ICMP), `filtered` (the path ends silently before the target, as a firewall does), `unreachable` (a router reported the destination unreachable), `not_reached` (the trace ended before the target without a clear cause), `no_reply` (nothing answered) or `incomplete` (cancelled or stopped by an error). Finding kinds: `loss` and `mtu_black_hole` (warnings), and `rate_limited`, `late`, `silent_hop`, `rtt_spike`, `rtt_jump`, `several_addresses`, `middlebox`, `tunnel` (information). Unanswered probes at a router whose later hops answer are reported as ICMP rate limiting, not packet loss, because the router still forwards traffic. The analysis is a heuristic from one run; with few probes per hop the evidence is weak, so repeat the trace with more `--probes` before drawing conclusions. Text reports show the same block, and JSON reports keep it in `trace_info.analysis` (`verdict`, `summary` and `findings`, each with `ttl`, `kind`, `severity` and `text`; `ttl` is 0 for a finding about the whole trace).

Every ICMP error quotes the start of the probe as the router received it, so the trace compares each quote with the probe it sent:
- **`middlebox`:** a field came back changed. The fields checked are the DSCP/ECN byte, IP ID, Don't Fragment bit, IP length, IPv6 flow label, ICMP or UDP checksum, TCP sequence number and source address. The finding names the field and places the device between the last hop that quoted it intact and the first that shows the change. When the hops after it quote the field intact again, the finding says that this router alters its own quotes.
- **`tunnel`:** a Time Exceeded quote holds a TTL above 1. The probe crossed routers that did not lower the IP TTL, usually an MPLS tunnel that hides its labels.

A NAT on the way back usually restores the quote, so a home NAT does not show up. The unprivileged mode does not see the quotes and reports neither finding. JSON reports keep the evidence per responder: `quotes` (replies that quoted the probe), `quote_changes` (`tos`, `ip_id`, `df`, `length`, `flow_label`, `checksum`, `tcp_seq`, `source`) and `quoted_ttl` (`-1` without a Time Exceeded quote).

When the target answers UDP probes with data (an open UDP port), the reply does not identify the probe. Hops above the last router are then probed one probe at a time (serial mode). The result stays exact but takes longer; the summary and `trace_info.serial_mode` say so.

Reverse DNS and ASN lookups run while probing continues, through the system resolver configuration. ASN lookups use the Team Cymru DNS service (`origin.asn.cymru.com` for IPv4, `origin6.asn.cymru.com` for IPv6, and `asn.cymru.com`).

The ASN column shows the AS number and name (for example `AS15169 GOOGLE - Google LLC, US`), or only the number when the name lookup fails. Only public hop addresses are sent to the DNS lookup; private and reserved hops are never queried and show an empty ASN. For IPv6 this means only public addresses in `2000::/3` outside `3fff::/20` are queried.

When a router quotes ICMP extensions, indented lines follow its row. `MPLS L=24005 TC=0 S=0 TTL=1, ...` lists the MPLS label stack (RFC 4950). `if in: eth1 #3 192.0.2.6 mtu 1500` shows the router's interface information (RFC 5837) for the role `in`, `sub-ip`, `out` or `next-hop`: name, interface index (`#`), address and MTU, each only when sent. Interface names come from the router and are shown sanitized and cut to 63 characters; treat them as untrusted. The lines appear whenever the data is present; there is no flag.

`--no-rdns` and `--no-asn` bypass the corresponding lookup work entirely; they do more than hide columns. Resolving a hostname supplied as the target is still necessary. Use a numeric target with both flags to avoid hostname and ASN enrichment requests. Intermediate routers may suppress or rate limit responses, so probe loss is not a measurement of end-to-end application loss.

## Reports and scripts

```sh
dark-nexus --portscan 127.0.0.1 --ports 8080 --connect --output result.json
dark-nexus --portscan 127.0.0.1 --ports 8080 --connect --quiet --output result.txt
dark-nexus --portscan 127.0.0.1 --ports 8080 --connect --output - --format json
dark-nexus --portscan 127.0.0.1 --ports 8080 --connect --output result.data --format json
```

Without `--format`, file extensions select JSON or CSV; other filenames select text. With `--output -`, the default format is JSON and stdout contains only the report, without ANSI escapes or progress messages; module status output goes to stderr unless `--quiet` is set. Use `--format` to override the filename. Diagnostic errors (including underlying filesystem details when writing a report fails) are written to stderr. Check the process exit status before consuming an export.

CSV writes one table to the requested path or stdout, with columns `record_type,target,identifier,value,details`. Row types include `metadata`, `geo`, `os`, `port`, `network_port`, `network_host`, `subdomain`, `subdomain_candidate`, `trace`, `dns`, `whois`, `warning` and `error`; `details` contains a JSON object with fields for that record. This replaces the previous separate `*_ports.csv`, `*_subdomains.csv`, and similar common-report files; the subdomain module's own files are independent.

Exports contain fields populated in the shared scan result. They are not transcripts of the terminal report. DNS records use `dns_records`; WHOIS response lines use `whois_records`. Additive report fields `status` (`complete`, `partial`, `failed`, `cancelled`), `errors` and `warnings` describe command completion. Requested exports are finalized after module failures and cancellation, including partial observations. Reports written before these fields were introduced can still be read with their default values. Subdomain-specific output can contain additional data.

Network scan reports add `network_scan`: `subnet`, `probed_ports` and `hosts`, each with `ip`, `hostname`, `os_guess`, `found_by` (`ping` or `tcp`), `ports_checked` and the open `ports` (`port`, `service`, `banner`). A `ports_checked` below the number of `probed_ports` means that the scan stopped before it checked all of them. CSV has one `network_port` row per open port (`identifier` is `address:port`) and a `network_host` row for a host without open ports. The top-level `ports` stays empty, because its entries do not name a host.

Traceroute reports keep `trace` (one entry per hop: `ttl`, `addr`, `hostname`, `avg_rtt_ms`, `loss_pct`, `asn`, plus `sent`, `received`, `late`, `duplicates`, `min_rtt_ms`, `max_rtt_ms`, `jitter_ms`, `reached`, `annotation`, `mtu` and `responders`, each with its own RTT list, ICMP type/code, MPLS labels and `interfaces` from RFC 5837 interface information: `role`, `ifindex`, `addr`, `name`, `mtu`, with `-1` or an empty string for a part the router did not send, and `probe_log`: `at_ms` and `rtt_ms` of each probe in send order, `at_ms` counted from the first probe of the trace and `rtt_ms` `-1` for a lost one; empty with `--continuous`) and add `trace_info`: the settings used, `stop_reason` (`destination`, `unreachable`, `gap_limit`, `max_hops`, `cancelled`, `error`), `destination_ttl`, `duration_ms` and probe counters. `avg_rtt_ms`, `min_rtt_ms`, `max_rtt_ms` and `jitter_ms` are `-1` for a hop without replies. The fields are additive; schema `3.0` readers ignore them, and older reports load with defaults. CSV adds `trace_info` to the metadata row; each `trace` row carries the full hop.

Closed ports, TCP `Filtered`, and UDP `Open|filtered` count as retained observations for the final status. A run with operational errors and at least one retained observation reports `partial`, even when `open_count` is zero. A run with operational errors and no retained observations reports `failed`. Both statuses use exit code `1`. Cancellation takes precedence and reports `cancelled` with exit code `130`.

`port_scan.scanned_count` includes completed discovery outcomes and failed probes. `filtered_count` and `error_count` give the sizes of their respective port lists. The `errors` array can group several failed probes into one diagnostic.

New scans use common JSON schema `3.0`: the removed identity-investigation module and its `osint` / `osint_hits` fields are no longer exported, and subdomain-specific metadata blocks (`subdomain_candidates`, `subdomain_dns`, `subdomain_counts`, `subdomain_coverage`) are included only in subdomain reports (or when subdomain data is populated). Legacy JSON can still be deserialized for its network fields; schema `2.0` is upgraded to `3.0`, and older reports containing empty `subdomain_*` or removed fields remain readable.

Structural report compatibility is distinct from semantic value compatibility. The confidence-qualified UDP `service` (`DNS?`, `RPC?`, `NTP?`, `SNMP?`, `NFS?`, `mDNS?`, `Memcached?`, `unknown`, or protocol-confirmed `Memcached`) and UDP `risk` (`LOW` unless confirmed on `11211/udp`) values intentionally replace earlier unverified TCP port-table labels on UDP while keeping JSON schema `3.0` (and `2.0` deserialization), CSV `record_type,target,identifier,value,details`, and TXT field layouts unchanged. Compatibility with unverified external report consumers is not guaranteed if they match raw UDP `service` or `risk` literals. Existing JSON and CSV consumers migrating to this contract should key port records by numeric port and protocol (`ports[].port` + `ports[].protocol` in JSON; `identifier` + `details.protocol` on `record_type == "port"` rows in CSV), treat a trailing `?` on `ports[].service` / CSV `value` as an unconfirmed port-number guess (matching bare names only when protocol confirmation is required, or stripping `?` explicitly when guesses are accepted), treat `unknown` as unidentified rather than inactive, and evaluate `ports[].vulns` (`details.vulns` in CSV) independently instead of using `risk == "LOW"` as a vulnerability filter.

| Exit code | Meaning |
| --- | --- |
| `0` | Command completed |
| `1` | Runtime or report-writing failure |
| `2` | Invalid command-line usage |
| `130` | Interrupted with SIGINT or SIGTERM |

For `--output -`, the CLI fixes the report status immediately before streaming. If stdout publication succeeds, a single SIGINT or SIGTERM received during or after publication preserves that status and its corresponding exit code.

A completed command can contain unavailable-source messages or incomplete observations. Exit `0` does not certify that every external service responded or that every result was independently verified.

## Dependencies and results

Building requires Linux, a C++17 compiler, CMake 3.15+, Git, pkg-config, OpenSSL development files, liburing, and libcap. CMake fetches pinned c-ares, uses system curl and nlohmann/json when available, and fetches pinned fallbacks otherwise. The installer also provisions runtime helpers and wordlists.

DNS checks use `dig`; WHOIS uses `whois`. Other workflows can use `host`, `ping`, `curl`, and `openssl`. The installer provisions network dependencies and the DNS wordlist; it does not install account-lookup tools or Python/Go helper environments.

The installer attempts to grant the executable `cap_net_raw+ep` for use as a regular user. When launched as root or under `sudo`, scan commands drop root IDs and supplementary groups before running: they switch to `SUDO_UID`/`SUDO_GID` when set (and not `0`), otherwise to `65534` (`nobody`). If that switch is impossible, for example as root in a user namespace where `65534` is not mapped, the scan stops with `failed to drop privileges` instead of running as root; run as a regular user there. Automatic IPv4 TCP port scanning and recon can retain only `CAP_NET_RAW` if it was already effective and Linux permits the transition. Raw socket access still depends on host or container policy. Results also depend on target responses, firewall behavior, DNS configuration, and external-source availability.

In a container whose capability bounding set excludes `CAP_NET_RAW`, use an executable without the file capability for TCP connect scans. Linux may refuse to start an executable marked `cap_net_raw+ep` in that environment.

For module purposes and limitations, see the [module guide](../README.md#modules).

## Offline checks

Parser, process-supervisor, thread pool, and terminal tests can run without fetching network dependencies or building the application:

```sh
cmake -S . -B build-cli -DDARK_NEXUS_BUILD_APP=OFF
cmake --build build-cli
ctest --test-dir build-cli --output-on-failure
```

With `DARK_NEXUS_BUILD_APP=ON` and `BUILD_TESTING=ON`, CTest includes report checks. When CMake finds a Python 3 interpreter, it also registers CLI integration checks and `loopback_smoke` for the default test run. The offline profile above excludes these application tests. Use `-DBUILD_TESTING=OFF` when only the executable is needed.

The smoke test requires local socket access. It uses IPv4 loopback (`127.0.0.1`) and includes IPv6 loopback (`::1`) checks where available. If the IPv6 UDP fixture cannot open or bind its sockets, the script reports those checks as skipped.

To run the same smoke test separately after building the application, use the following command.

```sh
python3 tests/loopback_smoke.py ./build/dark_nexus
```

The test creates local open and closed port fixtures and checks worker and timeout overrides and JSON output on stdout.
