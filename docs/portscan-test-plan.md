# Port Scan Engine — Architecture, Hardening Status, and Verification Plan

This document describes the current modular Port Scan architecture, the hardening work completed across Audit Items 1–24, and the local loopback/fixture verification matrix.

## Architecture

The Port Scan subsystem is split into focused units with explicit boundaries:

- **`include/port_presets.hpp`** — Single source of truth for sorted, duplicate-free `TOP100` (46 ports) ⊂ `TOP1000` (268 ports), plus canonical `HTTP_PORTS` (29 ports, including `8000` and deduplicated `8888`) and `TLS_PORTS` (14 ports) with `is_http_port()`, `is_tls_port()`, and `is_tls_http_port()`.
- **`include/port_probe.hpp`, `src/port_probe.cpp`** — Low-level dual-stack IPv4/IPv6 TCP connect, shared raw IPv4 SYN session (with `poll()`, `EINTR`/`EAGAIN` handling, explicit wire parsing without struct casts, and single-warning `EPERM`/`EACCES` fallback to TCP connect), UDP protocol-aware probes (`53`, `123`, `161`, `1900`, `11211`, etc.) on non-blocking sockets with `port_udp_send_until()` (one deadline for the send, its `EAGAIN`/`EINTR` retries and the reply), `calibrate_port_target()`, and cooperative cancellation checks.
- **`include/port_enrich.hpp`, `src/port_enrich.cpp`** — Phase 2 TCP enrichment: unified `port_probe_tls_http()` (same-origin/same-port redirect guard), standalone `port_inspect_tls()` (OpenSSL 1.1.1 / 3.x / 4.x RAII wrappers, RFC 6066 SNI excluding IP literals, X.509 limits and escaping), HTTP/1.1 with `[ipv6]` `Host:` formatting, regex-free `port_extract_version()`, and protocol wire probes for SSH, FTP, SMTP/SMTPS (`465`), MySQL/MariaDB, PostgreSQL, Redis (`PING`+`INFO`), and MongoDB (`OP_MSG`/`OP_REPLY`).
- **`include/port_vuln.hpp`, `src/port_vuln.cpp`** — Regex-free version/CVE matching (`check_port_vulns`, `check_udp_port_vulns`, `dedupe_port_vulns`), port exposure heuristics, TLS/HTTP security header checks, and unified `port_presets` HTTP/TLS classification.
- **`include/port_scan_engine.hpp`, `src/port_scan.cpp`** — Orchestration (`PortScanEngine` and `port_scan()`): bounds-checked port selection and exclusion, timing profile assembly (`-T0`..`-T5`), per-scan cancellable `RateLimiter` (`include/security.hpp`), bounded `ThreadPool` worker queues, atomic-index Phase 1/Phase 2 work distribution, linear `O(N log N)` result publication under `g_result_mtx`, UDP `open|filtered` reporting, and sanitized terminal output.

## Key Hardening Milestones (Audit Items 1–24)

- **Probes, Cancellation & Privileges (Items 1–8, 17, 19–21):**
  - Shared single raw SYN session per scan with RAII FD cleanup, one-time fallback warning on `EPERM`/`EACCES`, and error reporting on `EMFILE`/`ENFILE`.
  - Cooperative `CancellationToken` propagation across calibration, TCP/UDP/SYN probes, TLS/HTTP enrichment, `RateLimiter`, `os_detect`, and `ip_intel` (closes legacy BUG-07).
  - Strict same-host/same-port TLS HTTP redirect validation (closes legacy BUG-06).
  - Timing assembly preserves `-T0`/`-T1` quiet profiles across all range sizes; `RLIMIT_NOFILE` clamping runs after overrides; `ports_per_sec` reflects actual `scanned_count`; `SCAN STATS` and `LOG_INFO("port_scan", ...)` run even when zero ports are open.
- **DNS, Enrichment, Security Hints & Recon (Items 9–15):**
  - Dual-stack `resolve_for_scan()` (`--ipv4` / `--ipv6` / `Auto`) and non-blocking `c-ares` IPv4/IPv6 PTR resolution.
  - Safe `unsigned char` character classification, regex-free parsers (zero `std::regex` in `include/` and `src/`), and full OpenSSL 3/4 compatibility without deprecated APIs.
  - `--recon` preserves domain SNI/`Host`, upserts `(port, protocol)` entries without duplicates, and preserves stronger `os_detect` verdicts.
- **Logging, Reporting, Concurrency & Hygiene (Items 16, 18, 22–24):**
  - Thread-safe `Logger` (`localtime_r`, RFC 8259 JSONL escaping, partial/EINTR/EAGAIN write handling, runtime write-failure diagnostics to stderr and report `warnings`).
  - Schema `3.0` reports (`json`, `csv`, `txt`) with backward-compatible deserialization of schema `2.0`/`3.0`, omission of irrelevant `subdomain_*` blocks on non-subdomain reports, and `Open|filtered` / `open|filtered` wording for UDP in text/console output.
  - Per-scan `RateLimiter`, worker-bounded Phase 1/Phase 2 pools (avoiding 65,535 queued futures), RAII file descriptors, explicit worker exception reporting in `os_detect`, and UTF-8-aware ANSI/control sanitization.
  - Strict `-Wall -Wextra -Wconversion -Wsign-conversion` builds warning-free under both GCC and Clang; dead code (`PortScanEngine::probe_udp_smart`, `export_json`, `ScanMode`) removed; `terminal::interactive()` decoupled from `terminal::color_enabled()` so `--no-color`/`NO_COLOR` keep live TTY progress while stripping SGR color sequences.
- **Bounded Blocking I/O (Remediation C8):**
  - UDP probes send on non-blocking sockets through `port_udp_send_until()`: the send, its `EAGAIN`/`EINTR` retries and the reply share the probe deadline, cancellation is checked at least every 25 ms, and a datagram not sent by the deadline is a probe error (`ETIMEDOUT`), not `open|filtered`.
  - The system resolver fallback (`getaddrinfo()` and NSS) runs on at most `kMaxSlots = 4` reusable worker slots (`NssLimiter` in `src/dns_engine.cpp`). The caller waits at most 2,000 ms and checks `g_cancel_token` and its `ScopedCancelToken` at least every 25 ms. A completed lookup is joined before the call returns. A timed-out or cancelled lookup is abandoned, and its worker is joined and its slot reused by a later lookup once `getaddrinfo()` returns. With four lookups stuck, further fallbacks fail at once without new threads. A failed worker start frees its slot, and the `addrinfo` list is always released with `freeaddrinfo()`.
  - `resolve()` / `resolve_for_scan()` start no DNS query once the run is cancelled, `port_scan()` reports a cancellation during resolution or PTR/SNI preparation as an interrupted scan before `PHASE 0` or `PHASE 1`, and the CLI keeps status `cancelled` and exit `130` without a `cannot resolve target` error.
  - Residual limit: a lookup blocked in the kernel or in a third-party NSS module cannot be interrupted. It holds one slot until it returns, and at CLI exit `exit_group()` ends its thread. Live hung-NSS behavior remains `DV-11` (below).

## Local Verification (Loopback & Fixtures Only)

All automated tests run strictly against loopback (`127.0.0.1` / `::1`), RFC 5737 / RFC 3849 documentation ranges, or local in-process fixtures — never against third-party internet hosts.

### Standard Build and CTest

Run these commands from the repository root on Linux with a C++17 compiler, CMake/CTest 3.20 or newer and Python 3 for the Python and CLI integration tests. Install the [application build dependencies](../README.md#build-locally) before configuring with the application enabled. CMake fetches the pinned c-ares sources and uses installed curl and nlohmann/json when available. The application integration tests use loopback and local fixtures. The test runner needs access to loopback sockets, `/proc`, and POSIX PTYs.

Check available memory and swap before each build or test run. Start with at least 4 GiB of available memory, run one operation at a time, and monitor memory and swap while it runs.

```bash
export CMAKE_BUILD_PARALLEL_LEVEL=1 CTEST_PARALLEL_LEVEL=1
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel 1
ctest --test-dir build -N
ctest --test-dir build -j1 --output-on-failure
```

Key Port Scan and infrastructure CTest targets:

- `port_flag_behavior` (`port_flags_tests`) — timing profiles, overrides, exclusions, `RateLimiter`, cancellation (including cancellation during target resolution and PTR lookup before `PHASE 0`/`PHASE 1`), 65,535-port worker-bounded load/FD/RSS checks, presets (`TOP100` ⊂ `TOP1000`), UDP `open|filtered`, sanitization.
- `port_probe` (`port_probe_tests`) — TCP connect, raw SYN wire parsing, IPv4/IPv6 UDP probes (including the shared send/reply deadline with injected `EAGAIN`), calibration, `EMFILE` handling, cancellation.
- `dns_engine` (`dns_engine_tests`, application builds) — loopback DNS fixtures plus offline system resolver regressions with an injected blocking `getaddrinfo()`: the 2,000 ms budget, cancellation through `g_cancel_token` and `ScopedCancelToken`, the four-slot bound with fail-fast refusal, slot reuse after release, worker start failure and an eight-thread stress run.
- `port_enrich` (`port_enrich_tests`) — TLS/X.509, SNI, redirects, HTTP/1.1, SSH/FTP/SMTP/MySQL/PostgreSQL/Redis/MongoDB wire parsers, IPv6 TLS summary.
- `port_vuln` (`port_vuln_tests`) — CVE/version boundaries, exposure hints, unified `HTTP_PORTS` (including port `8000`), 24-thread concurrency.
- `os_detect_safety` (`os_detect_tests`) — OS fingerprinting, cancellation, worker exception diagnostics and partial verdicts.
- `logger_safety` (`logger_tests`) — JSONL escaping, write-error diagnostics (`RLIMIT_FSIZE`), FD hygiene, 16-thread stress.
- `report_output` (`output_tests`) — JSON/CSV/TXT serialization, schema 2.0/3.0 compatibility, conditional `subdomain_*` fields, UDP `Open|filtered`, atomic writes.
- `terminal_output` (`terminal_tests`) — pipe and POSIX PTY matrix for `tty` vs `color`, `--no-color`, `NO_COLOR`, `TERM=dumb`, concurrent writes.
- `thread_pool` (`thread_pool_tests`) — task completion, exception propagation and destruction of task captures.
- `thread_pool_resource` (`thread_pool_tests --resource-failure`) — starts a small control pool under a child-only address-space limit and requires the expected thread-creation error for a subsequent larger pool. A missing positive control, setup error, unexpected exception, signal or timeout fails this test.
- `thread_pool_partial_creation` (`thread_pool_partial_tests`) — in a separate executable, observes one successful `pthread_create`, injects `EAGAIN` on the second attempt, and requires a successful `pthread_join` of the same worker before the exception reaches the caller.
- `loopback_smoke` (`tests/loopback_smoke.py`) — end-to-end CLI loopback TCP/UDP/IPv6/HTTP/TLS/`--recon`/`--ip-intel`/`SIGINT`/PTY `--no-color` checks.

### Offline Core-Only Build (`DARK_NEXUS_BUILD_APP=OFF`)

```bash
cmake -S . -B build-core -DDARK_NEXUS_BUILD_APP=OFF -DBUILD_TESTING=ON
cmake --build build-core --parallel 1
ctest --test-dir build-core -N
ctest --test-dir build-core -j1 --output-on-failure
```

### Clang Build and Optional Offline Dependency Reuse

```bash
cmake -S . -B build-clang -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build-clang --parallel 1
ctest --test-dir build-clang -j1 --output-on-failure
```

For an offline application build with system curl and nlohmann/json development packages, add `-DFETCHCONTENT_SOURCE_DIR_C-ARES=/path/to/cares-1_28_1` to the configure command. Supply the pinned source tree locally. A prior build's `build/_deps/c-ares-src` is one possible source.

### Sanitizers

The following builds check the ordinary ThreadPool scenario in isolation. Run them sequentially. Configure with `DARK_NEXUS_BUILD_APP=ON` and build additional targets for application coverage.

```bash
cmake -S . -B build-asan -DDARK_NEXUS_BUILD_APP=OFF -DBUILD_TESTING=ON \
  -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
  '-DCMAKE_CXX_FLAGS=-g -fsanitize=address,undefined,float-cast-overflow -fno-omit-frame-pointer'
cmake --build build-asan --parallel 1 --target thread_pool_tests
ctest --test-dir build-asan -N -R '^thread_pool'
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build-asan -j1 --output-on-failure -R '^thread_pool$'

cmake -S . -B build-tsan -DDARK_NEXUS_BUILD_APP=OFF -DBUILD_TESTING=ON \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  '-DCMAKE_CXX_FLAGS=-g -fsanitize=thread -fno-omit-frame-pointer'
cmake --build build-tsan --parallel 1 --target thread_pool_tests
ctest --test-dir build-tsan -N -R '^thread_pool'
TSAN_OPTIONS=halt_on_error=1 ctest --test-dir build-tsan -j1 --output-on-failure -R '^thread_pool$'
```

CTest keeps `thread_pool` in every test profile. Only unsanitized builds register `thread_pool_resource` and compile its child-only `RLIMIT_AS` path. Other builds reject a direct `--resource-failure` request before forking. Any `-fsanitize=...` in the C++ or executable linker flags (including configuration-specific flags) disables this path, even if a later flag disables instrumentation.

With `DARK_NEXUS_TEST_MEMORY_RUNTIME=OFF` (the default), ordinary builds and standalone UBSan detected through the flags above keep `thread_pool_partial_creation`. Address-, hardware-address-, leak-, memory- and thread-sanitized profiles omit this fixture because its executable-level pthread interception can override sanitizer runtime interceptors.

Set `-DDARK_NEXUS_TEST_MEMORY_RUNTIME=ON` for any sanitizer supplied outside the inspected flags, including UBSan hidden by a compiler wrapper. This option does not enable instrumentation. It defines `DARK_NEXUS_TEST_HAS_MEMORY_RUNTIME` for the affected tests in every configuration. CTest keeps `thread_pool`, omits both `thread_pool_resource` and `thread_pool_partial_creation`, and the test executable rejects `--resource-failure` before forking. When application tests are enabled, `port_flag_behavior` also skips the 64 MiB RSS threshold while retaining the load, worker count and file descriptor checks.

With the option off, `port_flag_behavior` enforces the 64 MiB RSS growth threshold in ordinary builds and skips it when a detected memory runtime changes RSS accounting.

The system resolver fallback regressions in `dns_engine_tests` require `DARK_NEXUS_BUILD_APP=ON`. Run them under Clang ASan+UBSan (`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` where LeakSanitizer is blocked, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`) and TSan (`TSAN_OPTIONS=halt_on_error=1`) in separate sequential builds, without `RLIMIT_AS`.

Full-suite ASan+UBSan+LSan run with the application (Clang, sequential). LeakSanitizer needs `ptrace`; it runs on a normal host session but can be blocked inside seccomp-restricted sandboxes:

```bash
F='-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer'
cmake -S . -B build-asan-app -G Ninja -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  "-DCMAKE_CXX_FLAGS=-Werror $F" "-DCMAKE_EXE_LINKER_FLAGS=$F"
cmake --build build-asan-app --parallel 1
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build-asan-app -j1 --output-on-failure
```

The sanitized profile registers 28 tests: `thread_pool_resource` and `thread_pool_partial_creation` are omitted as described above. Integration tests and `loopback_smoke` run the instrumented `dark_nexus` binary, so leak checking covers the application process as well.

Record **PASS** for completed checks meeting their criteria and **FAIL** for observed test failures. Record **BLOCKED** when an environment restriction prevents a run and **OPEN** for remaining validation. If the environment prevents LeakSanitizer from running, record LSan as BLOCKED. ASan and UBSan can then be run separately with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`.

### Isolated TLS and IPv6 Bench

`tests/bench/tls_ipv6_bench.py` runs the scanner against real TLS and HTTP servers inside a private user, network and mount namespace (`unshare -rnm`). It needs `unshare`, `ip`, `tc` (netem) and `openssl`, no root, and sends no packet outside the namespace. The scanner itself runs as the invoking unprivileged user.

```bash
python3 tests/bench/tls_ipv6_bench.py build/dark_nexus
# or under sanitizers:
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  python3 tests/bench/tls_ipv6_bench.py build-asan-app/dark_nexus
```

It generates a private PKI and checks, with no delay and with netem 150 ms each way (300 ms RTT):

- SNI-selected certificate, issuer and SANs through an intermediate chain;
- an unordered chain with a cross-signed intermediate and a cross-signed root;
- self-signed and expired leaves;
- a chain of six RSA-4096 intermediates (large Certificate message);
- an Ed25519 leaf with 300 DNS SANs, a 253-character name, IDN, IP, email and URI SANs (only DNS SANs reported, capped at 128);
- a listener that accepts TCP but never answers the TLS handshake (bounded time, no TLS data).

For IPv6 it serves strict virtual hosts on `[2001:db8::10]` and `[2001:db8::11]` ports 8080 (HTTP) and 8443 (HTTPS), which answer only for an exact `Host` authority, and checks the hostname target, an IP literal with a PTR name and an IP literal without one: resolved address, `Host` with the non-default port on every request, and DNS-only SNI. Exit status 0 means every check passed.

## Remaining Lab / External Validation

| Validation | Status and prerequisites |
| --- | --- |
| Raw sockets and packet capture | OPEN for live cases beyond the local fixtures. They require an authorized lab, raw-socket capability and independent captures. |
| Multi-host routing and packet loss | OPEN. Controlled endpoints, routing and known packet counts are required. |
| TLS chains, X.509 variants and latency (`DV-07`) | PASS on the isolated bench above with OpenSSL `s_server`. Other TLS stacks and an OpenSSL 1.1.1/3.x/FIPS library matrix (`DV-17`) remain OPEN. |
| IPv6 virtual hosts on non-standard ports (`DV-16`) | PASS on the isolated bench above. A routed multi-host IPv6 path remains OPEN. |
| Real service daemons by version (`DV-15`, `DV-18`) | OPEN. Local fixtures cover framing, segmentation and strict reply validation; a matrix of real MySQL/MariaDB, PostgreSQL, Redis/Valkey, MongoDB, mail and web server versions is still required. |
| External DNS, WHOIS and DoH | OPEN for unverified configurations. Local fixture results cover the configured responses. |
| Historical TSan report (`DV-22`) | OPEN. The cause of the historical report remains unresolved. |
| Hung system NSS modules (`DV-11`) | OPEN. Local regressions inject a blocking `getaddrinfo()`. A live multi-interface stand with mDNS, systemd-resolved or mymachines NSS modules and a measured hung lookup is still required. |
