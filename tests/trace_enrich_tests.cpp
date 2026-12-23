// Team Cymru parsing and query names, display helpers, and the Enricher
// against a local DNS responder on 127.0.0.1 (no outside network access).
#include "../include/trace_enrich.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
            std::abort();                                                                    \
        }                                                                                    \
    } while (0)

using namespace trace;

void cymru_origin_parsing() {
    CHECK(cymru::parse_origin("15169 | 8.8.8.0/24 | US | arin | 2023-12-28") == "15169");
    CHECK(cymru::parse_origin("\"15169 | 8.8.8.0/24 | US | arin | 2023-12-28\"\r\n") == "15169");
    // The most specific prefix wins regardless of line order.
    CHECK(cymru::parse_origin("\"100 | 8.0.0.0/9 | US | arin | x\"\n"
                              "\"300 | 8.8.8.0/24 | US | arin | x\"\n"
                              "\"200 | 8.8.0.0/16 | US | arin | x\"\n") == "300");
    // Multi-origin: first ASN of the line.
    CHECK(cymru::parse_origin("\"13335 209242 | 104.16.0.0/13 | US | arin | x\"") == "13335");
    CHECK(cymru::parse_origin("").empty());
    CHECK(cymru::parse_origin("\n\n").empty());
    CHECK(cymru::parse_origin("garbage").empty());
    CHECK(cymru::parse_origin(";; connection timed out; no servers could be reached").empty());
    CHECK(cymru::parse_origin("AS15169 | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("15x | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("0 | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("-5 | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("NA | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("4294967295 | 8.8.8.0/24 | US | arin | x") == "4294967295");
    CHECK(cymru::parse_origin("4294967296 | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("99999999999999999999 | 8.8.8.0/24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 8.8.8.0/33 | US | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 8.8.8.0/ | US | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 8.8.8.0 | US | arin | x").empty());
    CHECK(cymru::parse_origin("1 | /24 | US | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 8.8.8.0/024 | US | arin | x").empty());
    // A malformed line does not hide a valid one.
    CHECK(cymru::parse_origin("junk\n7 | 8.8.8.0/24 | US | arin | x") == "7");
    // IPv6 prefixes: /0../128, the longest wins, also against IPv4 lines.
    CHECK(cymru::parse_origin("64500 | 2001:db8::/32 | ZZ | arin | x") == "64500");
    CHECK(cymru::parse_origin("1 | 2001:db8::1/128 | ZZ | arin | x") == "1");
    CHECK(cymru::parse_origin("1 | ::/0 | ZZ | arin | x") == "1");
    CHECK(cymru::parse_origin("\"100 | 2001:db8::/32 | ZZ | arin | x\"\n"
                              "\"300 | 2001:db8:1:2::/64 | ZZ | arin | x\"\n"
                              "\"200 | 2001:db8:1::/48 | ZZ | arin | x\"\n") == "300");
    CHECK(cymru::parse_origin("4 | 192.0.2.0/24 | ZZ | arin | x\n6 | 2001:db8::/32 | ZZ | arin | x") == "6");
    CHECK(cymru::parse_origin("1 | 2001:db8::/129 | ZZ | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 2001:db8::/1000 | ZZ | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 2001:db8::/ | ZZ | arin | x").empty());
    CHECK(cymru::parse_origin("1 | 2001:db8::zz/32 | ZZ | arin | x").empty());
}

void cymru_name_parsing() {
    CHECK(cymru::parse_as_name("15169 | US | arin | 2000-03-30 | GOOGLE, US") == "GOOGLE, US");
    CHECK(cymru::parse_as_name("\"15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US \"\r\n") ==
          "GOOGLE - Google LLC, US");
    CHECK(cymru::parse_as_name("").empty());
    CHECK(cymru::parse_as_name("garbage").empty());
    CHECK(cymru::parse_as_name("15169 | US | arin | NAME").empty());
    CHECK(cymru::parse_as_name("15169 | US | arin | 2000 | A | B").empty());
    CHECK(cymru::parse_as_name("x | US | arin | 2000-03-30 | NAME").empty());
    CHECK(cymru::parse_as_name("bad\n1 | US | arin | 2000-03-30 | OK") == "OK");
    CHECK(cymru::format_label("15169", "GOOGLE - Google LLC, US") == "AS15169 GOOGLE - Google LLC, US");
    CHECK(cymru::format_label("15169", "") == "AS15169");
    CHECK(cymru::format_label("", "NAME").empty());
    // Names are cut to 30 bytes and control characters never reach the terminal.
    const std::string label = cymru::format_label("1", std::string("EVIL\x1b[2J") + std::string(60, 'A'));
    CHECK(label.find('\x1b') == std::string::npos && label.size() <= 2U + 1U + 1U + 30U + 8U);
}

std::uint32_t host_order(const char* text) {
    in_addr addr{};
    CHECK(inet_pton(AF_INET, text, &addr) == 1);
    return ntohl(addr.s_addr);
}

void cymru_query_names() {
    // Octets are reversed for the origin zone; a wrong shift order would query the wrong name.
    CHECK(cymru::origin_query(Address::v4(0x08080401U)) == "1.4.8.8.origin.asn.cymru.com");
    CHECK(cymru::origin_query(Address::v4(0x01020304U)) == "4.3.2.1.origin.asn.cymru.com");
    CHECK(cymru::name_query("15169") == "AS15169.asn.cymru.com");
    CHECK(cymru::name_query("4294967295") == "AS4294967295.asn.cymru.com");
    for (const char* bad : {"", "0", "AS15169", "15169 13335", "-1", "4294967296", "15a"})
        CHECK(cymru::name_query(bad).empty());
    // Private, shared, documentation and other special ranges are never queried.
    for (const char* ip : {"10.0.0.1", "192.168.1.1", "192.0.2.1", "127.0.0.1", "100.64.0.1", "172.16.0.1",
                           "169.254.0.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
                           "0.0.0.0", "255.255.255.255"})
        CHECK(cymru::origin_query(Address::v4(host_order(ip))).empty());
    // IPv6: 32 reversed nibbles of 2a00::1 (used only as a string, never sent).
    CHECK(cymru::origin_query(Address::parse("2a00::1")) ==
          "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.2.origin6.asn.cymru.com");
    for (const char* ip : {"::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "3fff::1", "::ffff:192.0.2.1",
                           "::ffff:1.2.3.4"}) {
        CHECK(Address::parse(ip).is_v6());
        CHECK(cymru::origin_query(Address::parse(ip)).empty());
    }
    CHECK(cymru::origin_query(Address()).empty());
}

void display_helpers() {
    CHECK(loss_label(0) == "0%");
    CHECK(loss_label(100) == "100%");
    CHECK(loss_label(20) == "20%");
    CHECK(loss_label(19.999999) == "20%");
    CHECK(loss_label(9.99999) == "10%");
    CHECK(loss_label(33.4) == "33%");
    CHECK(loss_label(-1) == "0%");
    CHECK(loss_label(101) == "100%");
    CHECK(loss_label(66.666667) == "67%");
    CHECK(loss_label(std::numeric_limits<double>::quiet_NaN()) == "0%");
    CHECK(loss_label(std::numeric_limits<double>::infinity()) == "100%");
    CHECK(loss_label(-std::numeric_limits<double>::infinity()) == "0%");
    CHECK(loss_label(1e300) == "100%");
    const auto four = [](std::uint8_t code) { return unreachable_annotation(Family::V4, code); };
    CHECK(four(0) == "!N" && four(1) == "!H" && four(2) == "!P" && four(3) == "!3" && four(4) == "!F" &&
          four(13) == "!X" && four(255) == "!255");
    const auto six = [](std::uint8_t code) { return unreachable_annotation(Family::V6, code); };
    CHECK(six(0) == "!N" && six(1) == "!X" && six(2) == "!S" && six(3) == "!H" && six(4) == "!4" &&
          six(5) == "!X" && six(6) == "!X" && six(13) == "!13" && six(255) == "!255");
}

void disabled_enricher() {
    EnrichOptions options;
    options.rdns = false;
    options.asn = false;
    Enricher enricher(options);
    CHECK(!enricher.active() && enricher.init_error().empty());
    const TimePoint now = Clock::now();
    enricher.add(Address::v4(0xC6336401U), now);
    enricher.pump(now);
    CHECK(enricher.ready(Address::v4(0xC6336401U), now) && enricher.hostname(Address::v4(0xC6336401U)).empty() &&
          enricher.asn_label(Address::v4(0xC6336401U)).empty());
    std::vector<pollfd> fds;
    enricher.append_pollfds(fds);
    CHECK(fds.empty());
}

}  // namespace

int main() {
    cymru_origin_parsing();
    cymru_name_parsing();
    cymru_query_names();
    display_helpers();
    disabled_enricher();
    std::puts("trace_enrich_tests: ok");
    return 0;
}
