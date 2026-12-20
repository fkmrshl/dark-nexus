// Exercise the production parser without opening sockets. Function sections
// let this test link only the parser/statistics used below, excluding CLI entry
// points and their networking dependencies from the included translation unit.
#include "../src/traceroute.cpp"

#include <array>
#include <cassert>
#include <limits>
#include <memory>
#include <stdexcept>

// Some compilers retain an ASN-lookup clone from traceroute.cpp. Supply its
// dependency without linking process execution into this packet-only test.
std::string safe_exec(const std::vector<std::string>&, int) {
    throw std::logic_error("packet unit tests must not execute child helpers");
}

namespace {
constexpr int outer_length = 20;
constexpr int quote_offset = outer_length + sizeof(struct icmphdr);

void packet_boundaries_and_correlation() {
    alignas(8) std::array<char, 128> packet{};
    auto* original = reinterpret_cast<struct iphdr*>(packet.data() + quote_offset);
    original->version = 4;
    original->ihl = 5;
    original->protocol = IPPROTO_UDP;
    assert(inet_pton(AF_INET, "127.0.0.1", &original->daddr) == 1);

    constexpr int minimum_length = quote_offset + 20 + 8;
    for (int length = 0; length < minimum_length; ++length) {
        // Use an allocation of precisely the claimed length so sanitizers also
        // detect accidental reads beyond a truncated packet's real buffer.
        const std::size_t alloc_len = static_cast<std::size_t>(std::max(length, 1));
        std::unique_ptr<char[]> truncated(new char[alloc_len]);
        if (length > 0) std::memcpy(truncated.get(), packet.data(), static_cast<std::size_t>(length));
        assert(!TracerouteEngine::quoted_transport(truncated.get(), length,
            outer_length, IPPROTO_UDP, "127.0.0.1"));
    }

    assert(TracerouteEngine::quoted_transport(packet.data(), minimum_length,
        outer_length, IPPROTO_UDP, "127.0.0.1") == packet.data() + quote_offset + 20);
    // Other traffic on the raw socket must not satisfy this probe.
    assert(!TracerouteEngine::quoted_transport(packet.data(), minimum_length,
        outer_length, IPPROTO_TCP, "127.0.0.1"));
    assert(!TracerouteEngine::quoted_transport(packet.data(), minimum_length,
        outer_length, IPPROTO_UDP, "127.0.0.2"));

    for (const unsigned int invalid_ihl : {0U, 4U, 15U}) {
        original->ihl = static_cast<unsigned char>(invalid_ihl & 0x0FU);
        assert(!TracerouteEngine::quoted_transport(packet.data(), minimum_length,
            outer_length, IPPROTO_UDP, "127.0.0.1"));
    }
    // Valid IPv4 options move the quoted transport header further into the packet.
    original->ihl = 15;
    assert(TracerouteEngine::quoted_transport(packet.data(), quote_offset + 60 + 8,
        outer_length, IPPROTO_UDP, "127.0.0.1") == packet.data() + quote_offset + 60);
    original->ihl = 5;
    original->version = 6;
    assert(!TracerouteEngine::quoted_transport(packet.data(), minimum_length,
        outer_length, IPPROTO_UDP, "127.0.0.1"));
}

void jitter_preserves_probe_order() {
    HopStats stats;
    stats.sent = 4;
    stats.received = 3;
    stats.rtts = {10, 30, 20};
    stats.compute();
    assert(stats.min_rtt == 10 && stats.max_rtt == 30 && stats.avg_rtt == 20);
    assert(stats.jitter == 15 && stats.loss_pct == 25);
    assert((stats.rtts == std::vector<double>{10, 30, 20}));

    HopStats missing;
    missing.sent = 3;
    missing.compute();
    assert(missing.loss_pct == 100);
}

void cymru_origin_parsing() {
    using E = TracerouteEngine;
    assert(E::parse_cymru_origin("15169 | 8.8.8.0/24 | US | arin | 2023-12-28") == "15169");
    assert(E::parse_cymru_origin("\"15169 | 8.8.8.0/24 | US | arin | 2023-12-28\"\r\n") == "15169");
    // The most specific prefix wins regardless of line order.
    assert(E::parse_cymru_origin("\"100 | 8.0.0.0/9 | US | arin | x\"\n"
                                 "\"300 | 8.8.8.0/24 | US | arin | x\"\n"
                                 "\"200 | 8.8.0.0/16 | US | arin | x\"\n") == "300");
    // Multi-origin: first ASN of the line.
    assert(E::parse_cymru_origin("\"13335 209242 | 104.16.0.0/13 | US | arin | x\"") == "13335");
    assert(E::parse_cymru_origin("").empty());
    assert(E::parse_cymru_origin("\n\n").empty());
    assert(E::parse_cymru_origin("garbage").empty());
    assert(E::parse_cymru_origin(";; connection timed out; no servers could be reached").empty());
    assert(E::parse_cymru_origin("AS15169 | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("15x | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("0 | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("-5 | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("4294967295 | 8.8.8.0/24 | US | arin | x") == "4294967295");
    assert(E::parse_cymru_origin("4294967296 | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("99999999999999999999 | 8.8.8.0/24 | US | arin | x").empty());
    assert(E::parse_cymru_origin("1 | 8.8.8.0/33 | US | arin | x").empty());
    assert(E::parse_cymru_origin("1 | 8.8.8.0/ | US | arin | x").empty());
    assert(E::parse_cymru_origin("1 | 8.8.8.0 | US | arin | x").empty());
    // A malformed line does not hide a valid one.
    assert(E::parse_cymru_origin("junk\n7 | 8.8.8.0/24 | US | arin | x") == "7");
}

void cymru_name_parsing() {
    using E = TracerouteEngine;
    assert(E::parse_cymru_as_name("15169 | US | arin | 2000-03-30 | GOOGLE, US") == "GOOGLE, US");
    assert(E::parse_cymru_as_name("\"15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US \"\r\n")
           == "GOOGLE - Google LLC, US");
    assert(E::parse_cymru_as_name("").empty());
    assert(E::parse_cymru_as_name("garbage").empty());
    assert(E::parse_cymru_as_name("15169 | US | arin | NAME").empty());
    assert(E::parse_cymru_as_name("15169 | US | arin | 2000 | A | B").empty());
    assert(E::parse_cymru_as_name("x | US | arin | 2000-03-30 | NAME").empty());
    assert(E::parse_cymru_as_name("bad\n1 | US | arin | 2000-03-30 | OK") == "OK");
    assert(E::format_asn("15169", "GOOGLE - Google LLC, US") == "AS15169 GOOGLE - Google LLC, US");
    assert(E::format_asn("15169", "") == "AS15169");
    assert(E::format_asn("", "NAME").empty());
}

void private_hops_skip_lookup() {
    // The safe_exec stub above throws, so any call here would abort the test.
    for (const char* ip : {"10.0.0.1", "192.168.1.1", "192.0.2.1", "127.0.0.1", "100.64.0.1",
                           "172.16.0.1", "169.254.0.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
                           "224.0.0.1", "not-an-ip", ""}) {
        assert(TracerouteEngine::cymru_origin_query(ip).empty());
        assert(TracerouteEngine::as_origin_lookup(ip).empty());
    }
}

void cymru_query_names() {
    using E = TracerouteEngine;
    // Octets are reversed for the origin zone; a wrong shift order would query the wrong name.
    assert(E::cymru_origin_query("8.8.4.1") == "1.4.8.8.origin.asn.cymru.com");
    assert(E::cymru_origin_query("1.2.3.4") == "4.3.2.1.origin.asn.cymru.com");
    assert(E::cymru_name_query("15169") == "AS15169.asn.cymru.com");
    assert(E::cymru_name_query("4294967295") == "AS4294967295.asn.cymru.com");
    for (const char* bad : {"", "0", "AS15169", "15169 13335", "-1", "4294967296", "15a"})
        assert(E::cymru_name_query(bad).empty());
    assert(E::as_name_lookup("bad").empty());  // the throwing safe_exec stub proves no query ran
}

void loss_is_rounded() {
    using E = TracerouteEngine;
    assert(E::loss_label(0) == "0%");
    assert(E::loss_label(100) == "100%");
    assert(E::loss_label(20) == "20%");
    assert(E::loss_label(19.999999) == "20%");
    assert(E::loss_label(9.99999) == "10%");
    assert(E::loss_label(33.4) == "33%");
    assert(E::loss_label(-1) == "0%");
    assert(E::loss_label(101) == "100%");
    assert(E::loss_label(66.666667) == "67%");
    assert(E::loss_label(std::numeric_limits<double>::quiet_NaN()) == "0%");
    assert(E::loss_label(std::numeric_limits<double>::infinity()) == "100%");
    assert(E::loss_label(-std::numeric_limits<double>::infinity()) == "0%");
    assert(E::loss_label(1e300) == "100%");
}
} // namespace

int main() {
    packet_boundaries_and_correlation();
    jitter_preserves_probe_order();
    cymru_origin_parsing();
    cymru_name_parsing();
    private_hops_skip_lookup();
    cymru_query_names();
    loss_is_rounded();
}
