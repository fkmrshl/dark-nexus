#pragma once

// Address ranges where one address serves the sites of many customers (CDN
// edges). A port scan of such an address describes the CDN, not the server of
// the site, and the site's owner cannot permit it.
//
// Published by the operators, copied 2026-12-26:
//   https://www.cloudflare.com/ips-v4 and /ips-v6
//   https://api.fastly.com/public-ip-list
// Not complete: other CDNs, and ranges added later, are not recognized.

#include <arpa/inet.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace shared_edge {

struct Range {
    const char* network;
    int bits;
    const char* owner;
};

inline constexpr std::array<Range, 46> RANGES = {{
    {"103.21.244.0", 22, "Cloudflare"},
    {"103.22.200.0", 22, "Cloudflare"},
    {"103.31.4.0", 22, "Cloudflare"},
    {"104.16.0.0", 13, "Cloudflare"},
    {"104.24.0.0", 14, "Cloudflare"},
    {"108.162.192.0", 18, "Cloudflare"},
    {"131.0.72.0", 22, "Cloudflare"},
    {"141.101.64.0", 18, "Cloudflare"},
    {"162.158.0.0", 15, "Cloudflare"},
    {"172.64.0.0", 13, "Cloudflare"},
    {"173.245.48.0", 20, "Cloudflare"},
    {"188.114.96.0", 20, "Cloudflare"},
    {"190.93.240.0", 20, "Cloudflare"},
    {"197.234.240.0", 22, "Cloudflare"},
    {"198.41.128.0", 17, "Cloudflare"},
    {"2400:cb00::", 32, "Cloudflare"},
    {"2405:8100::", 32, "Cloudflare"},
    {"2405:b500::", 32, "Cloudflare"},
    {"2606:4700::", 32, "Cloudflare"},
    {"2803:f800::", 32, "Cloudflare"},
    {"2a06:98c0::", 29, "Cloudflare"},
    {"2c0f:f248::", 32, "Cloudflare"},
    {"23.235.32.0", 20, "Fastly"},
    {"43.249.72.0", 22, "Fastly"},
    {"90.98.0.0", 17, "Fastly"},
    {"90.98.128.0", 18, "Fastly"},
    {"103.244.50.0", 24, "Fastly"},
    {"103.245.222.0", 23, "Fastly"},
    {"103.245.224.0", 24, "Fastly"},
    {"104.156.80.0", 20, "Fastly"},
    {"140.248.64.0", 18, "Fastly"},
    {"140.248.128.0", 17, "Fastly"},
    {"146.75.0.0", 17, "Fastly"},
    {"151.101.0.0", 16, "Fastly"},
    {"157.52.64.0", 18, "Fastly"},
    {"167.82.0.0", 17, "Fastly"},
    {"167.82.128.0", 20, "Fastly"},
    {"167.82.160.0", 20, "Fastly"},
    {"167.82.224.0", 20, "Fastly"},
    {"172.111.64.0", 18, "Fastly"},
    {"185.31.16.0", 22, "Fastly"},
    {"199.27.72.0", 21, "Fastly"},
    {"199.232.0.0", 16, "Fastly"},
    {"2a04:4e40::", 32, "Fastly"},
    {"2a04:4e42::", 31, "Fastly"},
    {"2a04:4e44::", 32, "Fastly"},
}};

struct Bytes {
    std::array<std::uint8_t, 16> value{};
    std::size_t size = 0;  // 4 or 16; 0 = not an address
};

inline Bytes parse(const std::string& text) {
    Bytes out;
    if (inet_pton(AF_INET, text.c_str(), out.value.data()) == 1) {
        out.size = 4;
    } else if (inet_pton(AF_INET6, text.c_str(), out.value.data()) == 1) {
        out.size = 16;
        // ::ffff:a.b.c.d is the IPv4 address a.b.c.d.
        constexpr std::array<std::uint8_t, 12> mapped = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(out.value.data(), mapped.data(), mapped.size()) == 0) {
            for (std::size_t i = 0; i < 4U; ++i) out.value[i] = out.value[i + 12U];
            out.size = 4;
        }
    }
    return out;
}

// The CDN that owns the address, or nullptr.
inline const char* owner(const std::string& address) {
    const Bytes target = parse(address);
    if (target.size == 0U) return nullptr;
    for (const Range& range : RANGES) {
        const Bytes network = parse(range.network);
        if (network.size != target.size) continue;
        const auto whole = static_cast<std::size_t>(range.bits / 8);
        const int rest = range.bits % 8;
        if (std::memcmp(network.value.data(), target.value.data(), whole) != 0) continue;
        if (rest == 0 || (network.value[whole] >> (8 - rest)) == (target.value[whole] >> (8 - rest))) return range.owner;
    }
    return nullptr;
}

} // namespace shared_edge
