#include "../include/trace_unpriv.hpp"

#include <algorithm>

namespace trace {
namespace {

constexpr std::size_t kIpv4Header = 20;
constexpr std::size_t kIcmpHeader = 8;
constexpr std::size_t kUdpHeader = 8;
constexpr std::size_t kTcpHeader = 20;
constexpr std::size_t kIdentityBytes = 2;  // UDP: the compensation word
constexpr std::size_t kMaxIpv4 = 65535;

std::uint16_t be16_at(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8U) | p[1]);
}

void put16(std::uint8_t* p, std::uint16_t value) {
    p[0] = static_cast<std::uint8_t>(value >> 8U);
    p[1] = static_cast<std::uint8_t>(value & 0xFFU);
}

void put_ipv4_header(std::uint8_t* p, std::size_t total, std::uint8_t ttl, std::uint8_t protocol, const Address& src,
                     const Address& dst) {
    p[0] = 0x45U;
    p[1] = 0U;
    put16(p + 2, static_cast<std::uint16_t>(total));
    put16(p + 4, 0U);   // ID
    put16(p + 6, 0U);   // flags, fragment offset
    p[8] = ttl;
    p[9] = protocol;
    put16(p + 10, 0U);
    std::copy_n(src.bytes().begin(), 4, p + 12);
    std::copy_n(dst.bytes().begin(), 4, p + 16);
    put16(p + 10, internet_checksum(p, kIpv4Header));
}

// The quote put in a rebuilt error: the probe as sent, at most kRebuiltQuote
// bytes, its TTL / hop limit set to what a router sees when it expires.
std::vector<std::uint8_t> quote_of(const std::vector<std::uint8_t>& sent, bool expired, bool v6) {
    std::vector<std::uint8_t> quote(sent.begin(), sent.begin() + static_cast<std::ptrdiff_t>(std::min(sent.size(), kRebuiltQuote)));
    if (!expired) return quote;
    if (v6) {
        quote[7] = 1U;
    } else {
        quote[8] = 1U;
        put16(quote.data() + 10, 0U);
        put16(quote.data() + 10, internet_checksum(quote.data(), kIpv4Header));
    }
    return quote;
}

}  // namespace

bool view_probe(const std::uint8_t* data, std::size_t size, ProbeView& out) {
    if (data == nullptr || size == 0U) return false;
    ProbeView v;
    const unsigned version = static_cast<unsigned>(data[0]) >> 4U;
    std::uint8_t wire_protocol = 0;
    if (version == 4U) {
        // No options, no fragment, the length the header states.
        if (size < kIpv4Header || data[0] != 0x45U || be16_at(data + 2) != size) return false;
        if ((be16_at(data + 6) & 0x3FFFU) != 0U) return false;  // MF or an offset
        v.family = Family::V4;
        v.ttl = data[8];
        wire_protocol = data[9];
        v.src = Address::v4((static_cast<std::uint32_t>(be16_at(data + 12)) << 16U) | be16_at(data + 14));
        v.dst = Address::v4((static_cast<std::uint32_t>(be16_at(data + 16)) << 16U) | be16_at(data + 18));
        v.transport = kIpv4Header;
        if (wire_protocol == kProtoIcmp6) return false;
    } else if (version == 6U) {
        if (size < kIpv6HeaderLength || be16_at(data + 4) != size - kIpv6HeaderLength) return false;
        v.family = Family::V6;
        wire_protocol = data[6];
        v.ttl = data[7];
        Address::Bytes src{};
        Address::Bytes dst{};
        std::copy_n(data + 8, 16, src.begin());
        std::copy_n(data + 24, 16, dst.begin());
        v.src = Address::v6(src);
        v.dst = Address::v6(dst);
        v.transport = kIpv6HeaderLength;
        if (wire_protocol == kProtoIcmp) return false;  // no ICMPv4 over IPv6
    } else {
        return false;
    }
    const std::uint8_t* t = data + v.transport;
    const std::size_t rest = size - v.transport;
    switch (wire_protocol) {
        case kProtoIcmp:
        case kProtoIcmp6: {
            const std::uint8_t echo = v.family == Family::V6 ? std::uint8_t{kIcmp6EchoRequest} : std::uint8_t{kIcmpEchoRequest};
            if (rest < kIcmpHeader || t[0] != echo || t[1] != 0U) return false;
            v.protocol = kProtoIcmp;
            v.echo_seq = be16_at(t + 6);
            v.payload = v.transport;
            break;
        }
        case kProtoUdp:
            if (rest < kUdpHeader || be16_at(t + 4) != rest) return false;
            v.protocol = kProtoUdp;
            v.sport = be16_at(t);
            v.dport = be16_at(t + 2);
            v.payload = v.transport + kUdpHeader;
            break;
        case kProtoTcp:
            if (rest < kTcpHeader) return false;
            v.protocol = kProtoTcp;
            v.sport = be16_at(t);
            v.dport = be16_at(t + 2);
            v.payload = v.transport + kTcpHeader;
            break;
        default:
            return false;
    }
    out = v;
    return true;
}

std::uint64_t SentProbes::identity(Family family, std::uint8_t protocol, std::uint16_t sport, std::uint16_t word) {
    return (static_cast<std::uint64_t>(family) << 40U) | (static_cast<std::uint64_t>(protocol) << 32U) |
           (static_cast<std::uint64_t>(sport) << 16U) | word;
}

bool SentProbes::record(const std::uint8_t* data, std::size_t size) {
    ProbeView v;
    if (!view_probe(data, size, v)) return false;
    std::uint64_t id = 0;
    if (v.protocol == kProtoIcmp) {
        id = identity(v.family, kProtoIcmp, 0U, v.echo_seq);
    } else if (v.protocol == kProtoUdp) {
        if (size - v.payload < kIdentityBytes) return false;
        id = identity(v.family, kProtoUdp, v.sport, be16_at(data + v.payload));
    } else {
        return false;
    }
    Entry& slot = entries_[id];
    slot.bytes.assign(data, data + size);
    slot.generation = ++generation_;
    order_.emplace_back(id, slot.generation);
    while (order_.size() > capacity_) {
        const auto old = order_.front();
        order_.pop_front();
        const auto it = entries_.find(old.first);
        if (it != entries_.end() && it->second.generation == old.second) entries_.erase(it);
    }
    return true;
}

const std::vector<std::uint8_t>* SentProbes::find(Family family, std::uint8_t protocol, std::uint16_t sport,
                                                  const std::uint8_t* quoted, std::size_t size) const {
    if (quoted == nullptr) return nullptr;
    std::uint64_t id = 0;
    std::size_t compare = 0;  // bytes of the quote checked against the record
    if (protocol == kProtoIcmp) {
        const std::uint8_t echo = family == Family::V6 ? std::uint8_t{kIcmp6EchoRequest} : std::uint8_t{kIcmpEchoRequest};
        if (size < kIcmpHeader || quoted[0] != echo) return nullptr;
        id = identity(family, kProtoIcmp, 0U, be16_at(quoted + 6));
    } else if (protocol == kProtoUdp) {
        if (size < kIdentityBytes) return nullptr;
        id = identity(family, kProtoUdp, sport, be16_at(quoted));
        compare = std::min<std::size_t>(size, 4U);  // the word and, in IPv6, the payload key
    } else {
        return nullptr;
    }
    const auto it = entries_.find(id);
    if (it == entries_.end()) return nullptr;
    const std::vector<std::uint8_t>& bytes = it->second.bytes;
    ProbeView v;
    if (!view_probe(bytes.data(), bytes.size(), v) || bytes.size() - v.payload < compare) return nullptr;
    if (!std::equal(quoted, quoted + compare, bytes.begin() + static_cast<std::ptrdiff_t>(v.payload))) return nullptr;
    return &bytes;
}

bool rebuild_icmp_error(const Address& from, const Address& local, std::uint8_t type, std::uint8_t code,
                        std::uint32_t info, const std::vector<std::uint8_t>& sent, std::vector<std::uint8_t>& out) {
    ProbeView v;
    if (!from.is_v4() || !local.is_v4() || !view_probe(sent.data(), sent.size(), v) || v.family != Family::V4) return false;
    const std::vector<std::uint8_t> quote = quote_of(sent, type == kIcmpTimeExceeded, false);
    std::vector<std::uint8_t> d(kIpv4Header + kIcmpHeader + quote.size(), 0U);
    put_ipv4_header(d.data(), d.size(), 64U, kProtoIcmp, from, local);
    std::uint8_t* icmp = d.data() + kIpv4Header;
    icmp[0] = type;
    icmp[1] = code;
    if (type == kIcmpDestUnreachable && code == 4U) put16(icmp + 6, static_cast<std::uint16_t>(std::min<std::uint32_t>(info, 0xFFFFU)));
    std::copy(quote.begin(), quote.end(), icmp + kIcmpHeader);
    put16(icmp + 2, internet_checksum(icmp, d.size() - kIpv4Header));
    out = std::move(d);
    return true;
}

bool rebuild_icmp6_error(std::uint8_t type, std::uint8_t code, std::uint32_t info, const std::vector<std::uint8_t>& sent,
                         std::vector<std::uint8_t>& out) {
    ProbeView v;
    if (!view_probe(sent.data(), sent.size(), v) || v.family != Family::V6) return false;
    const std::vector<std::uint8_t> quote = quote_of(sent, type == kIcmp6TimeExceeded, true);
    std::vector<std::uint8_t> m(kIcmpHeader + quote.size(), 0U);
    m[0] = type;
    m[1] = code;
    if (type == kIcmp6PacketTooBig) {
        put16(m.data() + 4, static_cast<std::uint16_t>(info >> 16U));
        put16(m.data() + 6, static_cast<std::uint16_t>(info & 0xFFFFU));
    }
    std::copy(quote.begin(), quote.end(), m.begin() + static_cast<std::ptrdiff_t>(kIcmpHeader));
    out = std::move(m);  // checksum: the kernel verified the real one, parsers do not look
    return true;
}

bool rebuild_echo_reply(const Address& from, const Address& local, const std::uint8_t* icmp, std::size_t size,
                        std::vector<std::uint8_t>& out) {
    if (!from.is_v4() || !local.is_v4() || icmp == nullptr || size < kIcmpHeader || size > kMaxIpv4 - kIpv4Header) return false;
    std::vector<std::uint8_t> d(kIpv4Header + size);
    put_ipv4_header(d.data(), d.size(), 64U, kProtoIcmp, from, local);
    std::copy(icmp, icmp + size, d.begin() + static_cast<std::ptrdiff_t>(kIpv4Header));
    out = std::move(d);
    return true;
}

}  // namespace trace
