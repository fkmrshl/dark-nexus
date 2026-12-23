// Wire-layer tests for the traceroute engine: probe construction, reply
// parsing, RFC 4884 / RFC 4950 / RFC 5837 extensions, every truncation length and a
// seeded mutation fuzz loop. Buffers handed to parsers are heap allocations of
// exactly the claimed length so sanitizers catch any read past the end.
#include "../include/trace_packet.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            std::abort();                                                           \
        }                                                                           \
    } while (0)

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint32_t kSource = 0xC0000201U;  // 192.0.2.1
constexpr std::uint32_t kTarget = 0xCB00710AU;  // 203.0.113.10
constexpr std::uint32_t kRouter = 0xC0000206U;  // 192.0.2.6

std::unique_ptr<std::uint8_t[]> exact_copy(const Bytes& bytes, std::size_t length) {
    std::unique_ptr<std::uint8_t[]> buffer(new std::uint8_t[length == 0U ? 1U : length]);
    if (length > 0U) std::memcpy(buffer.get(), bytes.data(), length);
    return buffer;
}

void put16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8U));
    b.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void put32(Bytes& b, std::uint32_t v) {
    put16(b, static_cast<std::uint16_t>(v >> 16U));
    put16(b, static_cast<std::uint16_t>(v & 0xFFFFU));
}

void set16(Bytes& b, std::size_t offset, std::uint16_t v) {
    b[offset] = static_cast<std::uint8_t>(v >> 8U);
    b[offset + 1U] = static_cast<std::uint8_t>(v & 0xFFU);
}

std::uint16_t get16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8U) | p[1]);
}

Bytes ipv4_header(std::uint32_t src, std::uint32_t dst, std::uint8_t protocol, std::size_t payload,
                  std::size_t option_words = 0) {
    Bytes b;
    b.push_back(static_cast<std::uint8_t>(0x40U | (5U + option_words)));
    b.push_back(0);
    put16(b, static_cast<std::uint16_t>(20U + option_words * 4U + payload));
    put16(b, 0x1234U);
    put16(b, 0);
    b.push_back(64);
    b.push_back(protocol);
    put16(b, 0);
    put32(b, src);
    put32(b, dst);
    for (std::size_t i = 0; i < option_words; ++i) put32(b, 0x01010101U);  // NOPs
    set16(b, 10, trace::internet_checksum(b.data(), b.size()));
    return b;
}

Bytes extension(const Bytes& objects, bool valid_checksum = true, std::uint8_t version = 2) {
    Bytes ext;
    ext.push_back(static_cast<std::uint8_t>(version << 4U));
    ext.push_back(0);
    put16(ext, 0);
    ext.insert(ext.end(), objects.begin(), objects.end());
    std::uint16_t checksum = trace::internet_checksum(ext.data(), ext.size());
    if (!valid_checksum) checksum = static_cast<std::uint16_t>(checksum ^ 0x5A5AU);
    if (checksum == 0U) checksum = valid_checksum ? 0xFFFFU : 0x1111U;  // never "no checksum" here
    set16(ext, 2, checksum);
    return ext;
}

Bytes mpls_object(const std::vector<std::uint32_t>& entries) {
    Bytes obj;
    put16(obj, static_cast<std::uint16_t>(4U + entries.size() * 4U));
    obj.push_back(1);
    obj.push_back(1);
    for (auto e : entries) put32(obj, e);
    return obj;
}

std::uint32_t mpls_entry(std::uint32_t label, unsigned tc, bool bottom, unsigned ttl) {
    return (label << 12U) | (tc << 9U) | (bottom ? 0x100U : 0U) | ttl;
}

// RFC 5837 Interface Information Object with a raw C-Type and payload.
Bytes iio_object(std::uint8_t c_type, const Bytes& payload) {
    Bytes obj;
    put16(obj, static_cast<std::uint16_t>(4U + payload.size()));
    obj.push_back(2);
    obj.push_back(c_type);
    obj.insert(obj.end(), payload.begin(), payload.end());
    return obj;
}

// Name sub-object: length octet `length` (counts itself), name, NUL padding.
Bytes iio_name(const std::string& name, std::size_t length) {
    Bytes b;
    b.push_back(static_cast<std::uint8_t>(length));
    for (const char c : name) b.push_back(static_cast<std::uint8_t>(c));
    while (b.size() < length) b.push_back(0);
    return b;
}

Bytes iio_addr4(std::uint32_t addr) {
    Bytes b;
    put16(b, trace::kAfiIpv4);
    put16(b, 0);
    put32(b, addr);
    return b;
}

Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

Bytes u32(std::uint32_t v) {
    Bytes b;
    put32(b, v);
    return b;
}

// ICMP error from `from` quoting `quoted` (whole bytes), optionally RFC 4884
// padded to `pad_to` bytes with the length field set (or at offset 128 with
// the length left zero when `compat` is true) and followed by `ext`.
Bytes icmp_error(std::uint8_t type, std::uint8_t code, const Bytes& quoted, const Bytes& ext = {},
                 bool compat = false, std::uint16_t mtu = 0, std::uint32_t from = kRouter) {
    Bytes body = quoted;
    std::uint8_t length_words = 0;
    if (!ext.empty()) {
        if (body.size() < 128U) body.resize(128U, 0);
        while (body.size() % 4U != 0U) body.push_back(0);
        if (!compat) length_words = static_cast<std::uint8_t>(body.size() / 4U);
        body.insert(body.end(), ext.begin(), ext.end());
    }
    Bytes icmp;
    icmp.push_back(type);
    icmp.push_back(code);
    put16(icmp, 0);
    icmp.push_back(0);
    icmp.push_back(length_words);
    put16(icmp, mtu);
    icmp.insert(icmp.end(), body.begin(), body.end());
    set16(icmp, 2, trace::internet_checksum(icmp.data(), icmp.size()));
    Bytes packet = ipv4_header(from, kSource, trace::kProtoIcmp, icmp.size());
    packet.insert(packet.end(), icmp.begin(), icmp.end());
    return packet;
}

const trace::Address kSource6 = trace::Address::parse("2001:db8::1");
const trace::Address kTarget6 = trace::Address::parse("2001:db8:ffff::a");
const trace::Address kRouter6 = trace::Address::parse("2001:db8:0:1::6");

// ICMPv6 message without its IPv6 header, as a raw socket delivers it. The
// RFC 4884 length is byte 4, in 64-bit words.
Bytes icmp6_error(std::uint8_t type, std::uint8_t code, const Bytes& quoted, const Bytes& ext = {},
                  bool compat = false) {
    Bytes body = quoted;
    std::uint8_t length_words = 0;
    if (!ext.empty()) {
        if (body.size() < 128U) body.resize(128U, 0);
        while (body.size() % 8U != 0U) body.push_back(0);
        if (!compat) length_words = static_cast<std::uint8_t>(body.size() / 8U);
        body.insert(body.end(), ext.begin(), ext.end());
    }
    Bytes icmp = {type, code, 0x12, 0x34, length_words, 0, 0, 0};  // checksum: verified by the kernel
    icmp.insert(icmp.end(), body.begin(), body.end());
    return icmp;
}

trace::ProbeSpec spec_for(std::uint8_t protocol, std::uint16_t key) {
    trace::ProbeSpec spec;
    spec.protocol = protocol;
    spec.src = trace::Address::v4(kSource);
    spec.dst = trace::Address::v4(kTarget);
    spec.ttl = 3;
    spec.ip_id = key;
    spec.sport = 40000;
    spec.dport = 33434;
    spec.echo_id = 0x4242;
    spec.echo_seq = key;
    spec.icmp_checksum = 0xBEEF;
    spec.udp_checksum = key;
    spec.tcp_seq = 0x10000000U + key;
    return spec;
}

trace::ProbeSpec spec6_for(std::uint8_t protocol, std::uint16_t key) {
    trace::ProbeSpec spec = spec_for(protocol, key);
    spec.src = kSource6;
    spec.dst = kTarget6;
    spec.payload_key = key;
    spec.flow_label = 0xABCDEU;
    return spec;
}

Bytes probe_bytes(const trace::ProbeSpec& spec) {
    trace::ProbePacket packet;
    CHECK(trace::build_probe(spec, packet));
    return Bytes(packet.bytes.begin(), packet.bytes.begin() + static_cast<std::ptrdiff_t>(packet.length));
}

void reader_bounds() {
    const std::uint8_t data[] = {0x01, 0x02, 0x03, 0x04, 0x05};
    trace::ByteReader r(data, sizeof(data));
    std::uint32_t v32 = 0;
    std::uint16_t v16 = 0;
    std::uint8_t v8 = 0;
    CHECK(r.be32(v32) && v32 == 0x01020304U);
    CHECK(!r.be16(v16) && v16 == 0 && r.position() == 4U);
    CHECK(r.u8(v8) && v8 == 5U && r.remaining() == 0U);
    CHECK(!r.u8(v8) && !r.skip(1) && r.skip(0));
    CHECK(r.seek(1) && r.be16(v16) && v16 == 0x0203U);
    CHECK(!r.seek(6) && r.seek(5));
    trace::ByteReader sub;
    CHECK(r.seek(1) && r.sub(3, sub) && sub.size() == 3U && r.position() == 4U);
    CHECK(sub.be16(v16) && v16 == 0x0203U && !sub.be16(v16));
    CHECK(!r.sub(2, sub));
    CHECK(r.peek_at(4, v8) && v8 == 5U && !r.peek_at(5, v8));
    trace::ByteReader empty(nullptr, 10);
    CHECK(empty.size() == 0U && !empty.u8(v8));

    std::uint8_t out[6]{};
    trace::ByteWriter w(out, sizeof(out));
    CHECK(w.be32(0xA1B2C3D4U) && w.be16(0x0506U) && w.size() == 6U);
    CHECK(!w.u8(1) && !w.ok());
    CHECK(out[0] == 0xA1U && out[3] == 0xD4U && out[5] == 0x06U);
    trace::ByteWriter w2(out, sizeof(out));
    CHECK(w2.fill(0, 2) && w2.be16_at(0, 0xFFEEU) && !w2.be16_at(1, 1) && !w2.ok());
}

void checksum_basics() {
    // RFC 1071 section 3 example.
    const std::uint8_t data[] = {0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7};
    CHECK(trace::fold_sum(trace::ones_sum(data, sizeof(data))) == 0xDDF2U);
    CHECK(trace::internet_checksum(data, sizeof(data)) == 0x220DU);
    const std::uint8_t odd[] = {0xAB, 0xCD, 0xEF};
    CHECK(trace::fold_sum(trace::ones_sum(odd, sizeof(odd))) == static_cast<std::uint16_t>(0xABCDU + 0xEF00U - 0xFFFFU));
    std::vector<std::uint8_t> big(1U << 20U, 0xFF);
    CHECK(trace::fold_sum(trace::ones_sum(big.data(), big.size())) == 0xFFFFU);
    // An unfolded 32-bit seed behaves like its folded value (no lost carry).
    const std::uint8_t ones[] = {0xFF, 0xFF};
    CHECK(trace::internet_checksum(ones, sizeof(ones), 0xFFFF1234U) ==
          trace::internet_checksum(ones, sizeof(ones), 0x1234U));
    CHECK(trace::internet_checksum(ones, sizeof(ones), 0xFFFFFFFFU) ==
          trace::internet_checksum(ones, sizeof(ones), 0xFFFFU));
}

std::uint32_t pseudo(std::uint8_t protocol, std::size_t length) {
    return (kSource >> 16U) + (kSource & 0xFFFFU) + (kTarget >> 16U) + (kTarget & 0xFFFFU) + protocol +
           static_cast<std::uint32_t>(length);
}

void probe_headers() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        const Bytes p = probe_bytes(spec_for(protocol, 0x0102));
        const std::size_t expected = protocol == trace::kProtoTcp ? trace::kTcpProbeLength
                                                                  : trace::kIcmpProbeLength;
        CHECK(p.size() == expected);
        CHECK(p[0] == 0x45U && get16(&p[2]) == expected && get16(&p[4]) == 0x0102U);
        CHECK(get16(&p[6]) == 0x4000U && p[8] == 3U && p[9] == protocol);
        CHECK(trace::internet_checksum(p.data(), 20) == 0U);
        trace::ByteReader r(p.data(), p.size());
        trace::Ipv4Header h;
        CHECK(trace::parse_ipv4_header(r, h) && h.src == kSource && h.dst == kTarget && h.ttl == 3U);
    }
    auto no_df = spec_for(trace::kProtoUdp, 9);
    no_df.dont_fragment = false;
    CHECK(get16(&probe_bytes(no_df)[6]) == 0U);

    const Bytes tcp = probe_bytes(spec_for(trace::kProtoTcp, 7));
    CHECK(get16(&tcp[20]) == 40000U && get16(&tcp[22]) == 33434U);
    CHECK((tcp[32] >> 4U) == 8U && tcp[33] == trace::kTcpSyn && get16(&tcp[34]) == 64240U);
    CHECK(trace::internet_checksum(&tcp[20], 32, pseudo(trace::kProtoTcp, 32)) == 0U);
    CHECK(tcp[40] == 2U && tcp[41] == 4U && get16(&tcp[42]) == 1460U && tcp[51] == 7U);

    trace::ProbePacket out;
    auto bad = spec_for(trace::kProtoIcmp, 1);
    bad.ttl = 0;
    CHECK(!trace::build_probe(bad, out));
    for (const std::uint16_t forbidden : {std::uint16_t{0}, std::uint16_t{0xFFFF}}) {
        bad = spec_for(trace::kProtoIcmp, 1);
        bad.icmp_checksum = forbidden;
        CHECK(!trace::build_probe(bad, out));
        bad = spec_for(trace::kProtoUdp, 1);
        bad.udp_checksum = forbidden;
        CHECK(!trace::build_probe(bad, out));
    }
    bad = spec_for(trace::kProtoIcmp, 1);
    bad.protocol = 47;
    CHECK(!trace::build_probe(bad, out));
}

void address_values() {
    using trace::Address;
    const Address four = Address::v4(kSource);
    CHECK(four.family() == trace::Family::V4 && four.is_v4() && !four.is_v6() && !four.empty());
    CHECK(four.size() == 4U && four.v4_host() == kSource);
    CHECK((four.bytes() == Address::Bytes{{192U, 0U, 2U, 1U}}));
    CHECK(four.text() == "192.0.2.1" && Address::parse("192.0.2.1") == four);

    const Address::Bytes documentation{{0x20U, 0x01U, 0x0DU, 0xB8U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1U}};
    const Address six = Address::v6(documentation);
    CHECK(six.family() == trace::Family::V6 && six.is_v6() && !six.is_v4() && !six.empty());
    CHECK(six.size() == 16U && six.v4_host() == 0U && six.bytes() == documentation);
    CHECK(six.text() == "2001:db8::1" && Address::parse("2001:db8::1") == six);
    CHECK(Address::parse(six.text()) == six && Address::parse(four.text()) == four);

    for (const char* bad : {"", "192.0.2", "192.0.2.256", "2001:db8::g", "fe80::1%lo", "host.invalid"})
        CHECK(Address::parse(bad).empty());

    // No address is neither 0.0.0.0 nor ::.
    const Address none;
    CHECK(none.empty() && none.family() == trace::Family::None && none.size() == 0U && none.v4_host() == 0U);
    CHECK(none.text().empty() && none == Address() && none != Address::v4(0U));
    CHECK(none != Address::v6(Address::Bytes{}) && Address::v4(0U) != Address::v6(Address::Bytes{}));

    // The same bytes in another family are another address.
    const Address alias = Address::v6(four.bytes());
    CHECK(alias.bytes() == four.bytes() && alias != four && !(alias == four));

    // Ordering: none < IPv4 < IPv6, then by network-order bytes.
    CHECK(none < Address::v4(0U) && Address::v4(0xFFFFFFFFU) < Address::v6(Address::Bytes{}));
    CHECK(four < Address::v4(kRouter) && !(Address::v4(kRouter) < four) && !(four < four));
    CHECK(four < alias && !(alias < four) && alias < Address::v6(Address::Bytes{{193U}}));

    // The probe builder needs two addresses of one family.
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        for (const Address& other : {none, six}) {
            trace::ProbePacket out;
            auto bad = spec_for(protocol, 1);
            bad.src = other;
            CHECK(!trace::build_probe(bad, out) && out.length == 0U);
            bad = spec_for(protocol, 1);
            bad.dst = other;
            CHECK(!trace::build_probe(bad, out) && out.length == 0U);
        }
    }
}

// Every key yields a valid packet whose checksum is the requested value: the
// ICMP checksum stays constant (Paris) and the UDP checksum carries the key.
void checksum_compensation_all_keys() {
    for (std::uint32_t key = 1; key < 0xFFFFU; ++key) {
        const auto k = static_cast<std::uint16_t>(key);
        const Bytes icmp = probe_bytes(spec_for(trace::kProtoIcmp, k));
        CHECK(get16(&icmp[22]) == 0xBEEFU && get16(&icmp[26]) == k);
        CHECK(trace::internet_checksum(&icmp[20], 40) == 0U);
        const Bytes udp = probe_bytes(spec_for(trace::kProtoUdp, k));
        CHECK(get16(&udp[26]) == k && get16(&udp[24]) == 40U);
        CHECK(trace::internet_checksum(&udp[20], 40, pseudo(trace::kProtoUdp, 40)) == 0U);
    }
}

void time_exceeded_quotes() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        const Bytes probe = probe_bytes(spec_for(protocol, 0x0BAD));
        // RFC 792 minimum (header + 8 bytes) and a full quote.
        for (const std::size_t quoted : {std::size_t{28}, probe.size()}) {
            const Bytes msg = icmp_error(trace::kIcmpTimeExceeded, 0,
                                         Bytes(probe.begin(), probe.begin() + static_cast<std::ptrdiff_t>(quoted)));
            auto buf = exact_copy(msg, msg.size());
            trace::IcmpMessage m;
            CHECK(trace::parse_icmp_datagram(buf.get(), msg.size(), m));
            CHECK(m.ip.src == kRouter && m.type == 11U && m.code == 0U && m.has_quote);
            CHECK(m.quote.ip.id == 0x0BADU && m.quote.ip.dst == kTarget && m.quote.ip.protocol == protocol);
            CHECK(m.quote.transport_bytes == quoted - 20U && !m.extensions.present);
            if (protocol == trace::kProtoUdp)
                CHECK(m.quote.sport == 40000U && m.quote.dport == 33434U && m.quote.udp_checksum == 0x0BADU);
            if (protocol == trace::kProtoTcp)
                CHECK(m.quote.sport == 40000U && m.quote.dport == 33434U && m.quote.tcp_seq == 0x10000BADU);
            if (protocol == trace::kProtoIcmp)
                CHECK(m.quote.icmp_type == 8U && m.quote.echo_id == 0x4242U && m.quote.echo_seq == 0x0BADU &&
                      m.quote.icmp_checksum == 0xBEEFU);
        }
        // Seven quoted transport bytes are not enough.
        const Bytes short_msg = icmp_error(trace::kIcmpTimeExceeded, 0, Bytes(probe.begin(), probe.begin() + 27));
        trace::IcmpMessage m;
        CHECK(trace::parse_icmp_datagram(short_msg.data(), short_msg.size(), m) && !m.has_quote);
    }
}

void unreachable_and_echo() {
    const Bytes probe = probe_bytes(spec_for(trace::kProtoUdp, 5));
    const Bytes frag = icmp_error(trace::kIcmpDestUnreachable, 4, probe, {}, false, 1280);
    trace::IcmpMessage m;
    CHECK(trace::parse_icmp_datagram(frag.data(), frag.size(), m));
    CHECK(m.type == 3U && m.code == 4U && m.next_hop_mtu == 1280U && m.has_quote);
    const Bytes filt = icmp_error(trace::kIcmpDestUnreachable, 13, probe, {}, false, 1280);
    CHECK(trace::parse_icmp_datagram(filt.data(), filt.size(), m) && m.code == 13U && m.next_hop_mtu == 0U);

    // Echo Reply: identifier and sequence come from the reply's own header.
    Bytes icmp = {0, 0, 0, 0};
    put16(icmp, 0x4242);
    put16(icmp, 0x0BAD);
    icmp.resize(40, 0x40);
    set16(icmp, 2, trace::internet_checksum(icmp.data(), icmp.size()));
    Bytes reply = ipv4_header(kTarget, kSource, trace::kProtoIcmp, icmp.size());
    reply.insert(reply.end(), icmp.begin(), icmp.end());
    CHECK(trace::parse_icmp_datagram(reply.data(), reply.size(), m));
    CHECK(m.type == 0U && m.echo_id == 0x4242U && m.echo_seq == 0x0BADU && !m.has_quote);

    // Parameter problem and other types parse but never carry a quote.
    const Bytes pp = icmp_error(12, 0, probe);
    CHECK(trace::parse_icmp_datagram(pp.data(), pp.size(), m) && m.type == 12U && !m.has_quote);
}

void quote_rejections() {
    Bytes probe = probe_bytes(spec_for(trace::kProtoUdp, 5));
    // Non-first fragment: no transport header in the quote.
    Bytes fragment = probe;
    set16(fragment, 6, 0x2001);
    trace::IcmpMessage m;
    Bytes msg = icmp_error(11, 0, fragment);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.has_quote);
    // Unknown quoted protocol.
    Bytes gre = probe;
    gre[9] = 47;
    msg = icmp_error(11, 0, gre);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.has_quote);
    // Quoted IPv6 / bad IHL.
    for (const std::uint8_t first : {std::uint8_t{0x65}, std::uint8_t{0x44}, std::uint8_t{0x40}}) {
        Bytes bad = probe;
        bad[0] = first;
        msg = icmp_error(11, 0, bad);
        CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.has_quote);
    }
    // Quoted IP options move the transport header.
    Bytes with_options = ipv4_header(kSource, kTarget, trace::kProtoUdp, 8, 2);
    with_options[4] = 0x0B;
    with_options[5] = 0xAD;
    with_options.insert(with_options.end(), probe.begin() + 20, probe.begin() + 28);
    msg = icmp_error(11, 0, with_options);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.has_quote);
    CHECK(m.quote.ip.header_length == 28U && m.quote.sport == 40000U && m.quote.ip.id == 0x0BADU);
    // Inner IHL claims options that were not quoted.
    with_options[0] = 0x4F;
    msg = icmp_error(11, 0, with_options);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.has_quote);
}

void outer_header_rules() {
    const Bytes probe = probe_bytes(spec_for(trace::kProtoUdp, 5));
    Bytes msg = icmp_error(11, 0, probe);
    trace::IcmpMessage m;
    // Trailing link-layer padding beyond the IPv4 total length is ignored.
    Bytes padded = msg;
    padded.resize(msg.size() + 6, 0xEE);
    CHECK(trace::parse_icmp_datagram(padded.data(), padded.size(), m) && m.has_quote &&
          m.quote.transport_bytes == probe.size() - 20U);
    // Total length below the header length is malformed.
    Bytes bad = msg;
    set16(bad, 2, 10);
    CHECK(!trace::parse_icmp_datagram(bad.data(), bad.size(), m));
    // A shorter total length truncates the quote.
    bad = msg;
    set16(bad, 2, static_cast<std::uint16_t>(20 + 8 + 27));
    CHECK(trace::parse_icmp_datagram(bad.data(), bad.size(), m) && !m.has_quote);
    // A larger total length than delivered is not trusted to extend the data.
    bad = msg;
    set16(bad, 2, 4000);
    CHECK(trace::parse_icmp_datagram(bad.data(), bad.size(), m) && m.has_quote);
    // Wrong outer protocol or a fragment is not an ICMP message for us.
    bad = msg;
    bad[9] = trace::kProtoUdp;
    CHECK(!trace::parse_icmp_datagram(bad.data(), bad.size(), m));
    bad = msg;
    set16(bad, 6, 0x0001);
    CHECK(!trace::parse_icmp_datagram(bad.data(), bad.size(), m));
    // An outer first fragment (MF, offset 0) is incomplete; DF alone is fine.
    bad = msg;
    set16(bad, 6, 0x2000);
    CHECK(!trace::parse_icmp_datagram(bad.data(), bad.size(), m));
    bad = msg;
    set16(bad, 6, 0x4000);
    CHECK(trace::parse_icmp_datagram(bad.data(), bad.size(), m) && m.has_quote);
    // A quoted first fragment still carries the transport header we need.
    Bytes first = probe;
    set16(first, 6, 0x2000);
    msg = icmp_error(11, 0, first);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.has_quote);
    msg = icmp_error(11, 0, probe);
    // Outer options are skipped.
    Bytes icmp(msg.begin() + 20, msg.end());
    Bytes opt = ipv4_header(kRouter, kSource, trace::kProtoIcmp, icmp.size(), 3);
    opt.insert(opt.end(), icmp.begin(), icmp.end());
    CHECK(trace::parse_icmp_datagram(opt.data(), opt.size(), m) && m.has_quote && m.ip.header_length == 32U);
    CHECK(!trace::parse_icmp_datagram(nullptr, 0, m));
}

void rfc4884_extensions() {
    const Bytes probe = probe_bytes(spec_for(trace::kProtoUdp, 0x0BAD));
    const std::vector<std::uint32_t> stack = {mpls_entry(24005, 0, false, 1), mpls_entry(16, 5, true, 254)};
    trace::IcmpMessage m;

    Bytes msg = icmp_error(11, 0, probe, extension(mpls_object(stack)));
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m));
    CHECK(m.has_quote && m.quote.ip.id == 0x0BADU && m.extensions.present && !m.extensions.compat);
    CHECK(m.extensions.objects == 1U && m.extensions.mpls.size() == 2U);
    CHECK(m.extensions.mpls[0].label == 24005U && m.extensions.mpls[0].ttl == 1U && !m.extensions.mpls[0].bottom);
    CHECK(m.extensions.mpls[1].label == 16U && m.extensions.mpls[1].tc == 5U && m.extensions.mpls[1].bottom &&
          m.extensions.mpls[1].ttl == 254U);
    // Quote is limited to the RFC 4884 original-datagram length (128 bytes).
    CHECK(m.quote.transport_bytes == 128U - 20U);

    // Pre-RFC 4884 placement at offset 128 without the length field.
    msg = icmp_error(11, 0, probe, extension(mpls_object(stack)), true);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m));
    CHECK(m.extensions.present && m.extensions.compat && m.extensions.mpls.size() == 2U && m.has_quote);

    // Unknown classes are counted, MPLS still decoded; an RFC 5837 object
    // whose name flag has no name is skipped on its own.
    Bytes objects = mpls_object(stack);
    const Bytes unknown = {0, 8, 2, 0x0A, 0, 0, 0, 7};
    const Bytes other_class = {0, 8, 9, 1, 1, 2, 3, 4};
    objects.insert(objects.end(), unknown.begin(), unknown.end());
    objects.insert(objects.end(), other_class.begin(), other_class.end());
    msg = icmp_error(3, 1, probe, extension(objects));
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.objects == 3U &&
          m.extensions.mpls.size() == 2U && m.extensions.interfaces.empty());

    // Damaged structures are dropped without losing the message or the quote.
    const std::vector<Bytes> broken = {
        extension(mpls_object(stack), false),           // bad checksum
        extension(mpls_object(stack), true, 1),         // version 1
        extension(Bytes{0, 2, 1, 1}),                   // object shorter than its header
        extension(Bytes{0, 40, 1, 1, 0, 0, 0, 0}),      // object overruns the structure
        extension(Bytes{0, 7, 1, 1, 0, 0, 0}),          // MPLS payload not a multiple of 4
        extension(Bytes{0, 8, 1}),                      // truncated object header
    };
    for (const auto& ext : broken) {
        msg = icmp_error(11, 0, probe, ext);
        CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m));
        CHECK(m.has_quote && m.quote.ip.id == 0x0BADU && !m.extensions.present && m.extensions.mpls.empty());
    }

    // A length below 28 bytes cannot describe the quote: it is ignored (a legacy
    // router may leave garbage in that byte); 28 bytes exactly is a valid quote.
    for (const std::uint8_t words : {std::uint8_t{1}, std::uint8_t{6}, std::uint8_t{7}}) {
        Bytes garbage = icmp_error(11, 0, probe);
        garbage[25] = words;
        CHECK(trace::parse_icmp_datagram(garbage.data(), garbage.size(), m) && m.has_quote &&
              m.quote.ip.id == 0x0BADU);
    }

    // A zero checksum is accepted with the RFC 4884 length, never in compat mode.
    Bytes zero = extension(mpls_object(stack));
    set16(zero, 2, 0);
    msg = icmp_error(11, 0, probe, zero);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.present);
    msg = icmp_error(11, 0, probe, zero, true);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.extensions.present && m.has_quote);

    // Compat mode also needs zero reserved bits and at least one object (a
    // checksummed header alone could be quoted payload); with the RFC 4884
    // length both are accepted.
    auto with_reserved = [&](std::uint8_t low_nibble, std::uint8_t reserved) {
        Bytes ext = extension(mpls_object(stack));
        ext[0] = static_cast<std::uint8_t>(ext[0] | low_nibble);
        ext[1] = reserved;
        set16(ext, 2, 0);
        std::uint16_t sum = trace::internet_checksum(ext.data(), ext.size());
        set16(ext, 2, sum == 0U ? 0xFFFFU : sum);
        return ext;
    };
    for (const auto& odd : {with_reserved(1, 0), with_reserved(0, 0x80)}) {
        msg = icmp_error(11, 0, probe, odd, true);
        CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.extensions.present && m.has_quote);
        msg = icmp_error(11, 0, probe, odd);
        CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.present);
    }
    const Bytes header_only = extension(Bytes{});
    msg = icmp_error(11, 0, probe, header_only, true);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && !m.extensions.present && m.has_quote);
    msg = icmp_error(11, 0, probe, header_only);
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.present && m.extensions.objects == 0U);

    // RFC 4884 length shorter than 128 bytes or past the end: no extensions,
    // quote still parsed.
    msg = icmp_error(11, 0, probe);
    msg[20 + 5] = 10;  // 40 bytes
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.has_quote && !m.extensions.present &&
          m.quote.transport_bytes == 20U);
    msg[20 + 5] = 200;  // beyond the message
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.has_quote && !m.extensions.present);

    // The MPLS entry count is capped.
    std::vector<std::uint32_t> deep(40, mpls_entry(100, 0, false, 1));
    msg = icmp_error(11, 0, probe, extension(mpls_object(deep)));
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.mpls.size() == trace::kMaxMplsEntries);
}

void rfc5837_interfaces() {
    const Bytes probe = probe_bytes(spec_for(trace::kProtoUdp, 0x0BAD));
    const std::vector<std::uint32_t> stack = {mpls_entry(24005, 0, false, 1), mpls_entry(16, 5, true, 254)};
    trace::IcmpMessage m;
    auto parse = [&](const Bytes& objects, bool compat = false) {
        const Bytes msg = icmp_error(11, 0, probe, extension(objects), compat);
        auto buf = exact_copy(msg, msg.size());
        CHECK(trace::parse_icmp_datagram(buf.get(), msg.size(), m));
        CHECK(m.has_quote && m.quote.ip.id == 0x0BADU && m.extensions.present);
    };

    // Incoming interface with every part (ifIndex, IPv4, name, MTU), as Linux sends it.
    const Bytes full = iio_object(0x0F, cat({u32(3), iio_addr4(kRouter), iio_name("eth1", 20), u32(1500)}));
    parse(full);
    CHECK(m.extensions.objects == 1U && m.extensions.mpls.empty() && m.extensions.interfaces.size() == 1U);
    {
        const trace::InterfaceInfo& i = m.extensions.interfaces[0];
        CHECK(i.role == trace::InterfaceRole::Incoming && i.has_ifindex && i.ifindex == 3U);
        CHECK(i.afi == trace::kAfiIpv4 && i.addr[0] == 192U && i.addr[1] == 0U && i.addr[2] == 2U && i.addr[3] == 6U);
        CHECK(i.has_name && i.name == "eth1" && i.has_mtu && i.mtu == 1500U);
    }

    // Together with MPLS, an outgoing interface (ifIndex + MTU) and an IPv6
    // sub-IP component; reserved C-Type bits are ignored.
    Bytes v6;
    put16(v6, trace::kAfiIpv6);
    put16(v6, 0);
    const Bytes doc6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};  // 2001:db8::1
    v6.insert(v6.end(), doc6.begin(), doc6.end());
    parse(cat({mpls_object(stack), full, iio_object(0x89, cat({u32(7), u32(9000)})),
               iio_object(0x44 | 0x30, v6)}));
    CHECK(m.extensions.objects == 4U && m.extensions.mpls.size() == 2U && m.extensions.interfaces.size() == 3U);
    {
        const trace::InterfaceInfo& out = m.extensions.interfaces[1];
        CHECK(out.role == trace::InterfaceRole::Outgoing && out.ifindex == 7U && out.mtu == 9000U);
        CHECK(out.afi == 0U && !out.has_name);
        const trace::InterfaceInfo& sub = m.extensions.interfaces[2];
        CHECK(sub.role == trace::InterfaceRole::SubIp && sub.afi == trace::kAfiIpv6 && !sub.has_ifindex);
        CHECK(sub.addr[0] == 0x20U && sub.addr[3] == 0xb8U && sub.addr[15] == 1U && !sub.has_mtu);
    }

    // Name sub-object lengths: 4 and 64 are the limits; the name ends at the
    // first NUL; bytes are kept raw (display code sanitizes them).
    parse(iio_object(0x02, iio_name("abc", 4)));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == "abc");
    const std::string longest(trace::kMaxInterfaceName, 'x');
    parse(iio_object(0x02, iio_name(longest, 64)));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == longest);
    parse(iio_object(0x02, iio_name(std::string("ge0\0junk", 8), 12)));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == "ge0");
    parse(iio_object(0x02, iio_name("\x1b[2J", 8)));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == "\x1b[2J");
    parse(iio_object(0x02, iio_name("", 4)));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].has_name &&
          m.extensions.interfaces[0].name.empty());

    // Malformed objects are skipped one by one; MPLS and later objects stay.
    Bytes long_name = iio_name(std::string(64, 'y'), 68);
    const std::vector<Bytes> bad = {
        iio_object(0x08, {}),                                        // ifIndex flag, no data
        iio_object(0x08, cat({u32(3), u32(4)})),                     // longer than its flags
        iio_object(0x09, u32(3)),                                    // MTU missing
        iio_object(0x04, Bytes{0, 3, 0, 0, 1, 2, 3, 4}),             // unknown AFI
        iio_object(0x04, Bytes{0, 2, 0, 0, 1, 2, 3, 4}),             // IPv6 cut short
        iio_object(0x02, iio_name("ab", 0)),                         // name length 0
        iio_object(0x02, Bytes{3, 'a', 'b'}),                        // name length below 4
        iio_object(0x02, Bytes{5, 'e', 't', 'h', '0'}),              // not a multiple of 4, fits exactly
        iio_object(0x02, Bytes{6, 'e', 't', 'h', '0', 0}),           // same, NUL padded
        iio_object(0x04, Bytes{0, 1, 0}),                            // address header cut short
        iio_object(0x04, Bytes{0, 1, 0, 0, 192, 0, 2}),              // IPv4 cut short
        iio_object(0x02, long_name),                                 // name length 68 > 64
        iio_object(0x02, Bytes{8, 'e', 't', 'h'}),                   // name past the object
        iio_object(0x00, {}),                                        // no flags at all
        iio_object(0xC0, u32(1)),                                    // no flags, stray data
    };
    for (const auto& object : bad) {
        parse(cat({mpls_object(stack), object, iio_object(0x89, cat({u32(7), u32(9000)}))}));
        CHECK(m.extensions.objects == 3U && m.extensions.mpls.size() == 2U);
        CHECK(m.extensions.interfaces.size() == 1U &&
              m.extensions.interfaces[0].role == trace::InterfaceRole::Outgoing);
    }

    // Reserved address bytes are ignored on receipt.
    parse(iio_object(0x04, Bytes{0, 1, 0xFF, 0xFF, 192, 0, 2, 6}));
    CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].afi == trace::kAfiIpv4 &&
          m.extensions.interfaces[0].addr[3] == 6U);

    // A malformed object does not use up its role for a later valid one.
    parse(cat({iio_object(0x08, {}), iio_object(0x08, u32(9))}));
    CHECK(m.extensions.objects == 2U && m.extensions.interfaces.size() == 1U &&
          m.extensions.interfaces[0].ifindex == 9U);

    // One object per role: a repeated role is ignored, so at most four remain.
    parse(cat({iio_object(0x08, u32(1)), iio_object(0x48, u32(2)), iio_object(0x88, u32(3)),
               iio_object(0xC8, u32(4)), iio_object(0x08, u32(5)), iio_object(0x88, u32(6))}));
    CHECK(m.extensions.objects == 6U && m.extensions.interfaces.size() == trace::kMaxInterfaceObjects);
    for (std::size_t i = 0; i < m.extensions.interfaces.size(); ++i)
        CHECK(m.extensions.interfaces[i].ifindex == i + 1U);

    // Pre-RFC 4884 placement at offset 128 works the same way.
    parse(full, true);
    CHECK(m.extensions.compat && m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == "eth1");
}

Bytes tcp_reply(std::uint8_t flags, std::uint32_t ack, std::uint8_t data_offset_words = 5) {
    Bytes tcp;
    put16(tcp, 33434);
    put16(tcp, 40000);
    put32(tcp, 0xDEADBEEFU);
    put32(tcp, ack);
    tcp.push_back(static_cast<std::uint8_t>(data_offset_words << 4U));
    tcp.push_back(flags);
    put16(tcp, 1024);
    put16(tcp, 0);
    put16(tcp, 0);
    while (tcp.size() < static_cast<std::size_t>(data_offset_words) * 4U) tcp.push_back(1);
    Bytes packet = ipv4_header(kTarget, kSource, trace::kProtoTcp, tcp.size());
    packet.insert(packet.end(), tcp.begin(), tcp.end());
    return packet;
}

void tcp_segments() {
    trace::TcpSegment s;
    Bytes rst = tcp_reply(trace::kTcpRst | trace::kTcpAck, 0x10000BAEU);
    CHECK(trace::parse_tcp_datagram(rst.data(), rst.size(), s));
    CHECK(s.ip.src == kTarget && s.sport == 33434U && s.dport == 40000U && s.ack == 0x10000BAEU &&
          s.flags == (trace::kTcpRst | trace::kTcpAck) && s.seq == 0xDEADBEEFU);
    Bytes synack = tcp_reply(trace::kTcpSyn | trace::kTcpAck, 7, 8);
    CHECK(trace::parse_tcp_datagram(synack.data(), synack.size(), s) && s.flags == 0x12U);
    Bytes bad = tcp_reply(trace::kTcpRst, 1, 4);
    CHECK(!trace::parse_tcp_datagram(bad.data(), bad.size(), s));
    bad = tcp_reply(trace::kTcpRst, 1, 8);
    bad.resize(bad.size() - 1);
    set16(bad, 2, static_cast<std::uint16_t>(bad.size()));
    CHECK(!trace::parse_tcp_datagram(bad.data(), bad.size(), s));
    trace::IcmpMessage m;
    CHECK(!trace::parse_icmp_datagram(rst.data(), rst.size(), m));
}

// Pseudo header of RFC 8200 section 8.1, summed independently of the code under test.
std::uint32_t pseudo6(std::uint8_t protocol, std::size_t length) {
    Bytes b(kSource6.bytes().begin(), kSource6.bytes().end());
    b.insert(b.end(), kTarget6.bytes().begin(), kTarget6.bytes().end());
    put32(b, static_cast<std::uint32_t>(length));
    put32(b, protocol);
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < b.size(); i += 2U) sum += get16(&b[i]);
    return sum;
}

void ipv6_probes() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        const Bytes p = probe_bytes(spec6_for(protocol, 0x0102));
        const std::size_t transport = protocol == trace::kProtoTcp ? 32U : 40U;
        const std::uint8_t next = protocol == trace::kProtoIcmp ? std::uint8_t{58} : protocol;
        CHECK(p.size() == 40U + transport);
        CHECK(p[0] == 0x60U && p[1] == 0x0AU && p[2] == 0xBCU && p[3] == 0xDEU);  // class 0, flow label
        CHECK(get16(&p[4]) == transport && p[6] == next && p[7] == 3U);
        CHECK(trace::internet_checksum(&p[40], transport, pseudo6(next, transport)) == 0U);
        trace::ByteReader r(p.data(), p.size());
        trace::Ipv6Header h;
        CHECK(trace::parse_ipv6_header(r, h) && r.position() == 40U);
        CHECK(h.src == kSource6 && h.dst == kTarget6 && h.flow_label == 0xABCDEU && h.traffic_class == 0U &&
              h.payload_length == transport && h.next_header == next && h.hop_limit == 3U);
    }
    const Bytes icmp = probe_bytes(spec6_for(trace::kProtoIcmp, 7));
    CHECK(icmp[40] == 128U && icmp[41] == 0U && get16(&icmp[44]) == 0x4242U && get16(&icmp[46]) == 7U);
    const Bytes tcp = probe_bytes(spec6_for(trace::kProtoTcp, 7));
    CHECK(get16(&tcp[40]) == 40000U && get16(&tcp[42]) == 33434U && tcp[53] == trace::kTcpSyn);
    CHECK(tcp[60] == 2U && tcp[61] == 4U && get16(&tcp[62]) == 1440U);

    // Every key: the checksum field is exactly the wanted value and valid.
    for (std::uint32_t key = 1; key < 0xFFFFU; ++key) {
        const auto k = static_cast<std::uint16_t>(key);
        const Bytes echo = probe_bytes(spec6_for(trace::kProtoIcmp, k));
        CHECK(get16(&echo[42]) == 0xBEEFU && get16(&echo[46]) == k && get16(&echo[50]) == k);
        CHECK(trace::internet_checksum(&echo[40], 40, pseudo6(58, 40)) == 0U);
        const Bytes udp = probe_bytes(spec6_for(trace::kProtoUdp, k));
        CHECK(get16(&udp[46]) == k && get16(&udp[44]) == 40U && get16(&udp[50]) == k);
        CHECK(trace::internet_checksum(&udp[40], 40, pseudo6(17, 40)) == 0U);
    }

    trace::ProbePacket out;
    auto bad = spec6_for(trace::kProtoUdp, 1);
    bad.flow_label = 0x100000U;
    CHECK(!trace::build_probe(bad, out));
    bad = spec6_for(trace::kProtoUdp, 0);
    CHECK(!trace::build_probe(bad, out));
    bad = spec6_for(trace::kProtoIcmp, 1);
    bad.ttl = 0;
    CHECK(!trace::build_probe(bad, out));
    // 58 is a wire number, not a probe protocol.
    bad = spec6_for(trace::kProtoIcmp6, 1);
    CHECK(!trace::build_probe(bad, out) && out.length == 0U);
}

void icmp6_messages() {
    using trace::IcmpClass;
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        const Bytes probe = probe_bytes(spec6_for(protocol, 0x0BAD));
        for (const std::size_t quoted : {std::size_t{48}, std::size_t{51}, std::size_t{52}, probe.size()}) {
            const Bytes msg = icmp6_error(trace::kIcmp6TimeExceeded, 0,
                                          Bytes(probe.begin(), probe.begin() + static_cast<std::ptrdiff_t>(quoted)));
            auto buf = exact_copy(msg, msg.size());
            trace::IcmpMessage m;
            CHECK(trace::parse_icmp6_message(buf.get(), msg.size(), kRouter6, m));
            CHECK(m.from == kRouter6 && m.meaning == IcmpClass::TimeExceeded && m.has_quote);
            CHECK(m.quote.dst == kTarget6 && m.quote.protocol == protocol && !m.extensions.present);
            CHECK(m.quote.transport_bytes == quoted - 40U);
            // The payload key needs 12 transport bytes; TCP has none.
            const bool keyed = protocol != trace::kProtoTcp && quoted >= 52U;
            CHECK(m.quote.second_key.has_value() == keyed && (!keyed || *m.quote.second_key == 0x0BADU));
            if (protocol == trace::kProtoUdp)
                CHECK(m.quote.sport == 40000U && m.quote.dport == 33434U && m.quote.udp_checksum == 0x0BADU);
            if (protocol == trace::kProtoTcp)
                CHECK(m.quote.sport == 40000U && m.quote.dport == 33434U && m.quote.tcp_seq == 0x10000BADU);
            if (protocol == trace::kProtoIcmp)
                CHECK(m.quote.icmp_type == 128U && m.quote.echo_id == 0x4242U && m.quote.echo_seq == 0x0BADU);
        }
        const Bytes short_msg = icmp6_error(3, 0, Bytes(probe.begin(), probe.begin() + 47));
        trace::IcmpMessage m;
        CHECK(trace::parse_icmp6_message(short_msg.data(), short_msg.size(), kRouter6, m) && !m.has_quote);
    }

    const Bytes probe = probe_bytes(spec6_for(trace::kProtoUdp, 5));
    trace::IcmpMessage m;
    // Only code 4 is a port unreachable; code 3 is "address unreachable".
    for (std::uint8_t code = 0; code < 8U; ++code) {
        const Bytes msg = icmp6_error(trace::kIcmp6DestUnreachable, code, probe);
        CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && m.has_quote);
        CHECK(m.meaning == IcmpClass::Unreachable && m.port_unreachable == (code == 4U) && m.next_hop_mtu == 0U);
        const Bytes four = icmp_error(trace::kIcmpDestUnreachable, code, probe_bytes(spec_for(trace::kProtoUdp, 5)));
        CHECK(trace::parse_icmp_datagram(four.data(), four.size(), m) && m.from == trace::Address::v4(kRouter));
        CHECK(m.meaning == IcmpClass::Unreachable && m.port_unreachable == (code == 3U));
        CHECK(m.quote.second_key && *m.quote.second_key == 5U && m.quote.dst == trace::Address::v4(kTarget));
    }
    // Reassembly timeouts and other types mean nothing to the trace, including
    // the IPv4 numbers of the errors.
    const std::uint8_t others[][2] = {{3, 1}, {4, 0}, {11, 0}, {0, 0}, {128, 0}, {129, 1}, {135, 0}};
    for (const auto& other : others) {
        const Bytes msg = icmp6_error(other[0], other[1], probe);
        CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && m.meaning == IcmpClass::Other);
    }
    // Packet Too Big: bytes 4-7 are a 32-bit MTU, never an RFC 4884 length; the
    // receiver ignores the code (RFC 4443).
    for (const std::uint8_t code : {std::uint8_t{0}, std::uint8_t{7}}) {
        Bytes big = icmp6_error(trace::kIcmp6PacketTooBig, code, probe);
        big[4] = 0x02; big[5] = 0x01; big[6] = 0x05; big[7] = 0x78;
        big.resize(big.size() + 24U, 0xA5U);  // not an extension either
        CHECK(trace::parse_icmp6_message(big.data(), big.size(), kRouter6, m));
        CHECK(m.meaning == IcmpClass::PacketTooBig && m.too_big && m.next_hop_mtu == 0x2010578U && !m.port_unreachable);
        CHECK(m.has_quote && m.quote.second_key && m.quote.dst == kTarget6 && m.from == kRouter6);
        for (std::size_t n = 0; n < big.size(); ++n) {
            const Bytes cut(big.begin(), big.begin() + static_cast<std::ptrdiff_t>(n));
            trace::IcmpMessage c;
            CHECK(trace::parse_icmp6_message(cut.data(), cut.size(), kRouter6, c) == (n >= 8U));
            CHECK(!c.has_quote || n >= 8U + 40U + 8U);
        }
    }
    Bytes echo = {129, 0, 0, 0, 0x42, 0x42, 0x0B, 0xAD};
    CHECK(trace::parse_icmp6_message(echo.data(), echo.size(), kTarget6, m));
    CHECK(m.meaning == IcmpClass::EchoReply && m.echo_id == 0x4242U && m.echo_seq == 0x0BADU && m.from == kTarget6);
    // The sender must be an IPv6 address.
    CHECK(!trace::parse_icmp6_message(echo.data(), echo.size(), trace::Address(), m));
    CHECK(!trace::parse_icmp6_message(echo.data(), echo.size(), trace::Address::v4(kTarget), m));

    // Quotes that are not our probe: IPv4 inside, ICMP over IPv6, an extension header.
    const Bytes four = icmp6_error(3, 0, probe_bytes(spec_for(trace::kProtoUdp, 5)));
    CHECK(trace::parse_icmp6_message(four.data(), four.size(), kRouter6, m) && !m.has_quote);
    for (const std::uint8_t next : {std::uint8_t{1}, std::uint8_t{0}, std::uint8_t{43}, std::uint8_t{44}}) {
        Bytes inner = probe;
        inner[6] = next;
        const Bytes msg = icmp6_error(3, 0, inner);
        CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && !m.has_quote);
    }
}

void icmp6_extensions() {
    const Bytes probe = probe_bytes(spec6_for(trace::kProtoUdp, 0x0BAD));
    const Bytes ext = extension(cat({mpls_object({mpls_entry(24005, 0, true, 1)}),
                                     iio_object(0x0A, cat({u32(3), iio_name("eth1", 20)}))}));
    trace::IcmpMessage m;
    for (const std::uint8_t type : {trace::kIcmp6DestUnreachable, trace::kIcmp6TimeExceeded}) {
        for (const bool compat : {false, true}) {
            const Bytes msg = icmp6_error(type, 0, probe, ext, compat);
            CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && m.has_quote);
            CHECK(m.extensions.present && m.extensions.compat == compat && m.extensions.mpls.size() == 1U &&
                  m.extensions.mpls[0].label == 24005U);
            CHECK(m.extensions.interfaces.size() == 1U && m.extensions.interfaces[0].name == "eth1");
            CHECK(m.quote.second_key && *m.quote.second_key == 0x0BADU);
        }
    }
    // A longer original datagram: the length counts 64-bit words, not 32-bit.
    Bytes padded = probe;
    padded.resize(136, 0);
    Bytes msg = icmp6_error(3, 0, padded, ext);
    CHECK(msg[4] == 17U);
    CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && m.extensions.present &&
          !m.extensions.compat);
    // The ICMP position of the length (byte 5) is reserved in ICMPv6.
    msg[5] = msg[4];
    msg[4] = 0;
    CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && !m.extensions.present && m.has_quote);
    // A length too short for an IPv6 header and 8 bytes is garbage, not a cut.
    msg[4] = 5;
    CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && m.has_quote);
    // A length beyond the message is ignored.
    msg[4] = 0xFF;
    CHECK(trace::parse_icmp6_message(msg.data(), msg.size(), kRouter6, m) && !m.extensions.present && m.has_quote);
}

void tcp6_segments() {
    const Bytes whole = tcp_reply(trace::kTcpSyn | trace::kTcpAck, 0x10000BAEU, 8);
    const Bytes segment(whole.begin() + 20, whole.end());
    trace::TcpSegment s;
    CHECK(trace::parse_tcp6_segment(segment.data(), segment.size(), kTarget6, s));
    CHECK(s.from == kTarget6 && s.sport == 33434U && s.dport == 40000U && s.ack == 0x10000BAEU && s.flags == 0x12U);
    CHECK(!trace::parse_tcp6_segment(segment.data(), segment.size(), trace::Address::v4(kTarget), s));
    CHECK(!trace::parse_tcp6_segment(segment.data(), segment.size() - 1U, kTarget6, s));
    CHECK(trace::parse_tcp_datagram(whole.data(), whole.size(), s) && s.from == trace::Address::v4(kTarget));
}

std::vector<Bytes> golden_packets6() {
    const Bytes udp = probe_bytes(spec6_for(trace::kProtoUdp, 0x0BAD));
    const Bytes tcp = probe_bytes(spec6_for(trace::kProtoTcp, 0x0BAD));
    const Bytes icmp = probe_bytes(spec6_for(trace::kProtoIcmp, 0x0BAD));
    const Bytes ext = extension(cat({mpls_object({mpls_entry(24005, 0, true, 1)}),
                                     iio_object(0x0F, cat({u32(3), iio_addr4(kRouter), iio_name("eth1", 20), u32(1500)}))}));
    const Bytes segment = tcp_reply(trace::kTcpSyn | trace::kTcpAck, 0x10000BAEU, 8);
    return {icmp6_error(3, 0, udp), icmp6_error(3, 0, Bytes(tcp.begin(), tcp.begin() + 48)), icmp6_error(1, 4, icmp),
            icmp6_error(3, 0, udp, ext), icmp6_error(1, 1, icmp, ext, true),
            Bytes(segment.begin() + 20, segment.end())};
}

std::vector<Bytes> golden_packets() {
    const Bytes udp = probe_bytes(spec_for(trace::kProtoUdp, 0x0BAD));
    const Bytes tcp = probe_bytes(spec_for(trace::kProtoTcp, 0x0BAD));
    const Bytes icmp = probe_bytes(spec_for(trace::kProtoIcmp, 0x0BAD));
    const std::vector<std::uint32_t> stack = {mpls_entry(24005, 0, true, 1)};
    return {
        icmp_error(11, 0, udp),
        icmp_error(11, 0, Bytes(tcp.begin(), tcp.begin() + 28)),
        icmp_error(3, 13, icmp),
        icmp_error(3, 4, udp, {}, false, 1400),
        icmp_error(11, 0, udp, extension(mpls_object(stack))),
        icmp_error(11, 0, udp, extension(mpls_object(stack)), true),
        icmp_error(11, 0, udp,
                   extension(cat({mpls_object(stack),
                                  iio_object(0x0F, cat({u32(3), iio_addr4(kRouter), iio_name("eth1", 20), u32(1500)})),
                                  iio_object(0x89, cat({u32(7), u32(9000)}))}))),
        tcp_reply(trace::kTcpSyn | trace::kTcpAck, 0x10000BAEU, 8),
    };
}

void parse_any(const std::uint8_t* data, std::size_t size) {
    trace::IcmpMessage m;
    if (trace::parse_icmp_datagram(data, size, m)) {
        CHECK(m.ip.header_length >= 20U && m.ip.header_length <= 60U);
        if (m.has_quote) CHECK(m.quote.transport_bytes >= 8U && m.quote.transport_bytes < size);
        CHECK(m.extensions.mpls.size() <= trace::kMaxMplsEntries);
        CHECK(m.extensions.interfaces.size() <= trace::kMaxInterfaceObjects);
        for (const auto& i : m.extensions.interfaces)
            CHECK(i.name.size() <= trace::kMaxInterfaceName && (i.afi == 0U || i.afi == trace::kAfiIpv4 ||
                                                               i.afi == trace::kAfiIpv6));
    }
    trace::TcpSegment s;
    if (trace::parse_tcp_datagram(data, size, s)) CHECK(s.ip.protocol == trace::kProtoTcp);
    if (trace::parse_icmp6_message(data, size, kRouter6, m)) {
        CHECK(size >= 8U && m.from == kRouter6);
        if (m.has_quote) {
            CHECK(m.quote.transport_bytes >= 8U && m.quote.transport_bytes + 48U <= size && m.quote.dst.is_v6());
            if (m.quote.second_key) CHECK(m.quote.transport_bytes >= 12U && m.quote.protocol != trace::kProtoTcp);
        }
        CHECK(m.extensions.mpls.size() <= trace::kMaxMplsEntries);
        CHECK(m.extensions.interfaces.size() <= trace::kMaxInterfaceObjects);
    }
    if (trace::parse_tcp6_segment(data, size, kTarget6, s)) CHECK(size >= 20U);
}

void every_truncation() {
    std::vector<Bytes> packets = golden_packets();
    for (const auto& packet : golden_packets6()) packets.push_back(packet);
    for (const auto& packet : packets) {
        for (std::size_t length = 0; length <= packet.size(); ++length) {
            auto buf = exact_copy(packet, length);
            parse_any(length == 0U ? nullptr : buf.get(), length);
        }
    }
}

void mutation_fuzz() {
    std::mt19937 rng(0xD4C3B2A1U);
    auto packets = golden_packets();
    for (const auto& packet : golden_packets6()) packets.push_back(packet);
    for (int iteration = 0; iteration < 1000000; ++iteration) {
        Bytes p = packets[static_cast<std::size_t>(rng()) % packets.size()];
        const auto mutations = static_cast<unsigned>(1U + rng() % 6U);
        for (unsigned i = 0; i < mutations; ++i) {
            switch (rng() % 5U) {
                case 0: if (!p.empty()) p[rng() % p.size()] = static_cast<std::uint8_t>(rng()); break;
                case 1: if (!p.empty()) p[rng() % p.size()] ^= static_cast<std::uint8_t>(1U << (rng() % 8U)); break;
                case 2: p.resize(rng() % (p.size() + 1U)); break;
                case 3: p.resize(p.size() + rng() % 64U, static_cast<std::uint8_t>(rng())); break;
                default:  // header fields that steer parsing
                    if (p.size() > 26U) {
                        const std::size_t hot[] = {0, 2, 3, 4, 6, 8, 9, 14, 20, 25, 28, 29, 48, 49};
                        const std::size_t at = hot[rng() % (sizeof(hot) / sizeof(hot[0]))];
                        if (at < p.size()) p[at] = static_cast<std::uint8_t>(rng());
                    }
            }
        }
        auto buf = exact_copy(p, p.size());
        parse_any(p.empty() ? nullptr : buf.get(), p.size());
    }
}

}  // namespace

// What any accepted interface object must satisfy, whatever the input was.
void check_interface(const trace::InterfaceInfo& i) {
    CHECK(i.has_ifindex || i.afi != 0U || i.has_name || i.has_mtu);
    CHECK(i.afi == 0U || i.afi == trace::kAfiIpv4 || i.afi == trace::kAfiIpv6);
    CHECK(i.name.size() <= trace::kMaxInterfaceName && i.name.find('\0') == std::string::npos);
    CHECK(i.has_name || i.name.empty());
}

Bytes mutate(Bytes b, std::mt19937& rng, std::size_t keep) {
    const auto mutations = static_cast<unsigned>(1U + rng() % 4U);
    for (unsigned i = 0; i < mutations; ++i) {
        if (b.size() <= keep) b.resize(keep + 1U, 0);
        switch (rng() % 4U) {
            case 0:
            case 1: b[keep + rng() % (b.size() - keep)] = static_cast<std::uint8_t>(rng()); break;
            case 2: b.resize(keep + rng() % (b.size() - keep + 1U)); break;
            default: b.resize(b.size() + rng() % 40U, static_cast<std::uint8_t>(rng()));
        }
    }
    return b;
}

// Mutations inside the extension structure. The checksum is zeroed (allowed
// with the RFC 4884 length) or made valid again (strict mode demands one), so
// the object walk and the RFC 5837 parser see the damaged bytes instead of a
// checksum failure.
void extension_fuzz() {
    std::mt19937 rng(0x5837A1B2U);
    const Bytes seed = cat({mpls_object({mpls_entry(24005, 0, true, 1)}),
                            iio_object(0x0F, cat({u32(3), iio_addr4(kRouter), iio_name("eth1", 20), u32(1500)})),
                            iio_object(0x89, cat({u32(7), u32(9000)})),
                            iio_object(0x46, cat({Bytes{0, 2, 0, 0}, Bytes(16, 0xAB), iio_name("lo", 4)}))});
    std::size_t accepted[2] = {0, 0};
    for (int iteration = 0; iteration < 300000; ++iteration) {
        const bool strict = iteration % 2 == 1;
        Bytes ext = mutate(extension(seed), rng, 4U);
        set16(ext, 2, 0);
        if (strict) {
            const std::uint16_t sum = trace::internet_checksum(ext.data(), ext.size());
            set16(ext, 2, sum == 0U ? 0xFFFFU : sum);
        }
        auto buf = exact_copy(ext, ext.size());
        trace::IcmpExtensions out;
        out.objects = 777U;
        if (!trace::parse_icmp_extensions(trace::ByteReader(buf.get(), ext.size()), strict, out)) {
            CHECK(!out.present && out.objects == 777U && out.interfaces.empty());
            continue;
        }
        CHECK(out.present && out.interfaces.size() <= trace::kMaxInterfaceObjects);
        for (std::size_t i = 0; i < out.interfaces.size(); ++i) {
            check_interface(out.interfaces[i]);
            for (std::size_t j = 0; j < i; ++j) CHECK(out.interfaces[j].role != out.interfaces[i].role);
        }
        if (!out.interfaces.empty()) ++accepted[strict ? 1 : 0];
    }
    // Both modes must really get past the checksum to the interface parser.
    CHECK(accepted[0] > 10000U && accepted[1] > 10000U);

    // The object parser alone, on the payload of one object.
    const Bytes full = cat({u32(3), iio_addr4(kRouter), iio_name("eth1", 20), u32(1500)});
    std::size_t parsed = 0;
    for (int iteration = 0; iteration < 300000; ++iteration) {
        const Bytes payload = mutate(full, rng, 0U);
        const auto c_type = static_cast<std::uint8_t>(rng() % 2U == 0U ? 0x0FU : rng());
        auto buf = exact_copy(payload, payload.size());
        trace::InterfaceInfo info;
        info.name = "untouched";
        info.mtu = 777U;
        if (trace::parse_interface_info(c_type, trace::ByteReader(buf.get(), payload.size()), info)) {
            check_interface(info);
            ++parsed;
        } else {
            CHECK(info.name == "untouched" && info.mtu == 777U && !info.has_mtu);
        }
    }
    CHECK(parsed > 10000U);
}

int main() {
    reader_bounds();
    checksum_basics();
    probe_headers();
    address_values();
    checksum_compensation_all_keys();
    time_exceeded_quotes();
    unreachable_and_echo();
    quote_rejections();
    outer_header_rules();
    rfc4884_extensions();
    rfc5837_interfaces();
    tcp_segments();
    ipv6_probes();
    icmp6_messages();
    icmp6_extensions();
    tcp6_segments();
    every_truncation();
    mutation_fuzz();
    extension_fuzz();
    std::puts("trace_packet_tests: ok");
    return 0;
}
