// Wire-layer tests for the traceroute engine: probe construction, reply
// parsing, RFC 4884 / RFC 4950 extensions, every truncation length and a
// seeded mutation fuzz loop. Buffers handed to parsers are heap allocations of
// exactly the claimed length so sanitizers catch any read past the end.
#include "../include/trace_packet.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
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

trace::ProbeSpec spec_for(std::uint8_t protocol, std::uint16_t key) {
    trace::ProbeSpec spec;
    spec.protocol = protocol;
    spec.src = kSource;
    spec.dst = kTarget;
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

    // Unknown classes are counted, MPLS still decoded; RFC 5837-like object.
    Bytes objects = mpls_object(stack);
    const Bytes unknown = {0, 8, 2, 0x0A, 0, 0, 0, 7};
    objects.insert(objects.end(), unknown.begin(), unknown.end());
    msg = icmp_error(3, 1, probe, extension(objects));
    CHECK(trace::parse_icmp_datagram(msg.data(), msg.size(), m) && m.extensions.objects == 2U &&
          m.extensions.mpls.size() == 2U);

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
        tcp_reply(trace::kTcpSyn | trace::kTcpAck, 0x10000BAEU, 8),
    };
}

void parse_any(const std::uint8_t* data, std::size_t size) {
    trace::IcmpMessage m;
    if (trace::parse_icmp_datagram(data, size, m)) {
        CHECK(m.ip.header_length >= 20U && m.ip.header_length <= 60U);
        if (m.has_quote) CHECK(m.quote.transport_bytes >= 8U && m.quote.transport_bytes < size);
        CHECK(m.extensions.mpls.size() <= trace::kMaxMplsEntries);
    }
    trace::TcpSegment s;
    if (trace::parse_tcp_datagram(data, size, s)) CHECK(s.ip.protocol == trace::kProtoTcp);
}

void every_truncation() {
    for (const auto& packet : golden_packets()) {
        for (std::size_t length = 0; length <= packet.size(); ++length) {
            auto buf = exact_copy(packet, length);
            parse_any(length == 0U ? nullptr : buf.get(), length);
        }
    }
}

void mutation_fuzz() {
    std::mt19937 rng(0xD4C3B2A1U);
    const auto packets = golden_packets();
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
                        const std::size_t hot[] = {0, 2, 3, 6, 9, 20, 25, 28, 29, 48, 49};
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

int main() {
    reader_bounds();
    checksum_basics();
    probe_headers();
    checksum_compensation_all_keys();
    time_exceeded_quotes();
    unreachable_and_echo();
    quote_rejections();
    outer_header_rules();
    rfc4884_extensions();
    tcp_segments();
    every_truncation();
    mutation_fuzz();
    std::puts("trace_packet_tests: ok");
    return 0;
}
