#include "../include/trace_packet.hpp"

#include <algorithm>
#include <utility>

namespace trace {

bool ByteReader::u8(std::uint8_t& out) {
    if (remaining() < 1U) return false;
    out = data_[pos_];
    pos_ += 1U;
    return true;
}

bool ByteReader::be16(std::uint16_t& out) {
    if (remaining() < 2U) return false;
    out = static_cast<std::uint16_t>((static_cast<unsigned>(data_[pos_]) << 8U) |
                                     static_cast<unsigned>(data_[pos_ + 1U]));
    pos_ += 2U;
    return true;
}

bool ByteReader::be32(std::uint32_t& out) {
    if (remaining() < 4U) return false;
    out = (static_cast<std::uint32_t>(data_[pos_]) << 24U) |
          (static_cast<std::uint32_t>(data_[pos_ + 1U]) << 16U) |
          (static_cast<std::uint32_t>(data_[pos_ + 2U]) << 8U) |
          static_cast<std::uint32_t>(data_[pos_ + 3U]);
    pos_ += 4U;
    return true;
}

bool ByteReader::skip(std::size_t count) {
    if (remaining() < count) return false;
    pos_ += count;
    return true;
}

bool ByteReader::seek(std::size_t offset) {
    if (offset > size_) return false;
    pos_ = offset;
    return true;
}

bool ByteReader::sub(std::size_t count, ByteReader& out) {
    if (remaining() < count) return false;
    out = count == 0U ? ByteReader() : ByteReader(data_ + pos_, count);
    pos_ += count;
    return true;
}

bool ByteReader::peek_at(std::size_t offset, std::uint8_t& out) const {
    if (offset >= size_) return false;
    out = data_[offset];
    return true;
}

bool ByteWriter::reserve(std::size_t count) {
    if (!ok_ || cap_ - len_ < count) {
        ok_ = false;
        return false;
    }
    return true;
}

bool ByteWriter::u8(std::uint8_t value) {
    if (!reserve(1U)) return false;
    buf_[len_++] = value;
    return true;
}

bool ByteWriter::be16(std::uint16_t value) {
    if (!reserve(2U)) return false;
    buf_[len_++] = static_cast<std::uint8_t>(value >> 8U);
    buf_[len_++] = static_cast<std::uint8_t>(value & 0xFFU);
    return true;
}

bool ByteWriter::be32(std::uint32_t value) {
    if (!reserve(4U)) return false;
    for (unsigned shift = 24U;; shift -= 8U) {
        buf_[len_++] = static_cast<std::uint8_t>((value >> shift) & 0xFFU);
        if (shift == 0U) break;
    }
    return true;
}

bool ByteWriter::fill(std::uint8_t value, std::size_t count) {
    if (!reserve(count)) return false;
    for (std::size_t i = 0; i < count; ++i) buf_[len_++] = value;
    return true;
}

bool ByteWriter::be16_at(std::size_t offset, std::uint16_t value) {
    if (!ok_ || offset > len_ || len_ - offset < 2U) {
        ok_ = false;
        return false;
    }
    buf_[offset] = static_cast<std::uint8_t>(value >> 8U);
    buf_[offset + 1U] = static_cast<std::uint8_t>(value & 0xFFU);
    return true;
}

std::uint32_t ones_sum(const std::uint8_t* data, std::size_t length, std::uint32_t seed) {
    // Fold the seed and fold as we go, so neither a large seed nor long input
    // can overflow 32 bits and lose an end-around carry.
    std::uint32_t sum = (seed & 0xFFFFU) + (seed >> 16U);
    std::size_t i = 0;
    for (; i + 1U < length; i += 2U) {
        sum += (static_cast<std::uint32_t>(data[i]) << 8U) | static_cast<std::uint32_t>(data[i + 1U]);
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    if (i < length) {
        sum += static_cast<std::uint32_t>(data[i]) << 8U;
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return sum;
}

std::uint16_t fold_sum(std::uint32_t sum) {
    while ((sum >> 16U) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16U);
    return static_cast<std::uint16_t>(sum);
}

std::uint16_t internet_checksum(const std::uint8_t* data, std::size_t length, std::uint32_t seed) {
    return static_cast<std::uint16_t>(0xFFFFU ^ fold_sum(ones_sum(data, length, seed)));
}

bool parse_ipv4_header(ByteReader& reader, Ipv4Header& out) {
    Ipv4Header h;
    std::uint8_t version_ihl = 0;
    std::uint16_t checksum = 0;
    if (!reader.u8(version_ihl)) return false;
    const unsigned version = static_cast<unsigned>(version_ihl) >> 4U;
    const unsigned ihl = static_cast<unsigned>(version_ihl) & 0x0FU;
    if (version != 4U || ihl < 5U) return false;
    h.header_length = static_cast<std::uint8_t>(ihl * 4U);
    if (!reader.u8(h.tos) || !reader.be16(h.total_length) || !reader.be16(h.id) ||
        !reader.be16(h.flags_fragment) || !reader.u8(h.ttl) || !reader.u8(h.protocol) ||
        !reader.be16(checksum) || !reader.be32(h.src) || !reader.be32(h.dst))
        return false;
    if (!reader.skip(static_cast<std::size_t>(h.header_length) - 20U)) return false;
    out = h;
    return true;
}

namespace {

constexpr std::uint16_t kFragmentOffsetMask = 0x1FFFU;
constexpr std::uint16_t kMoreFragments = 0x2000U;
constexpr std::size_t kIpHeaderLength = 20;
constexpr std::size_t kIcmpHeaderLength = 8;
constexpr std::size_t kRfc4884MinimumOriginal = 128;
// IPv4 header + 8 transport bytes (RFC 792): a smaller RFC 4884 length cannot
// describe our quote, so it is treated as garbage in the unused byte.
constexpr std::size_t kMinimumQuote = 28;
// RFC 5837 Interface Information Object class.
constexpr std::uint8_t kClassInterfaceInfo = 2;

std::uint32_t pseudo_header_sum(std::uint32_t src, std::uint32_t dst, std::uint8_t protocol,
                                std::size_t length) {
    std::uint32_t sum = 0;
    sum += src >> 16U;
    sum += src & 0xFFFFU;
    sum += dst >> 16U;
    sum += dst & 0xFFFFU;
    sum += protocol;
    sum += static_cast<std::uint32_t>(length & 0xFFFFU);
    return sum;
}

// Writes the payload word at `word_offset` so that the region, whose checksum
// field already holds the desired value, sums to 0xFFFF. Verifies the result.
bool compensate(std::uint8_t* region, std::size_t length, std::size_t word_offset,
                std::uint32_t seed) {
    if (word_offset + 2U > length || (word_offset % 2U) != 0U) return false;
    region[word_offset] = 0;
    region[word_offset + 1U] = 0;
    const std::uint16_t partial = fold_sum(ones_sum(region, length, seed));
    const auto word = static_cast<std::uint16_t>(0xFFFFU ^ partial);
    region[word_offset] = static_cast<std::uint8_t>(word >> 8U);
    region[word_offset + 1U] = static_cast<std::uint8_t>(word & 0xFFU);
    return internet_checksum(region, length, seed) == 0U;
}

void write_payload_pattern(ByteWriter& writer, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i)
        writer.u8(static_cast<std::uint8_t>(0x40U + (i & 0x3FU)));
}

bool parse_quote(ByteReader reader, QuotedProbe& out) {
    QuotedProbe q;
    if (!parse_ipv4_header(reader, q.ip)) return false;
    // A non-first fragment carries no transport header.
    if ((q.ip.flags_fragment & kFragmentOffsetMask) != 0U) return false;
    if (reader.remaining() < 8U) return false;
    q.transport_bytes = reader.remaining();
    switch (q.ip.protocol) {
        case kProtoUdp:
            if (!reader.be16(q.sport) || !reader.be16(q.dport) || !reader.be16(q.udp_length) ||
                !reader.be16(q.udp_checksum))
                return false;
            break;
        case kProtoTcp:
            if (!reader.be16(q.sport) || !reader.be16(q.dport) || !reader.be32(q.tcp_seq)) return false;
            break;
        case kProtoIcmp:
            if (!reader.u8(q.icmp_type) || !reader.u8(q.icmp_code) || !reader.be16(q.icmp_checksum) ||
                !reader.be16(q.echo_id) || !reader.be16(q.echo_seq))
                return false;
            break;
        default:
            return false;
    }
    out = q;
    return true;
}

// The datagram as delivered, trimmed to the IPv4 total length when that is
// shorter (never extended by it).
bool datagram_payload(const std::uint8_t* data, std::size_t size, std::uint8_t protocol,
                      Ipv4Header& ip, ByteReader& payload) {
    ByteReader reader(data, size);
    if (!parse_ipv4_header(reader, ip)) return false;
    if (ip.protocol != protocol) return false;
    // Raw sockets see reassembled datagrams; a fragment here is not ours to parse.
    if ((ip.flags_fragment & (kFragmentOffsetMask | kMoreFragments)) != 0U) return false;
    if (ip.total_length < ip.header_length) return false;
    std::size_t end = reader.size();
    if (ip.total_length < end) end = ip.total_length;
    if (end < reader.position()) return false;
    return reader.sub(end - reader.position(), payload);
}

}  // namespace

bool build_probe(const ProbeSpec& spec, ProbePacket& out) {
    if (!spec.src.is_v4() || !spec.dst.is_v4()) return false;
    if (spec.ttl == 0U) return false;
    const std::uint32_t src = spec.src.v4_host();
    const std::uint32_t dst = spec.dst.v4_host();
    std::size_t total = 0;
    switch (spec.protocol) {
        case kProtoIcmp:
            if (spec.icmp_checksum == 0U || spec.icmp_checksum == 0xFFFFU) return false;
            total = kIcmpProbeLength;
            break;
        case kProtoUdp:
            if (spec.udp_checksum == 0U || spec.udp_checksum == 0xFFFFU) return false;
            total = kUdpProbeLength;
            break;
        case kProtoTcp:
            total = kTcpProbeLength;
            break;
        default:
            return false;
    }

    ProbePacket packet;
    std::uint8_t* bytes = packet.bytes.data();
    ByteWriter w(bytes, packet.bytes.size());
    w.u8(0x45U);
    w.u8(0U);
    w.be16(static_cast<std::uint16_t>(total));
    w.be16(spec.ip_id);
    w.be16(spec.dont_fragment ? 0x4000U : 0U);
    w.u8(spec.ttl);
    w.u8(spec.protocol);
    w.be16(0U);
    w.be32(src);
    w.be32(dst);
    if (!w.ok()) return false;
    w.be16_at(10U, internet_checksum(bytes, kIpHeaderLength));

    const std::size_t transport_length = total - kIpHeaderLength;
    std::uint8_t* transport = bytes + kIpHeaderLength;
    switch (spec.protocol) {
        case kProtoIcmp: {
            w.u8(kIcmpEchoRequest);
            w.u8(0U);
            w.be16(spec.icmp_checksum);
            w.be16(spec.echo_id);
            w.be16(spec.echo_seq);
            write_payload_pattern(w, transport_length - kIcmpHeaderLength);
            if (!w.ok() || w.size() != total) return false;
            if (!compensate(transport, transport_length, kIcmpHeaderLength, 0U)) return false;
            break;
        }
        case kProtoUdp: {
            w.be16(spec.sport);
            w.be16(spec.dport);
            w.be16(static_cast<std::uint16_t>(transport_length));
            w.be16(spec.udp_checksum);
            write_payload_pattern(w, transport_length - 8U);
            if (!w.ok() || w.size() != total) return false;
            const std::uint32_t seed = pseudo_header_sum(src, dst, kProtoUdp, transport_length);
            if (!compensate(transport, transport_length, 8U, seed)) return false;
            break;
        }
        case kProtoTcp: {
            w.be16(spec.sport);
            w.be16(spec.dport);
            w.be32(spec.tcp_seq);
            w.be32(0U);
            w.u8(static_cast<std::uint8_t>(8U << 4U));  // data offset: 8 words (12 option bytes)
            w.u8(kTcpSyn);
            w.be16(64240U);
            w.be16(0U);  // checksum
            w.be16(0U);  // urgent pointer
            // MSS 1460, NOP, NOP, SACK permitted, NOP, window scale 7.
            static constexpr std::array<std::uint8_t, 12> options{
                {2U, 4U, 0x05U, 0xB4U, 1U, 1U, 4U, 2U, 1U, 3U, 3U, 7U}};
            for (const std::uint8_t option : options) w.u8(option);
            if (!w.ok() || w.size() != total) return false;
            const std::uint32_t seed = pseudo_header_sum(src, dst, kProtoTcp, transport_length);
            w.be16_at(kIpHeaderLength + 16U, internet_checksum(transport, transport_length, seed));
            if (!w.ok()) return false;
            break;
        }
        default:
            return false;
    }
    packet.length = total;
    out = packet;
    return true;
}

bool parse_interface_info(std::uint8_t c_type, ByteReader payload, InterfaceInfo& out) {
    // C-Type (RFC 5837 section 4.1): role in bits 0-1 (most significant),
    // two reserved bits (ignored on receipt), then the ifIndex, IP address,
    // name and MTU flags. Sub-objects follow in that order.
    constexpr std::uint8_t kFlagIfIndex = 0x08U;
    constexpr std::uint8_t kFlagAddress = 0x04U;
    constexpr std::uint8_t kFlagName = 0x02U;
    constexpr std::uint8_t kFlagMtu = 0x01U;
    InterfaceInfo info;
    info.role = static_cast<InterfaceRole>((static_cast<unsigned>(c_type) >> 6U) & 0x3U);
    if ((c_type & 0x0FU) == 0U) return false;  // nothing to report

    if ((c_type & kFlagIfIndex) != 0U) {
        if (!payload.be32(info.ifindex)) return false;
        info.has_ifindex = true;
    }
    if ((c_type & kFlagAddress) != 0U) {
        std::uint16_t afi = 0;
        std::uint16_t reserved = 0;
        if (!payload.be16(afi) || !payload.be16(reserved)) return false;
        std::size_t length = 0;
        if (afi == kAfiIpv4) {
            length = 4U;
        } else if (afi == kAfiIpv6) {
            length = 16U;
        } else {
            return false;  // unknown family: the sub-object length is unknown
        }
        for (std::size_t i = 0; i < length; ++i)
            if (!payload.u8(info.addr[i])) return false;
        info.afi = afi;
    }
    if ((c_type & kFlagName) != 0U) {
        // The length octet counts itself; a multiple of 4, at most 64.
        std::uint8_t length = 0;
        if (!payload.u8(length)) return false;
        if (length < 4U || length > kMaxInterfaceName + 1U || (length % 4U) != 0U) return false;
        ByteReader name;
        if (!payload.sub(static_cast<std::size_t>(length) - 1U, name)) return false;
        std::uint8_t byte = 0;
        while (name.u8(byte) && byte != 0U) info.name.push_back(static_cast<char>(byte));
        info.has_name = true;
    }
    if ((c_type & kFlagMtu) != 0U) {
        if (!payload.be32(info.mtu)) return false;
        info.has_mtu = true;
    }
    if (payload.remaining() != 0U) return false;  // object longer than its flags say
    out = std::move(info);
    return true;
}

bool parse_icmp_extensions(ByteReader reader, bool strict, IcmpExtensions& out) {
    IcmpExtensions ext;
    const std::size_t total = reader.size();
    if (total < 4U || reader.position() != 0U) return false;

    // Checksum over the whole structure, read through a copy of the cursor.
    std::uint32_t sum = 0;
    {
        ByteReader copy = reader;
        std::uint8_t byte = 0;
        std::size_t index = 0;
        while (copy.u8(byte)) {
            sum += (index % 2U) == 0U ? static_cast<std::uint32_t>(byte) << 8U
                                      : static_cast<std::uint32_t>(byte);
            sum = (sum & 0xFFFFU) + (sum >> 16U);
            ++index;
        }
    }

    std::uint8_t version_byte = 0;
    std::uint8_t reserved = 0;
    std::uint16_t checksum = 0;
    if (!reader.u8(version_byte) || !reader.u8(reserved) || !reader.be16(checksum)) return false;
    if ((static_cast<unsigned>(version_byte) >> 4U) != 2U) return false;
    // Without the RFC 4884 length the structure is guessed at offset 128, so
    // quoted payload bytes must not pass for it: demand a checksum and zero
    // reserved bits there.
    if (strict && ((version_byte & 0x0FU) != 0U || reserved != 0U)) return false;
    if (checksum == 0U) {
        if (strict) return false;
    } else if (fold_sum(sum) != 0xFFFFU) {
        return false;
    }

    while (reader.remaining() > 0U) {
        std::uint16_t length = 0;
        std::uint8_t class_num = 0;
        std::uint8_t c_type = 0;
        if (!reader.be16(length) || !reader.u8(class_num) || !reader.u8(c_type)) return false;
        if (length < 4U) return false;
        ByteReader object;
        if (!reader.sub(static_cast<std::size_t>(length) - 4U, object)) return false;
        ++ext.objects;
        if (class_num == 1U && c_type == 1U) {
            if ((object.remaining() % 4U) != 0U) return false;
            std::uint32_t entry = 0;
            while (ext.mpls.size() < kMaxMplsEntries && object.be32(entry)) {
                MplsEntry mpls;
                mpls.label = entry >> 12U;
                mpls.tc = static_cast<std::uint8_t>((entry >> 9U) & 0x7U);
                mpls.bottom = ((entry >> 8U) & 0x1U) != 0U;
                mpls.ttl = static_cast<std::uint8_t>(entry & 0xFFU);
                ext.mpls.push_back(mpls);
            }
        } else if (class_num == kClassInterfaceInfo) {
            // A damaged or repeated-role object is skipped on its own: its
            // length is known from the object header, so the walk stays aligned.
            InterfaceInfo info;
            if (parse_interface_info(c_type, object, info) &&
                std::none_of(ext.interfaces.begin(), ext.interfaces.end(),
                             [&](const InterfaceInfo& seen) { return seen.role == info.role; }))
                ext.interfaces.push_back(std::move(info));
        }
    }
    if (strict && ext.objects == 0) return false;
    ext.present = true;
    out = std::move(ext);
    return true;
}

bool parse_icmp_datagram(const std::uint8_t* data, std::size_t size, IcmpMessage& out) {
    IcmpMessage msg;
    ByteReader icmp;
    if (!datagram_payload(data, size, kProtoIcmp, msg.ip, icmp)) return false;

    std::uint16_t checksum = 0;
    std::uint8_t byte4 = 0;
    std::uint8_t byte5 = 0;
    std::uint16_t word67 = 0;
    if (!icmp.u8(msg.type) || !icmp.u8(msg.code) || !icmp.be16(checksum) || !icmp.u8(byte4) ||
        !icmp.u8(byte5) || !icmp.be16(word67))
        return false;

    if (msg.type == kIcmpEchoReply) {
        msg.echo_id = static_cast<std::uint16_t>((static_cast<unsigned>(byte4) << 8U) | byte5);
        msg.echo_seq = word67;
    } else if (msg.type == kIcmpDestUnreachable || msg.type == kIcmpTimeExceeded) {
        if (msg.type == kIcmpDestUnreachable && msg.code == 4U) msg.next_hop_mtu = word67;
        const std::size_t rest = icmp.remaining();
        std::size_t quote_length = rest;
        const std::size_t original = static_cast<std::size_t>(byte5) * 4U;  // RFC 4884 length
        ByteReader body;
        icmp.sub(rest, body);
        if (original >= kMinimumQuote) {
            if (original <= rest) {
                quote_length = original;
                if (original >= kRfc4884MinimumOriginal && original < rest) {
                    ByteReader ext_reader;
                    ByteReader cursor = body;
                    if (cursor.skip(original) && cursor.sub(rest - original, ext_reader)) {
                        IcmpExtensions ext;
                        if (parse_icmp_extensions(ext_reader, false, ext)) msg.extensions = std::move(ext);
                    }
                }
            }
            // A length beyond the message is inconsistent: treat it as absent.
        } else if (rest > kRfc4884MinimumOriginal + 4U) {
            // Routers predating RFC 4884 place MPLS extensions at offset 128
            // without setting the length; accept only a checksummed structure.
            ByteReader ext_reader;
            ByteReader cursor = body;
            if (cursor.skip(kRfc4884MinimumOriginal) &&
                cursor.sub(rest - kRfc4884MinimumOriginal, ext_reader)) {
                IcmpExtensions ext;
                if (parse_icmp_extensions(ext_reader, true, ext)) {
                    ext.compat = true;
                    msg.extensions = std::move(ext);
                    quote_length = kRfc4884MinimumOriginal;
                }
            }
        }
        ByteReader quote_reader;
        ByteReader cursor = body;
        if (cursor.sub(quote_length, quote_reader)) msg.has_quote = parse_quote(quote_reader, msg.quote);
    }
    out = std::move(msg);
    return true;
}

bool parse_tcp_datagram(const std::uint8_t* data, std::size_t size, TcpSegment& out) {
    TcpSegment seg;
    ByteReader tcp;
    if (!datagram_payload(data, size, kProtoTcp, seg.ip, tcp)) return false;
    std::uint8_t offset_byte = 0;
    std::uint16_t checksum = 0;
    std::uint16_t urgent = 0;
    if (!tcp.be16(seg.sport) || !tcp.be16(seg.dport) || !tcp.be32(seg.seq) || !tcp.be32(seg.ack) ||
        !tcp.u8(offset_byte) || !tcp.u8(seg.flags) || !tcp.be16(seg.window) || !tcp.be16(checksum) ||
        !tcp.be16(urgent))
        return false;
    const std::size_t header_length = (static_cast<std::size_t>(offset_byte) >> 4U) * 4U;
    if (header_length < 20U || !tcp.skip(header_length - 20U)) return false;
    out = seg;
    return true;
}

}  // namespace trace
