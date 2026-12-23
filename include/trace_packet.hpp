#pragma once

// Wire layer of the traceroute engine: bounds-checked big-endian reading and
// writing, Internet checksums, IPv4 probe construction for an IP_HDRINCL raw
// socket and parsing of ICMP / TCP replies including RFC 4884 extensions,
// RFC 4950 MPLS label stacks and RFC 5837 interface information. No sockets,
// clocks or global state live here.

#include "trace_address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace trace {

// Read-only cursor over received bytes. Every accessor checks the remaining
// length first and returns false, leaving the output untouched, when it is
// too short. Multi-byte fields are decoded big-endian.
class ByteReader {
public:
    ByteReader() = default;
    ByteReader(const std::uint8_t* data, std::size_t size)
        : data_(data), size_(data != nullptr ? size : 0U) {}

    std::size_t size() const { return size_; }
    std::size_t position() const { return pos_; }
    std::size_t remaining() const { return size_ - pos_; }

    bool u8(std::uint8_t& out);
    bool be16(std::uint16_t& out);
    bool be32(std::uint32_t& out);
    bool skip(std::size_t count);
    // Moves the cursor to an absolute offset in [0, size()].
    bool seek(std::size_t offset);
    // Hands the next `count` bytes to `out` as an independent reader and
    // advances past them.
    bool sub(std::size_t count, ByteReader& out);
    // Byte at an absolute offset, without moving the cursor.
    bool peek_at(std::size_t offset, std::uint8_t& out) const;

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t pos_ = 0;
};

// Writer over a caller-owned buffer. A write that does not fit sets a sticky
// failure flag and writes nothing.
class ByteWriter {
public:
    ByteWriter(std::uint8_t* buffer, std::size_t capacity) : buf_(buffer), cap_(capacity) {}

    bool u8(std::uint8_t value);
    bool be16(std::uint16_t value);
    bool be32(std::uint32_t value);
    bool fill(std::uint8_t value, std::size_t count);
    bool be16_at(std::size_t offset, std::uint16_t value);
    std::size_t size() const { return len_; }
    bool ok() const { return ok_; }

private:
    bool reserve(std::size_t count);
    std::uint8_t* buf_;
    std::size_t cap_;
    std::size_t len_ = 0;
    bool ok_ = true;
};

// Ones' complement sum of big-endian 16-bit words (a trailing odd byte is
// padded with zero), added to `seed`. Not folded and not complemented.
std::uint32_t ones_sum(const std::uint8_t* data, std::size_t length, std::uint32_t seed = 0);
// Folds carries into 16 bits.
std::uint16_t fold_sum(std::uint32_t sum);
// RFC 1071 checksum: ~fold(ones_sum(data) + seed). Over a region whose checksum
// field already holds the right value the result is 0.
std::uint16_t internet_checksum(const std::uint8_t* data, std::size_t length, std::uint32_t seed = 0);

enum : std::uint8_t {
    kProtoIcmp = 1,
    kProtoTcp = 6,
    kProtoUdp = 17,
};

enum : std::uint8_t {
    kIcmpEchoReply = 0,
    kIcmpDestUnreachable = 3,
    kIcmpEchoRequest = 8,
    kIcmpTimeExceeded = 11,
};

enum : std::uint8_t {
    kTcpFin = 0x01,
    kTcpSyn = 0x02,
    kTcpRst = 0x04,
    kTcpPsh = 0x08,
    kTcpAck = 0x10,
};

struct Ipv4Header {
    std::uint8_t header_length = 0;  // bytes, 20..60
    std::uint8_t tos = 0;
    std::uint16_t total_length = 0;
    std::uint16_t id = 0;
    std::uint16_t flags_fragment = 0;
    std::uint8_t ttl = 0;
    std::uint8_t protocol = 0;
    std::uint32_t src = 0;  // host byte order
    std::uint32_t dst = 0;  // host byte order
};

// Parses a fixed IPv4 header (version 4, IHL >= 5) and skips its options; on
// success the reader is positioned on the first payload byte.
bool parse_ipv4_header(ByteReader& reader, Ipv4Header& out);

// Size of every probe this engine sends.
constexpr std::size_t kIcmpProbeLength = 60;
constexpr std::size_t kUdpProbeLength = 60;
constexpr std::size_t kTcpProbeLength = 52;
constexpr std::size_t kMaxProbeLength = 64;

struct ProbeSpec {
    std::uint8_t protocol = kProtoIcmp;
    Address src;
    Address dst;
    std::uint8_t ttl = 1;
    std::uint16_t ip_id = 0;
    bool dont_fragment = true;
    // UDP and TCP: the whole flow is fixed for a run (Paris traceroute).
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;
    // ICMP Echo: identifier, sequence and the run's constant checksum.
    std::uint16_t echo_id = 0;
    std::uint16_t echo_seq = 0;
    std::uint16_t icmp_checksum = 0;
    // UDP: the checksum that identifies this probe.
    std::uint16_t udp_checksum = 0;
    // TCP: sequence number that identifies this probe.
    std::uint32_t tcp_seq = 0;
};

struct ProbePacket {
    std::array<std::uint8_t, kMaxProbeLength> bytes{};
    std::size_t length = 0;
};

// Builds a complete IPv4 datagram (header included) for an IPPROTO_RAW socket.
// Returns false for an invalid spec: a source or destination that is not IPv4,
// unknown protocol, TTL 0, or an ICMP / UDP checksum target of 0 or 0xFFFF (not
// representable by every receiver).
bool build_probe(const ProbeSpec& spec, ProbePacket& out);

// The first eight transport bytes of the datagram quoted in an ICMP error,
// decoded according to the quoted IP protocol.
struct QuotedProbe {
    Ipv4Header ip;
    std::size_t transport_bytes = 0;  // quoted transport bytes available (>= 8)
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;
    std::uint16_t udp_length = 0;
    std::uint16_t udp_checksum = 0;
    std::uint32_t tcp_seq = 0;
    std::uint8_t icmp_type = 0;
    std::uint8_t icmp_code = 0;
    std::uint16_t icmp_checksum = 0;
    std::uint16_t echo_id = 0;
    std::uint16_t echo_seq = 0;
};

struct MplsEntry {
    std::uint32_t label = 0;  // 20 bits
    std::uint8_t tc = 0;      // 3 bits (formerly EXP)
    bool bottom = false;      // S bit
    std::uint8_t ttl = 0;
};

constexpr std::size_t kMaxMplsEntries = 32;

// RFC 5837 Interface Role (C-Type bits 0-1).
enum class InterfaceRole : std::uint8_t { Incoming = 0, SubIp = 1, Outgoing = 2, NextHop = 3 };

// RFC 5837 address families (IANA AFI) carried in the IP Address Sub-Object.
constexpr std::uint16_t kAfiIpv4 = 1;
constexpr std::uint16_t kAfiIpv6 = 2;
// Longest interface name: the sub-object is at most 64 bytes incl. its length octet.
constexpr std::size_t kMaxInterfaceName = 63;

// One RFC 5837 Interface Information Object. Each part is present only when
// its C-Type flag was set. The name is the raw bytes up to the first NUL,
// unvalidated: callers sanitize it before display.
struct InterfaceInfo {
    InterfaceRole role = InterfaceRole::Incoming;
    bool has_ifindex = false;
    std::uint32_t ifindex = 0;
    std::uint16_t afi = 0;                 // 0 = no address, kAfiIpv4 or kAfiIpv6
    std::array<std::uint8_t, 16> addr{};   // IPv4 in the first 4 bytes, network order
    bool has_name = false;
    std::string name;
    bool has_mtu = false;
    std::uint32_t mtu = 0;
};

// At most one object per role is kept (RFC 5837 section 4.1).
constexpr std::size_t kMaxInterfaceObjects = 4;

struct IcmpExtensions {
    bool present = false;   // a valid RFC 4884 extension structure was found
    bool compat = false;    // found at offset 128 without the RFC 4884 length field
    std::size_t objects = 0;
    std::vector<MplsEntry> mpls;
    std::vector<InterfaceInfo> interfaces;  // in received order, unique roles
};

struct IcmpMessage {
    Ipv4Header ip;  // outer header
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    std::uint16_t echo_id = 0;        // Echo Reply
    std::uint16_t echo_seq = 0;       // Echo Reply
    std::uint16_t next_hop_mtu = 0;   // Destination Unreachable, code 4
    bool has_quote = false;           // type 3 or 11 with a usable quoted probe
    QuotedProbe quote;
    IcmpExtensions extensions;
};

// Parses a whole IPv4 datagram carrying ICMP, as read from a raw ICMP socket.
// False when the outer IPv4 header or the 8-byte ICMP header is unusable.
// A malformed quote or extension never fails the message: has_quote stays
// false, or the extensions are dropped.
bool parse_icmp_datagram(const std::uint8_t* data, std::size_t size, IcmpMessage& out);

struct TcpSegment {
    Ipv4Header ip;
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
};

// Parses a whole IPv4 datagram carrying TCP, as read from a raw TCP socket.
bool parse_tcp_datagram(const std::uint8_t* data, std::size_t size, TcpSegment& out);

// Parses an RFC 4884 extension structure (header + objects) occupying all of
// `reader`. `strict` (offset-128 compatibility guess) also requires a nonzero
// checksum, zero reserved bits and at least one object. A malformed MPLS
// object rejects the structure; a malformed RFC 5837 object is skipped alone.
bool parse_icmp_extensions(ByteReader reader, bool strict, IcmpExtensions& out);

// Parses the payload of one RFC 5837 Interface Information Object (after the
// 4-byte object header). The flagged sub-objects must fill `payload` exactly.
bool parse_interface_info(std::uint8_t c_type, ByteReader payload, InterfaceInfo& out);

}  // namespace trace
