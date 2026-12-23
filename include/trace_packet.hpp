#pragma once

// Wire layer of the traceroute engine: bounds-checked big-endian reading and
// writing, Internet checksums, IPv4 and IPv6 probe construction for an
// IPPROTO_RAW socket and parsing of ICMP / ICMPv6 / TCP replies including
// RFC 4884 extensions, RFC 4950 MPLS label stacks and RFC 5837 interface
// information. No sockets, clocks or global state live here.

#include "trace_address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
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
    kProtoIcmp6 = 58,  // on the wire only: ProbeSpec uses kProtoIcmp for both families
};

enum : std::uint8_t {
    kIcmpEchoReply = 0,
    kIcmpDestUnreachable = 3,
    kIcmpEchoRequest = 8,
    kIcmpTimeExceeded = 11,
};

// ICMPv6 numbers (RFC 4443). The same code means different things in the two
// families: 4 is "fragmentation needed" in ICMP and "port unreachable" here.
enum : std::uint8_t {
    kIcmp6DestUnreachable = 1,
    kIcmp6PacketTooBig = 2,
    kIcmp6TimeExceeded = 3,
    kIcmp6EchoRequest = 128,
    kIcmp6EchoReply = 129,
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

struct Ipv6Header {
    std::uint8_t traffic_class = 0;
    std::uint32_t flow_label = 0;  // 20 bits
    std::uint16_t payload_length = 0;
    std::uint8_t next_header = 0;
    std::uint8_t hop_limit = 0;
    Address src;
    Address dst;
};
constexpr std::size_t kIpv6HeaderLength = 40;
constexpr std::uint32_t kMaxFlowLabel = 0xFFFFFU;

// Parses a fixed IPv6 header; extension headers are not walked.
bool parse_ipv6_header(ByteReader& reader, Ipv6Header& out);

// Size of every IPv4 probe this engine sends; an IPv6 probe carries the same
// transport part behind a 40-byte header and is kIpv6ProbeExtra bytes longer.
constexpr std::size_t kIcmpProbeLength = 60;
constexpr std::size_t kUdpProbeLength = 60;
constexpr std::size_t kTcpProbeLength = 52;
constexpr std::size_t kIpv6ProbeExtra = 20;
constexpr std::size_t kMaxProbeLength = 80;

struct ProbeSpec {
    std::uint8_t protocol = kProtoIcmp;
    Address src;
    Address dst;
    std::uint8_t ttl = 1;
    std::uint16_t ip_id = 0;     // IPv4: a second identifier of the probe
    bool dont_fragment = true;   // IPv4 (IPv6 routers never fragment)
    // IPv6 has no IP ID: the second identifier travels in the ICMP / UDP
    // payload, which ICMPv6 errors quote. The flow label is fixed for a run,
    // because routers hash it for load balancing.
    std::uint16_t payload_key = 0;
    std::uint32_t flow_label = 0;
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

// Builds a complete IPv4 or IPv6 datagram (header included) for an IPPROTO_RAW
// socket. Returns false for an invalid spec: no address or addresses of two
// families, unknown protocol, TTL 0, a flow label above 20 bits, or an ICMP /
// UDP checksum target of 0 or 0xFFFF (not representable by every receiver).
bool build_probe(const ProbeSpec& spec, ProbePacket& out);

// Length of the datagram build_probe makes; 0 for an unknown protocol or family.
std::size_t probe_length(Family family, std::uint8_t protocol);

// The same datagram padded with payload to `length` bytes in total, for path
// MTU discovery. Also false when `length` is below probe_length or above 65535.
bool build_sized_probe(const ProbeSpec& spec, std::size_t length, std::vector<std::uint8_t>& out);

// The first eight transport bytes of the datagram quoted in an ICMP error,
// decoded according to the quoted IP protocol.
struct QuotedProbe {
    Ipv4Header ip;    // IPv4 quote only
    Ipv6Header ip6;   // IPv6 quote only
    Address dst;                 // quoted destination, either family
    std::uint8_t protocol = 0;   // kProtoIcmp (also for ICMPv6), kProtoTcp or kProtoUdp
    // Second identifier of the probe: the IP ID, or the payload key of an IPv6
    // ICMP / UDP probe when the quote reaches that far.
    std::optional<std::uint16_t> second_key;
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

// What a message means, independent of the address family.
enum class IcmpClass : std::uint8_t {
    Other,
    EchoReply,
    TimeExceeded,
    Unreachable,
    PacketTooBig,  // ICMPv6 type 2; ICMP reports the same as Unreachable with too_big set
};

struct IcmpMessage {
    Ipv4Header ip;  // outer header, IPv4 only
    Address from;   // sender, either family
    IcmpClass meaning = IcmpClass::Other;  // TimeExceeded only for TTL / hop limit, not reassembly
    bool port_unreachable = false;         // Unreachable: code 3 in ICMP, 4 in ICMPv6
    bool too_big = false;                  // ICMP "fragmentation needed" or ICMPv6 Packet Too Big
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    std::uint16_t echo_id = 0;        // Echo Reply
    std::uint16_t echo_seq = 0;       // Echo Reply
    std::uint32_t next_hop_mtu = 0;   // too_big only; 0 when the router did not say
    bool has_quote = false;           // an error with a usable quoted probe
    QuotedProbe quote;
    IcmpExtensions extensions;
};

// Parses a whole IPv4 datagram carrying ICMP, as read from a raw ICMP socket.
// False when the outer IPv4 header or the 8-byte ICMP header is unusable.
// A malformed quote or extension never fails the message: has_quote stays
// false, or the extensions are dropped.
bool parse_icmp_datagram(const std::uint8_t* data, std::size_t size, IcmpMessage& out);

// Parses an ICMPv6 message, as read from a raw ICMPv6 socket: the kernel strips
// the IPv6 header and verifies the checksum, so `from` comes from recvmsg.
// False without an IPv6 sender or the 8-byte header; otherwise as above.
bool parse_icmp6_message(const std::uint8_t* data, std::size_t size, const Address& from, IcmpMessage& out);

struct TcpSegment {
    Ipv4Header ip;  // IPv4 only
    Address from;   // sender, either family
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
};

// Parses a whole IPv4 datagram carrying TCP, as read from a raw TCP socket.
bool parse_tcp_datagram(const std::uint8_t* data, std::size_t size, TcpSegment& out);

// Parses a TCP segment as read from a raw IPv6 TCP socket (no IPv6 header).
bool parse_tcp6_segment(const std::uint8_t* data, std::size_t size, const Address& from, TcpSegment& out);

// Parses an RFC 4884 extension structure (header + objects) occupying all of
// `reader`. `strict` (offset-128 compatibility guess) also requires a nonzero
// checksum, zero reserved bits and at least one object. A malformed MPLS
// object rejects the structure; a malformed RFC 5837 object is skipped alone.
bool parse_icmp_extensions(ByteReader reader, bool strict, IcmpExtensions& out);

// Parses the payload of one RFC 5837 Interface Information Object (after the
// 4-byte object header). The flagged sub-objects must fill `payload` exactly.
bool parse_interface_info(std::uint8_t c_type, ByteReader payload, InterfaceInfo& out);

}  // namespace trace
