#pragma once

// Wire side of the unprivileged mode (no CAP_NET_RAW). Probes leave through
// ping sockets (ICMP) and plain UDP sockets with a per-probe TTL; the kernel
// reports router errors on the socket's error queue with the sender, type,
// code and the bytes the router quoted after the transport header (UDP) or
// from the echo header on (ICMP). This module finds the probe again from those
// bytes and rebuilds the ICMP error a raw socket would have read, so every
// phase of the engine parses it unchanged. No sockets live here.
//
// What the rebuilt error cannot carry: RFC 4884 extensions (MPLS, RFC 5837)
// and the router's real quote (its fields are the ones we sent).

#include "trace_packet.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace trace {

// Where the parts of a probe datagram (as build_probe makes it) are.
struct ProbeView {
    Family family = Family::None;
    std::uint8_t protocol = 0;     // kProtoIcmp (both families), kProtoUdp or kProtoTcp
    std::uint8_t ttl = 0;
    Address src;
    Address dst;
    std::uint16_t sport = 0;       // UDP / TCP
    std::uint16_t dport = 0;
    std::uint16_t echo_seq = 0;    // ICMP
    std::size_t transport = 0;     // offset of the transport header
    std::size_t payload = 0;       // offset of what an unprivileged socket sends:
                                   // the ICMP header (ICMP) or the UDP payload (UDP)
};

// False for anything this engine does not send: options, extension headers,
// fragments, a length that disagrees with the header, or a short datagram.
bool view_probe(const std::uint8_t* data, std::size_t size, ProbeView& out);

// The probes sent lately, by what a router's quote shows of them.
class SentProbes {
public:
    explicit SentProbes(std::size_t capacity = kDefaultCapacity) : capacity_(capacity == 0U ? 1U : capacity) {}

    // Keeps a copy of the datagram; false when view_probe rejects it or it is
    // TCP. A later probe with the same identity replaces the earlier one.
    bool record(const std::uint8_t* data, std::size_t size);

    // The datagram a router quoted. `quoted` is what the error queue returned:
    // ICMP: from the echo header (8 bytes needed, the sequence identifies it);
    // UDP: the payload after the UDP header from local port `sport` (2 bytes
    // needed, the checksum compensation word identifies it). nullptr when no
    // recorded probe matches.
    const std::vector<std::uint8_t>* find(Family family, std::uint8_t protocol, std::uint16_t sport,
                                          const std::uint8_t* quoted, std::size_t size) const;

    std::size_t size() const { return entries_.size(); }

    // Every probe of a run fits: trace, path MTU, path search (kRunKeys).
    static constexpr std::size_t kDefaultCapacity = 16384;

private:
    static std::uint64_t identity(Family family, std::uint8_t protocol, std::uint16_t sport, std::uint16_t word);

    struct Entry {
        std::vector<std::uint8_t> bytes;
        std::uint64_t generation = 0;  // of its latest record()
    };

    std::size_t capacity_;
    std::uint64_t generation_ = 0;
    std::unordered_map<std::uint64_t, Entry> entries_;
    // Every record() in order, oldest first; an entry goes when its latest
    // record() leaves the window of `capacity_` records.
    std::deque<std::pair<std::uint64_t, std::uint64_t>> order_;
};

// Longest quote put in a rebuilt error: below the RFC 4884 compatibility
// offset (128), so no quoted payload is ever taken for an extension.
constexpr std::size_t kRebuiltQuote = 128;

// ICMP error as a raw IPv4 ICMP socket reads it: outer IPv4 header from
// `from` to `local`, ICMP `type`/`code`, and `sent` (an IPv4 probe) as the
// quote, its TTL set to 1 for Time Exceeded. `info` is the next-hop MTU of a
// "fragmentation needed" (type 3 code 4), otherwise unused.
bool rebuild_icmp_error(const Address& from, const Address& local, std::uint8_t type, std::uint8_t code,
                        std::uint32_t info, const std::vector<std::uint8_t>& sent, std::vector<std::uint8_t>& out);

// ICMPv6 error as a raw ICMPv6 socket reads it (no IPv6 header): `info` is the
// MTU of a Packet Too Big. The quoted hop limit is set to 1 for Time Exceeded.
bool rebuild_icmp6_error(std::uint8_t type, std::uint8_t code, std::uint32_t info,
                         const std::vector<std::uint8_t>& sent, std::vector<std::uint8_t>& out);

// An IPv4 ping socket reads an Echo Reply without its IP header: put one in
// front, from `from` to `local`. False for a message shorter than 8 bytes or
// longer than an IPv4 datagram can carry.
bool rebuild_echo_reply(const Address& from, const Address& local, const std::uint8_t* icmp, std::size_t size,
                        std::vector<std::uint8_t>& out);

}  // namespace trace
