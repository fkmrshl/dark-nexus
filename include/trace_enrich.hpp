#pragma once

// Asynchronous hop enrichment for the traceroute engine: reverse DNS and Team
// Cymru origin ASN / AS name, resolved through a c-ares channel that is driven
// by the caller's poll loop (no threads). Lookups start when an address is
// first seen and each has its own deadline, so a hanging resolver delays rows
// by at most that deadline and never blocks probing or Ctrl-C.

#include "trace_core.hpp"

#include <ares.h>
#include <poll.h>

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace trace {

// Team Cymru helpers (pure). TXT answers look like
// "15169 | 8.8.8.0/24 | US | arin | 2023-12-28" (origin) and
// "15169 | US | arin | 2000-03-30 | GOOGLE, US" (AS name).
namespace cymru {
std::vector<std::string> split_lines(const std::string& raw);
std::string trim_field(const std::string& text);
std::vector<std::string> split_fields(const std::string& line);
// First whitespace-delimited token of a field, digits only, 1..4294967295.
bool parse_asn_token(const std::string& field, std::uint32_t& asn);
// First ASN of the line with the longest valid prefix (IPv4 /0../32 or IPv6
// /0../128); "" when none.
std::string parse_origin(const std::string& raw);
// NAME of the first well-formed five-field line; "" when none.
std::string parse_as_name(const std::string& raw);
// "d.c.b.a.origin.asn.cymru.com" for a public IPv4 address, or the 32 reversed
// nibbles + ".origin6.asn.cymru.com" for a public IPv6 address in 2000::/3
// outside 3fff::/20; "" for anything else (private, reserved, documentation,
// no address), which is never queried.
std::string origin_query(const Address& addr);
std::string name_query(const std::string& asn);
// "AS15169 GOOGLE, US" (name cut to 30 bytes, sanitized); "" without an ASN.
std::string format_label(const std::string& asn, const std::string& name);
}  // namespace cymru

struct EnrichOptions {
    bool rdns = true;
    bool asn = true;
    Millis lookup_timeout{2000};  // per lookup, from its start
    int resolver_timeout_ms = 1000;
    int resolver_tries = 2;
};

class Enricher {
public:
    explicit Enricher(const EnrichOptions& options);
    ~Enricher();
    Enricher(const Enricher&) = delete;
    Enricher& operator=(const Enricher&) = delete;

    // False when nothing is enabled or c-ares could not be initialized (then
    // every address is immediately "ready" with empty results).
    bool active() const { return channel_ != nullptr; }
    const std::string& init_error() const { return init_error_; }

    // Starts the lookups for a newly seen responder (once per address).
    void add(const Address& addr, TimePoint now);
    // Issues queued follow-up queries (AS names). Call once per loop turn,
    // before next_deadline(): process() can queue new names, and
    // next_deadline() does not account for queued (not yet issued) ones.
    void pump(TimePoint now);
    void append_pollfds(std::vector<pollfd>& fds) const;
    // Handles poll results for the entries appended by append_pollfds and
    // c-ares timeouts.
    void process(const pollfd* fds, std::size_t count);
    TimePoint next_deadline(TimePoint now) const;

    // All lookups of `addr` finished or past their deadline.
    bool ready(const Address& addr, TimePoint now) const;
    std::string hostname(const Address& addr) const;
    std::string asn_label(const Address& addr) const;
    std::size_t inflight() const { return inflight_.size(); }

private:
    enum class Kind : std::uint8_t { Ptr, Origin, Name };
    struct Lookup {
        Kind kind = Kind::Ptr;
        Address addr;  // empty for Kind::Name
        std::string asn;
    };
    struct AddrState {
        bool ptr_wanted = false;
        bool ptr_done = false;
        TimePoint ptr_deadline{};
        std::string hostname;
        bool origin_wanted = false;
        bool origin_done = false;
        TimePoint origin_deadline{};
        std::string asn;
    };
    struct AsnState {
        bool started = false;
        bool done = false;
        TimePoint deadline{};
        std::string name;
    };
    struct CallbackContext {
        Enricher* self;
        std::uint64_t id;
    };

    static void on_sock_state(void* data, ares_socket_t fd, int readable, int writable);
    static void on_nameinfo(void* arg, int status, int timeouts, char* node, char* service);
    static void on_txt(void* arg, ares_status_t status, std::size_t timeouts, const ares_dns_record_t* record);
    void start_ptr(const Address& addr);
    void start_txt(Kind kind, const Address& addr, const std::string& asn, const std::string& name);
    void finish(std::uint64_t id, const std::string& value);

    EnrichOptions options_;
    ares_channel_t* channel_ = nullptr;
    std::string init_error_;
    std::uint64_t next_id_ = 1;
    std::unordered_map<std::uint64_t, Lookup> inflight_;
    std::unordered_map<Address, AddrState, AddressHash> addrs_;
    std::unordered_map<std::string, AsnState> asns_;
    std::vector<std::string> name_queue_;
    std::vector<std::pair<ares_socket_t, short>> sockets_;
};

}  // namespace trace
