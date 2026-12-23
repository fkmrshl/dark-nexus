#include "../include/trace_enrich.hpp"
#include "../include/security.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <memory>

namespace trace {
namespace cymru {

std::vector<std::string> split_lines(const std::string& raw) {
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start <= raw.size()) {
        std::size_t end = raw.find('\n', start);
        if (end == std::string::npos) end = raw.size();
        lines.push_back(raw.substr(start, end - start));
        start = end + 1;
    }
    return lines;
}

std::string trim_field(const std::string& text) {
    const char* ws = " \t\r\"";
    const std::size_t first = text.find_first_not_of(ws);
    if (first == std::string::npos) return "";
    const std::size_t last = text.find_last_not_of(ws);
    return text.substr(first, last - first + 1);
}

std::vector<std::string> split_fields(const std::string& line) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    while (true) {
        const std::size_t bar = line.find('|', start);
        if (bar == std::string::npos) {
            fields.push_back(trim_field(line.substr(start)));
            break;
        }
        fields.push_back(trim_field(line.substr(start, bar - start)));
        start = bar + 1;
    }
    return fields;
}

bool parse_asn_token(const std::string& field, std::uint32_t& asn) {
    const std::size_t end = field.find_first_of(" \t");
    const std::string token = field.substr(0, end);
    if (token.empty() || token.find_first_not_of("0123456789") != std::string::npos) return false;
    std::uint32_t value = 0;
    const char* first = token.data();
    const char* last = first + token.size();
    const auto res = std::from_chars(first, last, value);
    if (res.ec != std::errc() || res.ptr != last || value == 0) return false;
    asn = value;
    return true;
}

std::string parse_origin(const std::string& raw) {
    std::string best;
    int best_len = -1;
    for (const auto& line : split_lines(raw)) {
        const auto fields = split_fields(line);
        if (fields.size() < 2) continue;
        std::uint32_t asn = 0;
        if (!parse_asn_token(fields[0], asn)) continue;
        const std::string& prefix = fields[1];
        const std::size_t slash = prefix.find('/');
        if (slash == std::string::npos || slash == 0) continue;
        const std::string network = prefix.substr(0, slash);
        in_addr addr{};
        in6_addr addr6{};
        const bool v4 = inet_pton(AF_INET, network.c_str(), &addr) == 1;
        if (!v4 && inet_pton(AF_INET6, network.c_str(), &addr6) != 1) continue;
        const std::string len_text = prefix.substr(slash + 1);
        if (len_text.empty() || len_text.size() > (v4 ? 2U : 3U) ||
            len_text.find_first_not_of("0123456789") != std::string::npos)
            continue;
        unsigned int len = 0;
        const char* lfirst = len_text.data();
        const char* llast = lfirst + len_text.size();
        const auto lres = std::from_chars(lfirst, llast, len);
        if (lres.ec != std::errc() || lres.ptr != llast || len > (v4 ? 32U : 128U)) continue;
        if (static_cast<int>(len) > best_len) {
            best_len = static_cast<int>(len);
            best = std::to_string(asn);
        }
    }
    return best;
}

std::string parse_as_name(const std::string& raw) {
    for (const auto& line : split_lines(raw)) {
        const auto fields = split_fields(line);
        if (fields.size() != 5) continue;
        std::uint32_t asn = 0;
        if (!parse_asn_token(fields[0], asn)) continue;
        return fields[4];
    }
    return "";
}

std::string origin_query(const Address& addr) {
    if (addr.is_v6()) {
        const Address::Bytes& b = addr.bytes();
        const bool global_unicast = (b[0] & 0xE0U) == 0x20U;                               // 2000::/3
        const bool documentation = b[0] == 0x3FU && b[1] == 0xFFU && (b[2] & 0xF0U) == 0U;  // 3fff::/20
        if (!global_unicast || documentation || !InputGuard::is_public_ip(addr.text())) return "";
        const char* digits = "0123456789abcdef";
        std::string name;
        for (std::size_t i = b.size(); i > 0U; --i) {
            const unsigned int byte = b[i - 1U];
            name += digits[byte & 0x0FU];
            name += '.';
            name += digits[byte >> 4U];
            name += '.';
        }
        return name + "origin6.asn.cymru.com";
    }
    if (!addr.is_v4()) return "";
    const std::uint32_t h = addr.v4_host();
    if (!InputGuard::is_public_ipv4_host_order(h)) return "";
    return std::to_string(h & 0xFFU) + "." + std::to_string((h >> 8U) & 0xFFU) + "." +
           std::to_string((h >> 16U) & 0xFFU) + "." + std::to_string((h >> 24U) & 0xFFU) +
           ".origin.asn.cymru.com";
}

std::string name_query(const std::string& asn) {
    std::uint32_t value = 0;
    if (asn.find_first_of(" \t") != std::string::npos || !parse_asn_token(asn, value)) return "";
    return "AS" + std::to_string(value) + ".asn.cymru.com";
}

std::string format_label(const std::string& asn, const std::string& name) {
    if (asn.empty()) return "";
    std::string label = "AS" + asn;
    const std::string clean = InputGuard::sanitize_output(name.substr(0, 30));
    if (!clean.empty()) label += " " + clean;
    return InputGuard::sanitize_output(label);
}

}  // namespace cymru

namespace {

// ares_library_init is reference counted; keep one reference for the process.
int ares_library_status() {
    struct Library {
        int status;
        Library() : status(ares_library_init(ARES_LIB_INIT_ALL)) {}
        ~Library() {
            if (status == ARES_SUCCESS) ares_library_cleanup();
        }
    };
    static const Library library;
    return library.status;
}

std::string clean_hostname(std::string name) {
    while (!name.empty() && name.back() == '.') name.pop_back();
    return InputGuard::sanitize_output(name, 255);
}

}  // namespace

Enricher::Enricher(const EnrichOptions& options) : options_(options) {
    if (!options_.rdns && !options_.asn) return;
    const int library = ares_library_status();
    if (library != ARES_SUCCESS) {
        init_error_ = std::string("c-ares initialization failed: ") + ares_strerror(library);
        return;
    }
    ares_options opts{};
    opts.timeout = options_.resolver_timeout_ms;
    opts.tries = options_.resolver_tries;
    opts.sock_state_cb = &Enricher::on_sock_state;
    opts.sock_state_cb_data = this;
    const int status = ares_init_options(&channel_, &opts,
                                         ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES | ARES_OPT_SOCK_STATE_CB);
    if (status != ARES_SUCCESS) {
        if (channel_ != nullptr) ares_destroy(channel_);
        channel_ = nullptr;
        init_error_ = std::string("resolver initialization failed: ") + ares_strerror(status);
    }
}

Enricher::~Enricher() {
    // Runs every outstanding callback with ARES_EDESTRUCTION (they only free
    // their context) and closes the resolver sockets while members still exist.
    if (channel_ != nullptr) ares_destroy(channel_);
    channel_ = nullptr;
}

void Enricher::on_sock_state(void* data, ares_socket_t fd, int readable, int writable) {
    auto* self = static_cast<Enricher*>(data);
    auto it = std::find_if(self->sockets_.begin(), self->sockets_.end(),
                           [fd](const auto& entry) { return entry.first == fd; });
    if (readable == 0 && writable == 0) {
        if (it != self->sockets_.end()) self->sockets_.erase(it);
        return;
    }
    const short events = static_cast<short>((readable != 0 ? POLLIN : 0) | (writable != 0 ? POLLOUT : 0));
    if (it == self->sockets_.end()) {
        self->sockets_.emplace_back(fd, events);
    } else {
        it->second = events;
    }
}

void Enricher::on_nameinfo(void* arg, int status, int /*timeouts*/, char* node, char* /*service*/) {
    std::unique_ptr<CallbackContext> context(static_cast<CallbackContext*>(arg));
    if (status == ARES_EDESTRUCTION) return;
    context->self->finish(context->id, status == ARES_SUCCESS && node != nullptr ? std::string(node) : std::string());
}

void Enricher::on_txt(void* arg, ares_status_t status, std::size_t /*timeouts*/,
                      const ares_dns_record_t* record) {
    std::unique_ptr<CallbackContext> context(static_cast<CallbackContext*>(arg));
    if (status == ARES_EDESTRUCTION) return;
    std::string raw;
    if (status == ARES_SUCCESS && record != nullptr) {
        const std::size_t count = ares_dns_record_rr_cnt(record, ARES_SECTION_ANSWER);
        for (std::size_t i = 0; i < count; ++i) {
            const ares_dns_rr_t* rr = ares_dns_record_rr_get_const(record, ARES_SECTION_ANSWER, i);
            if (rr == nullptr || ares_dns_rr_get_type(rr) != ARES_REC_TYPE_TXT) continue;
            std::size_t length = 0;
            // c-ares 1.28 joins the TXT character-strings of one record.
            const unsigned char* bytes = ares_dns_rr_get_bin(rr, ARES_RR_TXT_DATA, &length);
            if (bytes == nullptr || length == 0U) continue;
            raw.append(reinterpret_cast<const char*>(bytes), length);
            raw.push_back('\n');
        }
    }
    context->self->finish(context->id, raw);
}

void Enricher::start_ptr(const Address& addr) {
    if (addr.empty()) {
        addrs_[addr].ptr_done = true;  // no address: no query, empty name
        return;
    }
    const std::uint64_t id = next_id_++;
    Lookup lookup;
    lookup.kind = Kind::Ptr;
    lookup.addr = addr;
    inflight_.emplace(id, lookup);  // before the call: the callback may run synchronously
    sockaddr_in sa{};
    sockaddr_in6 sa6{};
    const sockaddr* name = nullptr;
    ares_socklen_t length = 0;
    if (addr.is_v6()) {
        sa6.sin6_family = AF_INET6;
        std::memcpy(&sa6.sin6_addr, addr.bytes().data(), sizeof(sa6.sin6_addr));
        name = reinterpret_cast<const sockaddr*>(&sa6);
        length = static_cast<ares_socklen_t>(sizeof(sa6));
    } else {
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(addr.v4_host());
        name = reinterpret_cast<const sockaddr*>(&sa);
        length = static_cast<ares_socklen_t>(sizeof(sa));
    }
    auto* context = new CallbackContext{this, id};
    ares_getnameinfo(channel_, name, length, ARES_NI_LOOKUPHOST | ARES_NI_NAMEREQD, &Enricher::on_nameinfo, context);
}

void Enricher::start_txt(Kind kind, const Address& addr, const std::string& asn, const std::string& name) {
    const std::uint64_t id = next_id_++;
    Lookup lookup;
    lookup.kind = kind;
    lookup.addr = addr;
    lookup.asn = asn;
    inflight_.emplace(id, lookup);
    auto* context = new CallbackContext{this, id};
    // The callback runs exactly once, also when the call fails synchronously.
    ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN, ARES_REC_TYPE_TXT, &Enricher::on_txt, context,
                      nullptr);
}

void Enricher::finish(std::uint64_t id, const std::string& value) {
    const auto it = inflight_.find(id);
    if (it == inflight_.end()) return;
    const Lookup lookup = it->second;
    inflight_.erase(it);
    switch (lookup.kind) {
        case Kind::Ptr: {
            AddrState& state = addrs_[lookup.addr];
            state.ptr_done = true;
            state.hostname = clean_hostname(value);
            break;
        }
        case Kind::Origin: {
            AddrState& state = addrs_[lookup.addr];
            state.origin_done = true;
            state.asn = cymru::parse_origin(value);
            if (!state.asn.empty() && asns_.find(state.asn) == asns_.end()) {
                asns_.emplace(state.asn, AsnState{});
                name_queue_.push_back(state.asn);  // issued by pump(), outside callbacks
            }
            break;
        }
        case Kind::Name: {
            AsnState& state = asns_[lookup.asn];
            state.done = true;
            state.name = cymru::parse_as_name(value);
            break;
        }
    }
}

void Enricher::add(const Address& addr, TimePoint now) {
    if (!active() || addrs_.find(addr) != addrs_.end()) return;
    AddrState& state = addrs_[addr];
    const std::string origin = options_.asn ? cymru::origin_query(addr) : std::string();
    if (options_.rdns) {
        state.ptr_wanted = true;
        state.ptr_deadline = now + options_.lookup_timeout;
    }
    if (!origin.empty()) {
        state.origin_wanted = true;
        state.origin_deadline = now + options_.lookup_timeout;
    }
    // References into unordered_map stay valid across inserts by callbacks.
    if (state.ptr_wanted) start_ptr(addr);
    if (state.origin_wanted) start_txt(Kind::Origin, addr, std::string(), origin);
}

void Enricher::pump(TimePoint now) {
    if (!active() || name_queue_.empty()) return;
    std::vector<std::string> queue;
    queue.swap(name_queue_);
    for (const auto& asn : queue) {
        AsnState& state = asns_[asn];
        if (state.started) continue;
        const std::string query = cymru::name_query(asn);
        state.started = true;
        state.deadline = now + options_.lookup_timeout;
        if (query.empty()) {
            state.done = true;
            continue;
        }
        start_txt(Kind::Name, Address(), asn, query);
    }
}

void Enricher::append_pollfds(std::vector<pollfd>& fds) const {
    for (const auto& entry : sockets_) {
        pollfd p{};
        p.fd = entry.first;
        p.events = entry.second;
        fds.push_back(p);
    }
}

void Enricher::process(const pollfd* fds, std::size_t count) {
    if (!active()) return;
    for (std::size_t i = 0; i < count; ++i) {
        const short revents = fds[i].revents;
        if (revents == 0) continue;
        // Errors and hang-ups are handed over as readable so c-ares notices
        // them instead of poll() reporting them forever.
        const ares_socket_t read_fd =
            (revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 ? fds[i].fd : ARES_SOCKET_BAD;
        const ares_socket_t write_fd = (revents & POLLOUT) != 0 ? fds[i].fd : ARES_SOCKET_BAD;
        ares_process_fd(channel_, read_fd, write_fd);
    }
    ares_process_fd(channel_, ARES_SOCKET_BAD, ARES_SOCKET_BAD);  // timeouts
}

TimePoint Enricher::next_deadline(TimePoint now) const {
    TimePoint wake = now + std::chrono::seconds(1);
    if (!active()) return wake;
    timeval tv{};
    if (ares_timeout(channel_, nullptr, &tv) != nullptr) {
        const auto resolver = now + std::chrono::seconds(tv.tv_sec) + std::chrono::microseconds(tv.tv_usec);
        wake = std::min(wake, resolver);
    }
    for (const auto& entry : addrs_) {
        const AddrState& s = entry.second;
        if (s.ptr_wanted && !s.ptr_done && s.ptr_deadline > now) wake = std::min(wake, s.ptr_deadline);
        if (s.origin_wanted && !s.origin_done && s.origin_deadline > now) wake = std::min(wake, s.origin_deadline);
    }
    for (const auto& entry : asns_) {
        const AsnState& a = entry.second;
        if (a.started && !a.done && a.deadline > now) wake = std::min(wake, a.deadline);
    }
    return std::max(wake, now);
}

bool Enricher::ready(const Address& addr, TimePoint now) const {
    if (!active()) return true;
    const auto it = addrs_.find(addr);
    if (it == addrs_.end()) return true;
    const AddrState& s = it->second;
    if (s.ptr_wanted && !s.ptr_done && now < s.ptr_deadline) return false;
    if (s.origin_wanted && !s.origin_done && now < s.origin_deadline) return false;
    if (s.origin_done && !s.asn.empty()) {
        const auto a = asns_.find(s.asn);
        if (a != asns_.end() && !a->second.done) {
            if (!a->second.started) return false;  // queued for the next pump()
            if (now < a->second.deadline) return false;
        }
    }
    return true;
}

std::string Enricher::hostname(const Address& addr) const {
    const auto it = addrs_.find(addr);
    return it == addrs_.end() ? std::string() : it->second.hostname;
}

std::string Enricher::asn_label(const Address& addr) const {
    const auto it = addrs_.find(addr);
    if (it == addrs_.end() || it->second.asn.empty()) return "";
    const auto a = asns_.find(it->second.asn);
    return cymru::format_label(it->second.asn, a == asns_.end() ? std::string() : a->second.name);
}

}  // namespace trace
