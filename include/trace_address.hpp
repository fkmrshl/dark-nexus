#pragma once

// IP address value type of the traceroute engine: IPv4 or IPv6, always held in
// network byte order. No sockets, resolver or global state live here.

#include <arpa/inet.h>
#include <netinet/in.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace trace {

enum class Family : std::uint8_t { None = 0, V4 = 4, V6 = 6 };

class Address {
public:
    using Bytes = std::array<std::uint8_t, 16>;

    // No address (family None); equal only to another empty address.
    constexpr Address() = default;

    static constexpr Address v4(std::uint32_t host_order) {
        Address a;
        a.family_ = Family::V4;
        a.bytes_ = Bytes{{static_cast<std::uint8_t>(host_order >> 24U),
                          static_cast<std::uint8_t>((host_order >> 16U) & 0xFFU),
                          static_cast<std::uint8_t>((host_order >> 8U) & 0xFFU),
                          static_cast<std::uint8_t>(host_order & 0xFFU)}};
        return a;
    }
    static constexpr Address v6(const Bytes& network_order) {
        Address a;
        a.family_ = Family::V6;
        a.bytes_ = network_order;
        return a;
    }

    constexpr Family family() const { return family_; }
    constexpr bool empty() const { return family_ == Family::None; }
    constexpr bool is_v4() const { return family_ == Family::V4; }
    constexpr bool is_v6() const { return family_ == Family::V6; }

    // Host-order IPv4 value; 0 for any other family.
    constexpr std::uint32_t v4_host() const {
        if (family_ != Family::V4) return 0U;
        return (static_cast<std::uint32_t>(bytes_[0]) << 24U) | (static_cast<std::uint32_t>(bytes_[1]) << 16U) |
               (static_cast<std::uint32_t>(bytes_[2]) << 8U) | static_cast<std::uint32_t>(bytes_[3]);
    }
    // Network order. IPv4 uses the first 4 bytes, the rest are zero.
    constexpr const Bytes& bytes() const { return bytes_; }
    // Address length on the wire: 4, 16, or 0 without an address.
    constexpr std::size_t size() const { return is_v4() ? 4U : is_v6() ? 16U : 0U; }

    // Numeric text form; "" without an address.
    std::string text() const {
        if (empty()) return "";
        char buffer[INET6_ADDRSTRLEN] = {};
        const int af = is_v4() ? AF_INET : AF_INET6;
        if (inet_ntop(af, bytes_.data(), buffer, sizeof(buffer)) == nullptr) return "";
        return buffer;
    }
    // Parses a numeric IPv4 or IPv6 address (no zone); empty on failure.
    static Address parse(const std::string& text) {
        in_addr four{};
        if (inet_pton(AF_INET, text.c_str(), &four) == 1) return v4(ntohl(four.s_addr));
        Bytes six{};
        if (inet_pton(AF_INET6, text.c_str(), six.data()) == 1) return v6(six);
        return {};
    }

    friend bool operator==(const Address& a, const Address& b) {
        return a.family_ == b.family_ && a.bytes_ == b.bytes_;
    }
    friend bool operator!=(const Address& a, const Address& b) { return !(a == b); }
    friend bool operator<(const Address& a, const Address& b) {
        if (a.family_ != b.family_) return a.family_ < b.family_;
        return a.bytes_ < b.bytes_;
    }

private:
    Family family_ = Family::None;
    Bytes bytes_{};
};

struct AddressHash {
    std::size_t operator()(const Address& address) const {
        std::uint64_t h = 14695981039346656037ULL ^ static_cast<std::uint64_t>(address.family());  // FNV-1a
        for (const std::uint8_t byte : address.bytes()) h = (h ^ byte) * 1099511628211ULL;
        return static_cast<std::size_t>(h);
    }
};

}  // namespace trace
