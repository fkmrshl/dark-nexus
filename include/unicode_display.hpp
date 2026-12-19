#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace unicode {

constexpr bool is_bidi_control(std::uint32_t value) noexcept {
    return value == 0x061CU || (value >= 0x200EU && value <= 0x200FU) ||
           (value >= 0x202AU && value <= 0x202EU) ||
           (value >= 0x2066U && value <= 0x2069U);
}

struct Utf8Scalar {
    std::uint32_t value = 0;
    std::size_t length = 0;
};

inline constexpr std::string_view replacement_character = "\xEF\xBF\xBD";

// Decode one RFC 3629 scalar. A zero length leaves recovery to the caller.
inline Utf8Scalar decode_utf8_prefix(std::string_view bytes) noexcept {
    if (bytes.empty()) return {};

    const auto lead = static_cast<unsigned char>(bytes.front());
    if (lead < 0x80U) return {lead, 1U};

    Utf8Scalar scalar;
    std::uint32_t minimum;
    if (lead >= 0xC2U && lead <= 0xDFU) {
        scalar = {lead & 0x1FU, 2U};
        minimum = 0x80U;
    } else if (lead >= 0xE0U && lead <= 0xEFU) {
        scalar = {lead & 0x0FU, 3U};
        minimum = 0x800U;
    } else if (lead >= 0xF0U && lead <= 0xF4U) {
        scalar = {lead & 0x07U, 4U};
        minimum = 0x10000U;
    } else {
        return {};
    }

    if (bytes.size() < scalar.length) return {};
    for (std::size_t i = 1U; i < scalar.length; ++i) {
        const auto next = static_cast<unsigned char>(bytes[i]);
        if ((next & 0xC0U) != 0x80U) return {};
        scalar.value = (scalar.value << 6U) | (next & 0x3FU);
    }

    if (scalar.value < minimum || scalar.value > 0x10FFFFU ||
        (scalar.value >= 0xD800U && scalar.value <= 0xDFFFU)) return {};
    return scalar;
}

} // namespace unicode
