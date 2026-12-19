#pragma once

#include <array>

struct BidiCase {
    const char* hex;
    const char* utf8;
    bool legacy_keeps;
};

inline constexpr std::array<BidiCase, 12> bidi_cases{{
    {"061c", "\xD8\x9C", true},
    {"200e", "\xE2\x80\x8E", true},
    {"200f", "\xE2\x80\x8F", true},
    {"202a", "\xE2\x80\xAA", false},
    {"202b", "\xE2\x80\xAB", false},
    {"202c", "\xE2\x80\xAC", false},
    {"202d", "\xE2\x80\xAD", false},
    {"202e", "\xE2\x80\xAE", false},
    {"2066", "\xE2\x81\xA6", false},
    {"2067", "\xE2\x81\xA7", false},
    {"2068", "\xE2\x81\xA8", false},
    {"2069", "\xE2\x81\xA9", false},
}};
