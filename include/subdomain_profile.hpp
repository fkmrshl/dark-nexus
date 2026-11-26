#pragma once

namespace subdomain_profile {

struct DnsDefaults {
    int concurrency;
    int retries;
    int timeout_ms;
};

inline constexpr DnsDefaults FAST_DNS_DEFAULTS{256, 1, 500};
inline constexpr DnsDefaults DEEP_DNS_DEFAULTS{64, 2, 1500};

inline constexpr DnsDefaults dns_defaults(bool deep) {
    return deep ? DEEP_DNS_DEFAULTS : FAST_DNS_DEFAULTS;
}

} // namespace subdomain_profile
