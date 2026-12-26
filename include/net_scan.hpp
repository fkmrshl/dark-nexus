#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <utility>

struct PingResult {
    bool alive = false;
    std::string error;            // why ping gave no verdict, "" when it did its job
};

struct NetScanDeps {
    std::size_t pool_threads = 100U;
    int first_host = 1;
    int last_host = 254;
    std::function<PingResult(const std::string& ip)> ping_probe;
    // True when the host accepts or refuses the connection.
    std::function<bool(const std::string& ip, int port, int timeout_ms)> tcp_discover_probe;
    std::function<std::string(const std::string& ip)> reverse_dns_lookup;
    std::function<std::pair<bool, int>(const std::string& ip, int port, int timeout_ms)> tcp_port_probe_ms;
    std::function<std::string(const std::string& ip, int port, int timeout_ms)> banner_probe;
    std::function<void(int phase, std::size_t task_index)> before_submit;
};

void net_scan_run(const std::string& subnet, const NetScanDeps& deps);
