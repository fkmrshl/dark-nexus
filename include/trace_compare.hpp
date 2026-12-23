#pragma once

// Conclusions from more than one trace: which protocols get through to a
// target (filter map) and what changed since an earlier trace. Pure functions
// of the report types. A report may come from a file, so addresses are copied
// into the text only when they are valid IP literals.

#include "dark_nexus.hpp"

#include <string>
#include <vector>

struct TraceRun {
    TraceReport info;
    std::vector<TraceHop> hops;
};

// "ICMP", "UDP 33434", "TCP 443".
std::string trace_run_label(const std::string& protocol, int port);

// One run per protocol against the same target.
TraceFilterMap build_filter_map(const std::vector<TraceRun>& runs);

TraceDiff compare_traces(const TraceRun& before, const TraceRun& after);
