#pragma once

// Trace analyzer: turns measured hops into conclusions a person can act on
// (real packet loss vs ICMP rate limiting, RTT spikes vs lasting jumps,
// silent routers, filtered or unreachable destinations). A pure function of
// the report types, so it also works on reports loaded from JSON; strings it
// copies from the input are limited to known values, so the text it returns
// carries nothing from the network.

#include "dark_nexus.hpp"

#include <vector>

TraceAnalysis analyze_trace(const TraceReport& info, const std::vector<TraceHop>& hops);
