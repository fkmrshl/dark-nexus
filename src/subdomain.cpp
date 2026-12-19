#include "../include/dark_nexus.hpp"
#include "../include/dns_engine.hpp"
#include "../include/dns_response.hpp"
#include "../include/output.hpp"
#include "subdomain_common.hpp"
#include "subdomain_dns.hpp"
#include "atomic_file.hpp"
#include "dns_query.hpp"
#include <curl/curl.h>
#include <array>
#include <fstream>
#include <random>
#include <unordered_map>
#include <unordered_set>
#include <deque>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <exception>
#include <filesystem>
#include <sys/ioctl.h>
#include <nlohmann/json.hpp>
#include "../include/security.hpp"
#include "../include/user_agents.hpp"

template<typename T>
class PipelineQueue {
    std::deque<T>           q_;
    mutable std::mutex      mtx_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::condition_variable idle_;
    bool                    closed_   = false;
    size_t                  active_   = 0;
    const size_t            max_size_;
public:
    explicit PipelineQueue(size_t n = 200000) : max_size_(n) {}

    bool push(T item) {
        std::unique_lock<std::mutex> lk(mtx_);
        while (q_.size() >= max_size_ && !closed_ && !g_cancel_token.cancelled)
            not_full_.wait_for(lk, std::chrono::milliseconds(50));
        if (closed_ || g_cancel_token.cancelled) return false;
        q_.push_back(std::move(item));
        not_empty_.notify_one();
        return true;
    }

    bool pop(T& item) {
        std::unique_lock<std::mutex> lk(mtx_);
        while (q_.empty() && !closed_ && !g_cancel_token.cancelled)
            not_empty_.wait_for(lk, std::chrono::milliseconds(50));
        if (q_.empty() || g_cancel_token.cancelled) return false;
        item = std::move(q_.front());
        q_.pop_front();
        active_++;
        not_full_.notify_one();
        return true;
    }

    void task_done() {
        std::unique_lock<std::mutex> lk(mtx_);
        if (active_ == 0) return;
        active_--;
        if (q_.empty() && active_ == 0) idle_.notify_all();
    }

    void wait_idle() {
        std::unique_lock<std::mutex> lk(mtx_);
        while (!q_.empty() || active_ != 0) {
            if (g_cancel_token.cancelled) { q_.clear(); not_full_.notify_all(); }
            if (q_.empty() && active_ == 0) break;
            idle_.wait_for(lk, std::chrono::milliseconds(50));
        }
    }

    bool wait_idle_for(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lk(mtx_);
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!q_.empty() || active_ != 0) {
            if (g_cancel_token.cancelled) { q_.clear(); not_full_.notify_all(); }
            if (q_.empty() && active_ == 0) return true;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            idle_.wait_for(lk, std::chrono::milliseconds(50));
        }
        return true;
    }

    void close() {
        { std::lock_guard<std::mutex> lk(mtx_); closed_ = true; }
        not_empty_.notify_all();
        not_full_.notify_all();
        idle_.notify_all();
    }

    void abort() {
        { std::lock_guard<std::mutex> lk(mtx_); closed_ = true; q_.clear(); }
        not_empty_.notify_all();
        not_full_.notify_all();
        idle_.notify_all();
    }

    size_t size() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return q_.size();
    }
};

class CurlGlobalGuard {
    bool initialized_;
public:
    CurlGlobalGuard() : initialized_(curl_global_init(CURL_GLOBAL_ALL) == CURLE_OK) {
        if (!initialized_) throw std::runtime_error("cannot initialize HTTP library");
    }
    ~CurlGlobalGuard() { if (initialized_) curl_global_cleanup(); }
    CurlGlobalGuard(const CurlGlobalGuard&) = delete;
    CurlGlobalGuard& operator=(const CurlGlobalGuard&) = delete;
};

struct DnsPending {
    std::size_t              result_index = 0;
};

template<class T>
class PipelineJoinGuard {
    PipelineQueue<T>& queue_;
    std::vector<std::thread>& threads_;
public:
    PipelineJoinGuard(PipelineQueue<T>& queue, std::vector<std::thread>& threads)
        : queue_(queue), threads_(threads) {}
    ~PipelineJoinGuard() {
        queue_.abort();
        for (auto& thread : threads_) if (thread.joinable()) thread.join();
    }
};

static void subdomain_error(const std::string& message) {
    std::lock_guard<std::mutex> lock(g_result_mtx);
    if (g_result.errors.size() < 64) g_result.errors.push_back(InputGuard::sanitize_output(message, 2048));
}

static void merge_dns_retry(DnsLookupResult& answer, const DnsLookupResult& retry) {
    // A retry must not erase a family that already completed successfully.
    if (answer.ipv4_retryable) {
        answer.ipv4 = retry.ipv4;
        answer.ipv4_failed = retry.ipv4_failed;
        answer.ipv4_retryable = retry.ipv4_retryable;
        answer.ipv4_error = retry.ipv4_error;
        answer.ipv4_attempted = answer.ipv4_attempted || retry.ipv4_attempted;
        answer.ipv4_deadline_exceeded = retry.ipv4_deadline_exceeded;
        answer.ipv4_failure_kind = retry.ipv4_failure_kind;
    }
    if (answer.ipv6_retryable) {
        answer.ipv6 = retry.ipv6;
        answer.ipv6_failed = retry.ipv6_failed;
        answer.ipv6_retryable = retry.ipv6_retryable;
        answer.ipv6_error = retry.ipv6_error;
        answer.ipv6_attempted = answer.ipv6_attempted || retry.ipv6_attempted;
        answer.ipv6_deadline_exceeded = retry.ipv6_deadline_exceeded;
        answer.ipv6_failure_kind = retry.ipv6_failure_kind;
    }
    answer.failed = answer.ipv4_failed || answer.ipv6_failed;
    answer.error.clear();
    if (answer.ipv4_failed) answer.error = "A: " + answer.ipv4_error;
    if (answer.ipv6_failed) {
        if (!answer.error.empty()) answer.error += "; ";
        answer.error += "AAAA: " + answer.ipv6_error;
    }
}

static void derive_family_outcome(const DnsLookupResult& answer, bool is_v4,
                                  std::string& status_out, std::string& error_out) {
    const bool explicit_failed = is_v4 ? answer.ipv4_failed : answer.ipv6_failed;
    const bool other_failed = is_v4 ? answer.ipv6_failed : answer.ipv4_failed;
    const bool attempted = is_v4 ? answer.ipv4_attempted : answer.ipv6_attempted;
    const auto& addrs = is_v4 ? answer.ipv4 : answer.ipv6;
    const auto& fam_err = is_v4 ? answer.ipv4_error : answer.ipv6_error;
    const bool failed = explicit_failed || (answer.failed && !other_failed && addrs.empty());
    if (!addrs.empty()) {
        status_out = "resolved";
        error_out.clear();
    } else if (!attempted && g_cancel_token.cancelled) {
        status_out = "not_checked";
        error_out.clear();
    } else if (failed) {
        status_out = "failed";
        error_out = sanitize_subdomain_text(fam_err.empty() ? answer.error : fam_err, 256);
    } else if (attempted) {
        status_out = "no_records";
        error_out.clear();
    } else {
        status_out = "not_checked";
        error_out.clear();
    }
}

static void merge_family_status(const std::vector<std::string>& merged_addrs,
                                const std::string& incoming_status,
                                const std::string& incoming_error,
                                std::string& status,
                                std::string& error) {
    if (!merged_addrs.empty()) {
        status = "resolved";
        error.clear();
        return;
    }
    if (incoming_status == "no_records") {
        status = "no_records";
        error.clear();
        return;
    }
    if (incoming_status == "failed") {
        if (status != "no_records") {
            status = "failed";
            error = incoming_error;
        }
        return;
    }
    if (incoming_status == "not_checked" && status.empty()) {
        status = "not_checked";
        error.clear();
    }
}

static std::string server_from_headers(const std::string& headers) {
    std::string server;
    std::size_t start = 0;
    while (start < headers.size()) {
        const auto newline = headers.find('\n', start);
        const auto end = newline == std::string::npos ? headers.size() : newline;
        if (headers.compare(start, 5, "HTTP/") == 0) server.clear();
        static constexpr char name[] = "server:";
        bool matches = end - start >= sizeof(name) - 1;
        for (std::size_t i = 0; matches && i < sizeof(name) - 1; ++i)
            matches = std::tolower(static_cast<unsigned char>(headers[start + i])) == name[i];
        if (matches) {
            auto first = start + sizeof(name) - 1;
            auto last = end;
            while (first < last && std::isspace(static_cast<unsigned char>(headers[first]))) ++first;
            while (last > first && std::isspace(static_cast<unsigned char>(headers[last - 1]))) --last;
            server = sanitize_subdomain_text(headers.substr(first, std::min(last - first, std::size_t{256})), 80);
        }
        if (newline == std::string::npos) break;
        start = newline + 1;
    }
    return server;
}

thread_local std::mt19937 tl_rng{std::random_device{}()};

struct SubResult {
    std::string sub, cname, http_code, server, title, source, doh_fallback;
    std::vector<std::string> ips, ipv6;
    std::vector<std::string> discovery_sources;
    std::optional<std::string> js_html;
    std::vector<SubdomainHttpObservation> http_observations;
    WAFInfo  waf;
    TechInfo tech;
    bool wildcard_match = false;
    std::string dns_status = "resolved";
    std::string ipv4_status, ipv6_status, ipv4_error, ipv6_error;
    std::size_t report_index = 0;
};

enum class WebOutcome { Success, Redirect, Error, OtherResponse, NoResponse, NotChecked, Count };

static constexpr std::array<const char*, static_cast<std::size_t>(WebOutcome::Count)> web_outcome_labels{
    "2xx response", "Redirect", "Error response", "Other response", "No response", "Not checked"
};

static WebOutcome web_outcome(const SubResult& row) {
    if (row.http_code.empty()) {
        return row.http_observations.empty() ? WebOutcome::NotChecked : WebOutcome::NoResponse;
    }
    const auto& code = row.http_code;
    if (code == "304") return WebOutcome::OtherResponse;
    if (code.front() == '2') return WebOutcome::Success;
    if (code.front() == '3') return WebOutcome::Redirect;
    if (code.front() == '4' || code.front() == '5') return WebOutcome::Error;
    return WebOutcome::OtherResponse;
}

// Access only while holding g_print_mtx. Keep ordinary output above the status line.
class SubdomainProgressLine {
    std::string text_;

public:
    ~SubdomainProgressLine() {
        std::lock_guard<std::mutex> lock(g_print_mtx);
        hide();
        if (!text_.empty()) std::cout << std::flush;
    }

    void hide() const {
        if (!text_.empty()) std::cout << "\r\033[2K";
    }

    void show() const {
        if (!text_.empty()) std::cout << text_ << std::flush;
    }

    void update(std::string text) {
        hide();
        winsize size{};
        const auto columns = ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0
            ? static_cast<std::size_t>(size.ws_col) : std::size_t{80};
        if (text.size() >= columns) text.resize(columns - 1);
        text_ = std::move(text);
        show();
    }

    void clear() {
        hide();
        if (!text_.empty()) std::cout << std::flush;
        text_.clear();
    }
};

static std::string observe_cname_http(const SubResult& target,
                                      const std::vector<std::string>& fingerprints) {
    auto addresses = target.ips;
    addresses.insert(addresses.end(), target.ipv6.begin(), target.ipv6.end());
    if (addresses.empty()) return "UNKNOWN";
    auto lower = [](std::string value) {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value;
    };
    for (const auto& url : {"https://" + target.sub, "http://" + target.sub}) {
        if (g_cancel_token.cancelled) return "CANCELLED";
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        const auto response = libcurl_get_deadline(url, deadline, addresses);
        if (g_cancel_token.cancelled) return "CANCELLED";
        if (response.http_code <= 0) continue;
        if (!response.headers_complete || !response.body_complete) return "UNKNOWN";
        if (response.http_code >= 400) {
            const auto body = lower(response.body);
            for (const auto& fingerprint : fingerprints) {
                if (body.find(lower(fingerprint)) != std::string::npos)
                    return "FINGERPRINT_MATCH";
            }
        }
        return response.http_code == 404 ? "HTTP_404" : "LIVE";
    }
    return "UNREACHABLE";
}

static bool read_bounded_line(std::istream& stream, std::string& line,
                              std::size_t max_bytes, bool& overlong) {
    line.clear();
    overlong = false;
    if (stream.bad() || stream.eof()) return false;
    char chunk[1024];
    bool saw_any = false;
    while (!g_cancel_token.cancelled) {
        stream.getline(chunk, static_cast<std::streamsize>(sizeof(chunk)));
        if (stream.bad()) {
            line.clear();
            return false;
        }
        const std::streamsize count = stream.gcount();
        const bool chunk_full = stream.fail() && !stream.eof();
        std::size_t chars = count > 0 ? static_cast<std::size_t>(count) : 0;
        if (!chunk_full && !stream.eof() && chars > 0) --chars; // Exclude extracted '\n'.
        if (chars > 0 || !stream.eof()) saw_any = true;
        if (!overlong) {
            if (chars > max_bytes || line.size() > max_bytes - chars) {
                overlong = true;
                line.clear();
            } else if (chars > 0) {
                line.append(chunk, chars);
            }
        }
        if (!chunk_full) {
            if (!saw_any) {
                line.clear();
                return false;
            }
            if (stream.eof() && stream.fail()) stream.clear(std::ios::eofbit);
            return true;
        }
        stream.clear();
    }
    line.clear();
    return false;
}

void subdomain_scan(const std::string& domain,
                    const std::string& wordlist_path,
                    int max_threads,
                    bool run_permutations,
                    bool deep_passive,
                    bool do_enrich,
                    bool use_deep_passive_sources,
                    bool passive_only,
                    std::optional<SubdomainFeatures> requested_features,
                    int dns_concurrency,
                    int dns_retries,
                    int dns_timeout_ms,
                    int js_workers,
                    int js_budget_seconds)
{
    std::string scan_domain = domain;
    {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        g_result.subdomain_report_lock_failed = true;
    }
    std::transform(scan_domain.begin(), scan_domain.end(), scan_domain.begin(),
                   [](unsigned char ch){ return static_cast<char>(std::tolower(ch)); });
    if (!scan_domain.empty() && scan_domain.back() == '.') scan_domain.pop_back();
    if (scan_domain.empty() || scan_domain.back() == '.' || !dns_query::valid_name(scan_domain) ||
        InputGuard::is_valid_ipv4(scan_domain) || InputGuard::is_valid_ipv6(scan_domain))
        throw std::runtime_error("invalid scan domain");
    if (g_cancel_token.cancelled) {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        if (g_result.subdomain_report_lock && g_result.subdomain_report_lock->matches(scan_domain))
            g_result.subdomain_report_lock_failed = false;
        return;
    }
    const auto module_start = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point scan_start = module_start;
    bool owns_monotonic_start = false;
    {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        if (g_result.monotonic_start.has_value()) {
            scan_start = *g_result.monotonic_start;
        } else {
            g_result.monotonic_start = module_start;
            g_result.duration_ms = 0;
            owns_monotonic_start = true;
        }
    }
    auto compute_elapsed_ms = [&](std::chrono::steady_clock::time_point now_tp) -> int {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now_tp - scan_start).count();
        return static_cast<int>(std::min<long long>(std::max<long long>(0, elapsed), std::numeric_limits<int>::max()));
    };
    struct ModuleDurationFinalizer {
        std::chrono::steady_clock::time_point start_tp;
        bool reset_monotonic = false;
        ~ModuleDurationFinalizer() {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start_tp).count();
            const int final_ms = static_cast<int>(
                std::min<long long>(std::max<long long>(0, elapsed), std::numeric_limits<int>::max()));
            std::lock_guard<std::mutex> lock(g_result_mtx);
            g_result.duration_ms = std::max(g_result.duration_ms, final_ms);
            if (reset_monotonic) g_result.monotonic_start.reset();
        }
    } duration_finalizer{scan_start, owns_monotonic_start};
    auto features = requested_features.value_or(SubdomainFeatures{
        do_enrich, do_enrich && deep_passive, do_enrich && deep_passive,
        do_enrich && deep_passive, do_enrich && deep_passive});
    if (!do_enrich) features = {false, false, false, false, false, features.full_addresses};
    features.tech = features.tech && features.http;
    features.js = features.js && features.http && !passive_only;
    features.service_hints = features.service_hints && features.http && features.cname;
    const bool enrich_active = features.http || features.cname;

    print_header("SUBDOMAIN SCAN // " + scan_domain);
    const auto value_color = terminal::style(terminal::Style::Value);
    auto print_addresses = [&](const char* label, const std::vector<std::string>& addresses) {
        if (addresses.empty()) return;
        std::cout << "    " << value_color << label << ":  " << addresses.front() << RESET;
        if (!features.full_addresses && addresses.size() > 1)
            std::cout << DIM << " (+" << addresses.size() - 1 << ")" << RESET;
        std::cout << '\n';
        if (features.full_addresses)
            for (std::size_t i = 1; i < addresses.size(); ++i)
                std::cout << "           " << value_color << addresses[i] << RESET << '\n';
    };
    CurlGlobalGuard curl_guard;

    const auto report_paths = OutputWriter::subdomain_report_paths(scan_domain);
    const int HTTP_WORKERS = enrich_active ? std::clamp(max_threads, 1, 512) : 1;
    const int HTTP_TIMEOUT = deep_passive ? 5 : 3;
    const int DNS_BATCH_SIZE = 10000;
    const auto profile_dns = subdomain_profile::dns_defaults(deep_passive);
    const int DNS_CONCURRENCY_MAX = dns_concurrency > 0 ?
        std::clamp(dns_concurrency, 16, 2000) : profile_dns.concurrency;
    const int DNS_RETRIES = dns_retries >= 0 ?
        std::clamp(dns_retries, 0, 2) : profile_dns.retries;
    const int DNS_TIMEOUT_MS = dns_timeout_ms > 0 ?
        std::clamp(dns_timeout_ms, 100, 5000) : profile_dns.timeout_ms;
    SubdomainJsOptions js_options;
    js_options.workers = std::clamp(js_workers, 1, 8);
    js_options.budget_ms = std::clamp(js_budget_seconds, 1, 300) * 1000;
    int dns_concurrency_current = DNS_CONCURRENCY_MAX;
    SubdomainDnsStats dns_stats;
    SubdomainProgressLine progress_line;
    const bool interactive_progress = terminal::interactive() && std::cout.rdbuf() != std::cerr.rdbuf();
    dns_stats.concurrency_initial = dns_stats.concurrency_min =
        dns_stats.concurrency_final = DNS_CONCURRENCY_MAX;
    bool dns_stopped = false;
    unsigned int unavailable_batches = 0;
    unsigned int clean_slices = 0;
    unsigned int clean_slices_required = 2;
    bool probed_up = false;
    std::atomic<uint64_t> report_revision{0};
    auto publish_dns_stats = [&] {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        g_result.subdomain_dns = dns_stats;
        report_revision.fetch_add(1, std::memory_order_relaxed);
    };
    const std::string lock_path = OutputWriter::subdomain_lock_path(scan_domain);
    const std::string resolver_path = auto_find_resolvers();
    {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        if (!passive_only && !wordlist_path.empty())
            OutputWriter::register_protected_input(g_result, wordlist_path, "input wordlist");
        if (!resolver_path.empty())
            OutputWriter::register_protected_input(g_result, resolver_path, "input DNS resolver file");
    }
    print_section("WORDLIST");
    std::ifstream wordlist_stream;
    dns_stats.wordlist.source = passive_only ? "disabled" : "builtin";
    if (!passive_only && !wordlist_path.empty()) {
        std::error_code error;
        if (!std::filesystem::is_regular_file(wordlist_path, error))
            throw std::runtime_error("wordlist must be a readable regular file: " + wordlist_path);
        for (const auto* destination : {&report_paths.json_path, &report_paths.csv_path, &report_paths.checkpoint_path, &lock_path})
            OutputWriter::validate_wordlist_destination(wordlist_path, *destination);
        wordlist_stream.open(wordlist_path);
        if (!wordlist_stream)
            throw std::runtime_error("cannot read wordlist: " + wordlist_path);
        dns_stats.wordlist.source = "file";
        dns_stats.wordlist.path = wordlist_path;
        const auto file_size = std::filesystem::file_size(wordlist_path, error);
        if (!error) dns_stats.wordlist.size_bytes = file_size;
        std::cout << BLOOD_RED << "  [*] streaming: " << WHITE << sanitize_subdomain_text(wordlist_path, 4096);
        if (dns_stats.wordlist.size_bytes) std::cout << " (" << *dns_stats.wordlist.size_bytes << " bytes)";
        std::cout << "\n" << RESET;
    }
    if (!resolver_path.empty()) {
        for (const auto* destination : {&report_paths.json_path, &report_paths.csv_path, &report_paths.checkpoint_path, &lock_path})
            OutputWriter::validate_resolver_destination(resolver_path, *destination);
    }
    const bool stream_file_wordlist = wordlist_stream.is_open();
    if (passive_only) {
        std::cout << "  disabled by --passive-only\n";
    } else if (!stream_file_wordlist) {
        std::cout << BLOOD_RED << "  [*] builtin (" << WHITE << builtin_wordlist().size()
                  << " words)\n" << RESET;
    }
    publish_dns_stats();

    struct CheckpointVersion {
        uint64_t revision = 0;
        std::size_t subdomains = 0, candidates = 0, errors = 0, warnings = 0;
        uint64_t checks = 0;
        bool operator==(const CheckpointVersion& other) const {
            return revision == other.revision && subdomains == other.subdomains &&
                   candidates == other.candidates && errors == other.errors &&
                   warnings == other.warnings && checks == other.checks;
        }
    };
    std::mutex checkpoint_mtx;
    const auto checkpoint_interval = std::chrono::seconds(60);
    std::chrono::steady_clock::time_point last_checkpoint_attempt;
    bool has_written_checkpoint = false;
    int last_checkpoint_duration_ms = 0;
    CheckpointVersion last_checkpoint_version;
    const auto& checkpoint_file = report_paths.checkpoint_path;
    auto maybe_write_checkpoint = [&](bool force, const std::string& reason, bool throttle_next = true) {
        if (g_cancel_token.cancelled) return;
        ScanResult snapshot;
        bool checkpoint_ok = false;
        bool should_log = false;
        std::string checkpoint_error;
        size_t snapshot_count = 0;

        {
            std::lock_guard<std::mutex> ck(checkpoint_mtx);
            if (g_cancel_token.cancelled) return;
            auto now = std::chrono::steady_clock::now();
            if (!force && last_checkpoint_attempt.time_since_epoch().count() != 0 &&
                now - last_checkpoint_attempt < checkpoint_interval) {
                return;
            }

            CheckpointVersion current;
            {
                std::lock_guard<std::mutex> lk(g_result_mtx);
                snapshot_count = g_result.subdomains.size() + g_result.subdomain_candidates.size();
                current = {report_revision.load(std::memory_order_relaxed),
                           g_result.subdomains.size(), g_result.subdomain_candidates.size(),
                           g_result.errors.size(), g_result.warnings.size(),
                           g_result.subdomain_dns.candidate_checks};
                if (!force && has_written_checkpoint && current == last_checkpoint_version) return;
                const int elapsed_ms = compute_elapsed_ms(std::chrono::steady_clock::now());
                const int checkpoint_duration_ms = std::max(
                    {g_result.duration_ms, last_checkpoint_duration_ms, elapsed_ms});
                g_result.duration_ms = checkpoint_duration_ms;
                last_checkpoint_duration_ms = checkpoint_duration_ms;
                snapshot = g_result;
            }
            snapshot.monotonic_start.reset();
            if (g_cancel_token.cancelled) return;
            snapshot.target = scan_domain;
            const auto by_name = [](const SubEntry& a, const SubEntry& b) { return a.sub < b.sub; };
            std::sort(snapshot.subdomains.begin(), snapshot.subdomains.end(), by_name);
            std::sort(snapshot.subdomain_candidates.begin(), snapshot.subdomain_candidates.end(), by_name);
            if (throttle_next) last_checkpoint_attempt = now;

            try {
                for (const auto& item : snapshot.protected_inputs) {
                    if (OutputWriter::paths_conflict(item.path, checkpoint_file)) {
                        checkpoint_error = "report path conflicts with " + item.description + ": " + checkpoint_file;
                        break;
                    }
                }
                if (checkpoint_error.empty()) {
                    const auto content = OutputWriter::subdomain_checkpoint(snapshot, false).dump(
                        2, ' ', false, nlohmann::json::error_handler_t::replace) + '\n';
                    if (g_cancel_token.cancelled) return;
                    checkpoint_ok = write_atomic_file(checkpoint_file, content, checkpoint_error, true,
                                                      &g_cancel_token.cancelled);
                }
            } catch (const std::exception& error) { checkpoint_error = error.what(); }
            if (checkpoint_ok) {
                has_written_checkpoint = true;
                last_checkpoint_version = current;
            }
            should_log = true;
        }

        if (!should_log || g_cancel_token.cancelled) return;
        std::lock_guard<std::mutex> lk(g_print_mtx);
        progress_line.hide();
        if (checkpoint_ok) {
            std::cout << BLOOD_RED << "  [checkpoint] saved " << WHITE << snapshot_count
                      << BLOOD_RED << " results -> " << WHITE << checkpoint_file
                      << BLOOD_RED << " (" << WHITE << reason << BLOOD_RED << ")\n" << RESET;
        } else {
            subdomain_warning("checkpoint failed: " + checkpoint_error);
            std::cout << BLOOD_RED << "  [!] checkpoint failed: " << WHITE
                      << checkpoint_error << BLOOD_RED << " (" << WHITE
                      << reason << BLOOD_RED << ")\n" << RESET;
        }
        progress_line.show();
    };
    // Validate input and acquire inter-process report lock before publishing a checkpoint.
    {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        OutputWriter::hold_subdomain_report_lock(g_result, scan_domain);
    }
    maybe_write_checkpoint(true, "scan-start", false);
    if (g_cancel_token.cancelled) return;

    DnsEngine dns;

    print_section("RESOLVER SETUP");
    std::vector<std::string> active_resolvers;
    bool no_healthy_resolvers = false;
    std::string resolver_stop_detail;
    try {
        if (!resolver_path.empty()) {
            dns.load_resolvers(resolver_path);
        } else {
            std::cout << "  using built-in DNS resolvers; optional resolvers.txt is read from the working directory\n";
        }
        active_resolvers = dns.active_resolvers();
        if (active_resolvers.empty()) {
            no_healthy_resolvers = true;
            resolver_stop_detail = resolver_path.empty()
                ? "No healthy DNS resolvers available (0 built-in public resolvers and 0 system resolvers from /etc/resolv.conf passed health checks). Check DNS connectivity or provide a working resolvers.txt."
                : "No healthy DNS resolvers available. Check resolver connectivity or the configured resolvers.txt.";
        } else if (resolver_path.empty() && dns.using_system_resolvers()) {
            subdomain_warning("Built-in DNS resolvers failed health checks; using system DNS from /etc/resolv.conf");
        }
    } catch (const NoHealthyResolversError&) {
        if (g_cancel_token.cancelled) return;
        no_healthy_resolvers = true;
        resolver_stop_detail = "No healthy DNS resolvers available: no custom DNS resolver in " +
            sanitize_subdomain_text(resolver_path, 256) + " passed positive and negative health checks.";
    } catch (const std::exception&) {
        if (g_cancel_token.cancelled) return;
        throw;
    }
    if (g_cancel_token.cancelled) return;
    if (no_healthy_resolvers) {
        dns_stats.stopped_early = true;
        dns_stats.stop_reason = resolver_stop_detail;
        publish_dns_stats();
        std::cout << "  [!] scan stopped before candidate checks: " << resolver_stop_detail << "\n";
        subdomain_error(dns_stats.stop_reason);
        return;
    }

    std::cout << BLOOD_RED << "  [*] mode: " << WHITE << (deep_passive ? "DEEP" : "FAST")
              << BLOOD_RED << " | enrichment workers: " << WHITE << HTTP_WORKERS
              << BLOOD_RED << " | DNS input buffer: " << WHITE << DNS_BATCH_SIZE
              << BLOOD_RED << " | DNS concurrency: " << WHITE << DNS_CONCURRENCY_MAX
              << BLOOD_RED << " | DNS retries: " << WHITE << DNS_RETRIES
              << BLOOD_RED << " | DNS timeout: " << WHITE << DNS_TIMEOUT_MS << "ms"
              << BLOOD_RED << " | DNS channels: " << WHITE << dns.channel_count()
              << BLOOD_RED << " | resolver pool: " << WHITE << active_resolvers.size() << "\n" << RESET;

    auto classify_transient_query = [](DnsFailureKind kind, bool deadline, const std::string& err) -> DnsFailureKind {
        if (deadline || kind == DnsFailureKind::Deadline) return DnsFailureKind::Deadline;
        if (kind != DnsFailureKind::None) return kind;
        std::string lower = err;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower.find("timeout") != std::string::npos || lower.find("timed out") != std::string::npos)
            return DnsFailureKind::Timeout;
        if (lower.find("servfail") != std::string::npos) return DnsFailureKind::Servfail;
        if (lower.find("refused") != std::string::npos) return DnsFailureKind::ConnRefused;
        return DnsFailureKind::Other;
    };

    auto next_dns_progress = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    auto checked_chunks = [&](const std::vector<std::string>& hosts, int slots, int timeout,
                              const std::unordered_map<std::string, DnsLookupResult>* previous,
                              bool candidate_checks) {
        std::unordered_map<std::string, DnsLookupResult> answers;
        const auto limit = subdomain_dns_batch_limit(slots, timeout);
        for (std::size_t start = 0; start < hosts.size() && !g_cancel_token.cancelled; start += limit) {
            const auto end = std::min(hosts.size(), start + limit);
            const std::vector<std::string> chunk(hosts.begin() + static_cast<std::ptrdiff_t>(start),
                                                  hosts.begin() + static_cast<std::ptrdiff_t>(end));
            const auto began = std::chrono::steady_clock::now();
            auto part = dns.resolve_batch_checked(chunk, slots,
                subdomain_dns_deadline(chunk.size(), slots, timeout), timeout, previous);
            if (candidate_checks) {
                dns_stats.elapsed_ms += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - began).count());
                if (previous) ++dns_stats.retry_batches; else ++dns_stats.batches;
                for (const auto& [host, answer] : part) {
                    const auto old = previous ? previous->find(host) : part.end();
                    const bool selected4 = !previous || (old != previous->end() && old->second.ipv4_retryable);
                    const bool selected6 = !previous || (old != previous->end() && old->second.ipv6_retryable);
                    auto count = [&](bool selected, bool attempted, bool deadline, bool retryable,
                                     DnsFailureKind kind, const std::string& err) {
                        if (!selected) return;
                        dns_stats.submitted_queries += attempted ? 1 : 0;
                        dns_stats.deadline_queries += deadline ? 1 : 0;
                        dns_stats.unattempted_queries += !attempted && deadline ? 1 : 0;
                        if (deadline) {
                            ++dns_stats.transient_failures.deadline_queries;
                        } else if (attempted && retryable) {
                            ++dns_stats.temporary_failures;
                            switch (classify_transient_query(kind, deadline, err)) {
                                case DnsFailureKind::Timeout: ++dns_stats.transient_failures.timeout_queries; break;
                                case DnsFailureKind::Servfail: ++dns_stats.transient_failures.servfail_queries; break;
                                case DnsFailureKind::ConnRefused: ++dns_stats.transient_failures.refused_queries; break;
                                case DnsFailureKind::Deadline: ++dns_stats.transient_failures.deadline_queries; break;
                                case DnsFailureKind::None:
                                case DnsFailureKind::Other: ++dns_stats.transient_failures.other_queries; break;
                            }
                        }
                    };
                    count(selected4, answer.ipv4_attempted, answer.ipv4_deadline_exceeded, answer.ipv4_retryable,
                          answer.ipv4_failure_kind, answer.ipv4_error);
                    count(selected6, answer.ipv6_attempted, answer.ipv6_deadline_exceeded, answer.ipv6_retryable,
                          answer.ipv6_failure_kind, answer.ipv6_error);
                }
                publish_dns_stats();
            } else {
                for (const auto& [host, answer] : part) {
                    const auto old = previous ? previous->find(host) : part.end();
                    const bool selected4 = !previous || (old != previous->end() && old->second.ipv4_retryable);
                    const bool selected6 = !previous || (old != previous->end() && old->second.ipv6_retryable);
                    auto count_wc = [&](bool selected, bool attempted, bool deadline, bool retryable,
                                        DnsFailureKind kind, const std::string& err) {
                        if (!selected) return;
                        if (deadline) {
                            ++dns_stats.wildcard_retries.deadline_queries;
                            return;
                        }
                        if (!attempted || !retryable) return;
                        if (classify_transient_query(kind, deadline, err) == DnsFailureKind::Timeout)
                            ++dns_stats.wildcard_retries.timeout_queries;
                        else
                            ++dns_stats.wildcard_retries.resolver_error_queries;
                    };
                    count_wc(selected4, answer.ipv4_attempted, answer.ipv4_deadline_exceeded, answer.ipv4_retryable,
                             answer.ipv4_failure_kind, answer.ipv4_error);
                    count_wc(selected6, answer.ipv6_attempted, answer.ipv6_deadline_exceeded, answer.ipv6_retryable,
                             answer.ipv6_failure_kind, answer.ipv6_error);
                }
                publish_dns_stats();
            }
            answers.merge(part);
        }
        return answers;
    };

    print_section("WILDCARD CHECK");
    struct NormalizedIpSet {
        std::vector<std::string> ips;
    };

    auto normalize_ip_set = [](std::vector<std::string> ips) {
        std::sort(ips.begin(), ips.end());
        ips.erase(std::unique(ips.begin(), ips.end()), ips.end());
        return NormalizedIpSet{std::move(ips)};
    };

    auto random_dns_token = []() {
        static constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
        std::string token;
        token.reserve(12);
        for (int i=0; i<12; i++) token += alphabet[tl_rng() % (sizeof(alphabet)-1)];
        return token;
    };

    enum class WildcardState { Clear, Wildcard, Unknown };
    enum class UnknownReason { Cancelled, ProbeFailure, Inconclusive, Unprobeable };
    std::unordered_map<std::string, WildcardState> wildcard_scopes;
    std::unordered_map<std::string, UnknownReason> unknown_reasons;
    constexpr std::size_t max_wildcard_scopes = 64;
    auto scope_for = [](const std::string& host) { return host.substr(host.find('.') + 1); };
    bool scope_limit_warned = false;
    auto prepare_scopes = [&](const std::vector<std::string>& parents) {
        std::map<std::string, std::vector<std::string>> pending;
        std::vector<std::string> probes;
        for (const auto& parent : parents) {
            if (g_cancel_token.cancelled) break;
            if (wildcard_scopes.count(parent)) continue;
            if (wildcard_scopes.size() >= max_wildcard_scopes) {
                if (!scope_limit_warned) {
                    scope_limit_warned = true;
                    subdomain_warning("Wildcard scope limit of 64 reached; unchecked branches remain uncertain and generated candidates are skipped");
                }
                continue;
            }
            wildcard_scopes.emplace(parent, WildcardState::Unknown);
            unknown_reasons[parent] = UnknownReason::Cancelled; // replaced when probes are evaluated
            std::vector<std::string> names;
            const int count = parent == scan_domain ? 6 : 3;
            for (int i = 0; i < count; ++i) {
                auto name = "dnxwc-" + random_dns_token() + "." + parent;
                if (!dns_query::valid_name(name)) break;
                names.push_back(std::move(name));
            }
            if (names.size() != static_cast<std::size_t>(count)) {
                unknown_reasons[parent] = UnknownReason::Unprobeable;
                subdomain_warning("Wildcard scope cannot be probed within the DNS name length limit; branch remains uncertain");
                continue;
            }
            probes.insert(probes.end(), names.begin(), names.end());
            pending.emplace(parent, std::move(names));
        }
        if (probes.empty() || g_cancel_token.cancelled) return;
        const int concurrency = std::min(64, dns_concurrency_current);
        auto answers = checked_chunks(probes, concurrency, DNS_TIMEOUT_MS, nullptr, false);
        for (int attempt = 0; attempt < DNS_RETRIES && !g_cancel_token.cancelled; ++attempt) {
            std::vector<std::string> retry_names;
            for (const auto& [parent, names] : pending) {
                (void)parent;
                const auto positives = std::count_if(names.begin(), names.end(), [&](const auto& name) {
                    const auto found = answers.find(name);
                    return found != answers.end() && (!found->second.ipv4.empty() || !found->second.ipv6.empty());
                });
                if (positives >= 2) continue;
                for (const auto& name : names) {
                    const auto found = answers.find(name);
                    if (found != answers.end() && (found->second.ipv4_retryable || found->second.ipv6_retryable))
                        retry_names.push_back(name);
                }
            }
            if (retry_names.empty()) break;
            for (int tick = 0; tick < 10 * (attempt + 1) && !g_cancel_token.cancelled; ++tick)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if (g_cancel_token.cancelled) break;
            const int retry_concurrency = std::max(16, concurrency / 2);
            const int retry_timeout = std::min(5000, DNS_TIMEOUT_MS * (attempt + 2));
            ++dns_stats.wildcard_retries.retry_batches;
            dns_stats.wildcard_retries.retry_probes += retry_names.size();
            const auto retried = checked_chunks(retry_names, retry_concurrency, retry_timeout, &answers, false);
            for (const auto& name : retry_names) {
                const auto found = retried.find(name);
                if (found == retried.end()) continue;
                auto& entry = answers.at(name);
                const bool was_failed = entry.failed;
                merge_dns_retry(entry, found->second);
                if (was_failed && !entry.failed) ++dns_stats.wildcard_retries.recovered_probes;
            }
            publish_dns_stats();
        }
        for (const auto& [parent, names] : pending) {
            std::size_t positive = 0;
            bool incomplete = false;
            for (const auto& probe : names) {
                const auto answer = answers.find(probe);
                if (answer == answers.end()) { incomplete = true; continue; }
                incomplete = incomplete || answer->second.failed;
                if (!answer->second.ipv4.empty() || !answer->second.ipv6.empty()) ++positive;
            }
            const auto state = positive >= 2 ? WildcardState::Wildcard :
                positive == 0 && !incomplete ? WildcardState::Clear : WildcardState::Unknown;
            wildcard_scopes.at(parent) = state;
            if (state == WildcardState::Unknown) {
                const auto reason = g_cancel_token.cancelled ? UnknownReason::Cancelled :
                    incomplete ? UnknownReason::ProbeFailure : UnknownReason::Inconclusive;
                unknown_reasons[parent] = reason;
                if (reason == UnknownReason::ProbeFailure) {
                    subdomain_warning("Wildcard DNS check failed under " + parent +
                        ": probes failed or returned no result after retries; generated names are skipped and independent names remain uncertain");
                } else if (reason == UnknownReason::Inconclusive) {
                    subdomain_warning("Wildcard DNS check inconsistent under " + parent +
                        ": completed probes disagreed; generated names are skipped and independent names remain uncertain");
                }
            } else {
                unknown_reasons.erase(parent);
                if (state == WildcardState::Wildcard) {
                    subdomain_warning("Wildcard DNS detected under " + parent +
                        "; generated names are skipped regardless of address rotation, independent names remain uncertain");
                }
            }
        }
    };
    auto refresh_scope_stats = [&] {
        SubdomainWildcardScopeStats stats;
        stats.total = static_cast<uint64_t>(wildcard_scopes.size());
        stats.limit = static_cast<uint64_t>(max_wildcard_scopes);
        stats.limit_reached = scope_limit_warned;
        for (const auto& [parent, state] : wildcard_scopes) {
            if (state == WildcardState::Clear) {
                ++stats.clear;
            } else if (state == WildcardState::Wildcard) {
                ++stats.wildcard;
            } else {
                const auto reason = unknown_reasons.find(parent);
                switch (reason == unknown_reasons.end() ? UnknownReason::Cancelled : reason->second) {
                    case UnknownReason::ProbeFailure: ++stats.probe_failure; break;
                    case UnknownReason::Inconclusive: ++stats.inconclusive; break;
                    case UnknownReason::Unprobeable: ++stats.unprobeable; break;
                    case UnknownReason::Cancelled: ++stats.cancelled; break;
                }
            }
        }
        dns_stats.wildcard_scopes = stats;
        publish_dns_stats();
    };
    prepare_scopes({scan_domain});
    refresh_scope_stats();
    const auto root_wildcard = wildcard_scopes.count(scan_domain) ?
        wildcard_scopes.at(scan_domain) : WildcardState::Unknown;
    const auto root_unknown_reason = unknown_reasons.count(scan_domain) ?
        unknown_reasons.at(scan_domain) : UnknownReason::Cancelled;
    std::cout << "  " << (root_wildcard == WildcardState::Wildcard ? "wildcard DNS detected; generated names in this branch will be skipped" :
        root_wildcard == WildcardState::Unknown ?
            (root_unknown_reason == UnknownReason::ProbeFailure ?
                "wildcard check failed (probe errors after retries); generated names in this branch will be skipped" :
             root_unknown_reason == UnknownReason::Unprobeable ?
                "wildcard check skipped (domain exceeds DNS probe name length limit); generated names in this branch will be skipped" :
                "wildcard check inconclusive; generated names in this branch will be skipped") :
        "no wildcard observed in completed root probes") << '\n';

    print_section("PASSIVE ENUM");
    if (g_cancel_token.cancelled) return;
    std::set<std::string> passive_subs;

    using PassiveSource = std::function<bool(const std::string&, std::set<std::string>&)>;
    auto run_passive_source = [&](const char* name, const PassiveSource& source, std::set<std::string>& names) {
        if (g_cancel_token.cancelled) return false;
        bool succeeded = false;
        try {
            succeeded = source(scan_domain, names);
        } catch (const std::exception& error) {
            subdomain_warning(std::string(name) + ": " + error.what());
        }
        if (g_cancel_token.cancelled) return false;
        std::lock_guard<std::mutex> lock(g_print_mtx);
        std::cout << BLOOD_RED << (succeeded ? "  [+] " : "  [!] ") << WHITE << name;
        if (succeeded) {
            std::cout << BLOOD_RED << " +" << WHITE << names.size();
        } else {
            std::cout << YELLOW << " failed";
        }
        std::cout << "\n" << RESET;
        return succeeded;
    };
    std::cout << BLOOD_RED << "  [*] " << WHITE << "crt.sh" << BLOOD_RED << "...\n" << RESET;
    bool passive_succeeded = run_passive_source("crt.sh", passive_crtsh, passive_subs);

    constexpr std::size_t max_passive_candidates = 50000;
    bool passive_limit_hit = false;
    {
        std::set<std::string> normalized;
        auto merge_passive_set = [&](std::set<std::string>& source) {
            for (const auto& candidate : source) {
                const auto name = normalize_subdomain_name(candidate, scan_domain);
                if (!name || normalized.count(*name)) continue;
                if (normalized.size() >= max_passive_candidates) {
                    passive_limit_hit = true;
                    break;
                }
                normalized.insert(*name);
            }
            source.clear();
        };
        merge_passive_set(passive_subs);
        if (use_deep_passive_sources && !g_cancel_token.cancelled) {
            struct PassiveTask { const char* name; PassiveSource source; };
            std::vector<PassiveTask> tasks = {
                {"HackerTarget",   passive_hackertarget},
                {"AlienVault OTX", passive_alienvault},
                {"urlscan.io",     passive_urlscan},
                {"RapidDNS",       passive_rapiddns},
                {"ThreatCrowd",    passive_threatcrowd},
                {"DNSDumpster",    passive_dnsdumpster},
                {"MX/TXT/NS/SRV",  [&](const std::string& domain, std::set<std::string>& names) {
                    return dns_extra_records(domain, active_resolvers.front(), names);
                }},
            };
            auto has_credential = [](const char* name) {
                const auto* value = std::getenv(name);
                return value && *value;
            };
            if (has_credential("VT_API_KEY")) tasks.push_back({"VirusTotal", passive_virustotal});
            if (has_credential("ST_API_KEY")) tasks.push_back({"SecurityTrails", passive_securitytrails});
            if (has_credential("SHODAN_API_KEY")) tasks.push_back({"Shodan", passive_shodan});
            if (has_credential("CENSYS_API_ID") && has_credential("CENSYS_API_SECRET"))
                tasks.push_back({"Censys", passive_censys});

            std::vector<std::set<std::string>> results_per_source(tasks.size());
            ThreadPool passive_pool(std::min<std::size_t>(tasks.size(), 12));
            std::vector<std::future<bool>> passive_futures;
            passive_futures.reserve(tasks.size());
            for (std::size_t i = 0; i < tasks.size(); ++i) {
                passive_futures.push_back(passive_pool.submit([&, i]() {
                    return run_passive_source(tasks[i].name, tasks[i].source, results_per_source[i]);
                }));
            }
            for (auto& future : passive_futures) {
                if (future.get()) passive_succeeded = true;
            }
            for (auto& names : results_per_source) merge_passive_set(names);
        }
        passive_subs = std::move(normalized);
    }
    if (passive_limit_hit)
        subdomain_warning("Passive candidate limit of 50000 reached; additional names were skipped");
    std::cout << BLOOD_RED << "  [=] total passive: " << WHITE << passive_subs.size() << "\n" << RESET;
    if (g_cancel_token.cancelled) return;
    if (passive_only && !passive_succeeded) {
        subdomain_error("All enabled passive sources failed");
        if (passive_subs.empty()) return;
    }

    std::mutex state_mtx;
    std::size_t js_cache_bytes = 0, js_cache_entries = 0;
    std::vector<SubResult>  results;
    std::unordered_map<std::string, std::size_t> result_indices;
    std::atomic<int> found_count{0}, dns_checked{0}, doh_used{0};
    std::unordered_set<std::string> passive_set_uset(passive_subs.begin(), passive_subs.end());
    std::unordered_set<std::string> derived_dedup(passive_set_uset.begin(), passive_set_uset.end());
    auto current_found_size = [&]() {
        return static_cast<std::size_t>(found_count.load());
    };
    auto format_elapsed_seconds = [](std::chrono::steady_clock::duration elapsed) {
        std::ostringstream ss;
        ss << std::fixed << std::setprecision(1) << std::chrono::duration<double>(elapsed).count();
        return ss.str();
    };
    auto format_rate = [](double rate) {
        std::ostringstream ss;
        ss << std::fixed << std::setprecision(1) << rate;
        return ss.str();
    };
    auto entry_from_result = [](const SubResult& result) {
        SubEntry entry;
        entry.sub = result.sub; entry.ips = result.ips; entry.ipv6 = result.ipv6;
        entry.cname = result.cname; entry.http_code = result.http_code;
        entry.server = result.server; entry.title = result.title; entry.source = result.source;
        entry.waf = result.waf.name; entry.language = result.tech.language; entry.cms = result.tech.cms;
        entry.waf_confidence = result.waf.confidence;
        entry.wildcard_match = result.wildcard_match;
        entry.dns_status = result.dns_status;
        entry.ipv4_status = result.ipv4_status; entry.ipv6_status = result.ipv6_status;
        entry.ipv4_error = result.ipv4_error; entry.ipv6_error = result.ipv6_error;
        entry.http_observations = result.http_observations;
        entry.stack = result.tech.stack; entry.doh_fallback = result.doh_fallback;
        entry.discovery_sources = result.discovery_sources;
        return entry;
    };
    std::atomic<bool> doh_scope_warned{false};
    constexpr std::size_t max_retained_observations = 100000;
    constexpr std::size_t max_addresses_per_family = 16;
    auto bound_addresses = [&](std::vector<std::string> addresses) {
        auto normalized = normalize_ip_set(std::move(addresses)).ips;
        if (normalized.size() > max_addresses_per_family) {
            if (dns_stats.dropped_addresses == 0)
                subdomain_error("Subdomain report truncated address lists exceeding 16 addresses per family");
            dns_stats.dropped_addresses += normalized.size() - max_addresses_per_family;
            normalized.resize(max_addresses_per_family);
        }
        if (normalized.capacity() <= max_addresses_per_family) return normalized;
        // Deduplication and resizing keep the original capacity.
        return std::vector<std::string>(normalized.begin(), normalized.end());
    };
    auto report_rows = [&](const SubResult& result) -> std::vector<SubEntry>& {
        return result.dns_status == "resolved" ? g_result.subdomains : g_result.subdomain_candidates;
    };
    auto add_source = [&](SubResult& result, const std::string& source) {
        auto& sources = result.discovery_sources;
        sources.push_back(source);
        if (passive_set_uset.count(result.sub)) sources.push_back("passive");
        std::sort(sources.begin(), sources.end());
        sources.erase(std::unique(sources.begin(), sources.end()), sources.end());
        result.source = sources.size() == 1 ? sources.front() : "both";
    };
    auto retain_dns = [&](const std::string& host, const DnsLookupResult& answer,
                          const std::string& provider, const std::string& source_hint) -> std::optional<std::size_t> {
        const auto normalized = normalize_subdomain_name(host, scan_domain);
        if (!normalized || *normalized != host || (answer.ipv4.empty() && answer.ipv6.empty())) return std::nullopt;
        std::lock_guard<std::mutex> lock(state_mtx);
        const auto scope = wildcard_scopes.find(scope_for(host));
        // Native wildcard probes cannot establish the view of a different DoH provider.
        const auto classification = !provider.empty() || scope == wildcard_scopes.end() ?
            WildcardState::Unknown : scope->second;
        std::string v4_status, v4_error, v6_status, v6_error;
        derive_family_outcome(answer, true, v4_status, v4_error);
        derive_family_outcome(answer, false, v6_status, v6_error);
        const auto previous = result_indices.find(host);
        if (previous != result_indices.end()) {
            auto& result = results.at(previous->second);
            const bool native_recovery = !result.doh_fallback.empty() && provider.empty();
            const bool promote = native_recovery && classification == WildcardState::Clear;
            if (native_recovery) {
                // Replace the unverified DNS view rather than mixing it into confirmed addresses.
                result.ips = answer.ipv4; result.ipv6 = answer.ipv6;
                result.doh_fallback.clear();
                result.wildcard_match = classification == WildcardState::Wildcard;
                result.dns_status = promote ? "resolved" : result.wildcard_match ? "wildcard" : "uncertain";
            } else {
                result.ips.insert(result.ips.end(), answer.ipv4.begin(), answer.ipv4.end());
                result.ipv6.insert(result.ipv6.end(), answer.ipv6.begin(), answer.ipv6.end());
            }
            result.ips = bound_addresses(std::move(result.ips));
            result.ipv6 = bound_addresses(std::move(result.ipv6));
            if (native_recovery) {
                result.ipv4_status = v4_status; result.ipv4_error = v4_error;
                result.ipv6_status = v6_status; result.ipv6_error = v6_error;
            } else {
                merge_family_status(result.ips, v4_status, v4_error, result.ipv4_status, result.ipv4_error);
                merge_family_status(result.ipv6, v6_status, v6_error, result.ipv6_status, result.ipv6_error);
            }
            add_source(result, source_hint);
            if (!provider.empty()) result.doh_fallback = provider;
            std::lock_guard<std::mutex> report_lock(g_result_mtx);
            if (promote) {
                auto& candidates = g_result.subdomain_candidates;
                const auto old_index = result.report_index;
                if (old_index + 1 != candidates.size()) {
                    const auto moved_index = result_indices.at(candidates.back().sub);
                    results.at(moved_index).report_index = old_index;
                    candidates.at(old_index) = std::move(candidates.back());
                }
                candidates.pop_back();
                result.report_index = g_result.subdomains.size();
                g_result.subdomains.push_back(entry_from_result(result));
                report_revision.fetch_add(1, std::memory_order_relaxed);
                ++found_count;
                return previous->second;
            }
            report_rows(result).at(result.report_index) = entry_from_result(result);
            report_revision.fetch_add(1, std::memory_order_relaxed);
            return std::nullopt;
        }
        if (results.size() >= max_retained_observations) {
            if (dns_stats.dropped_observations++ == 0)
                subdomain_error("Subdomain observation limit of 100000 reached; additional observations were not retained");
            return std::nullopt;
        }
        SubResult result;
        result.sub = host; result.ips = answer.ipv4; result.ipv6 = answer.ipv6;
        result.ips = bound_addresses(std::move(result.ips));
        result.ipv6 = bound_addresses(std::move(result.ipv6));
        if (!provider.empty() && !doh_scope_warned.exchange(true))
            subdomain_warning("DoH observations remain uncertain: wildcard checks were performed through the configured DNS resolvers, not the DoH providers");
        result.wildcard_match = classification == WildcardState::Wildcard;
        result.dns_status = result.wildcard_match ? "wildcard" :
            classification == WildcardState::Clear ? "resolved" : "uncertain";
        result.ipv4_status = v4_status; result.ipv4_error = v4_error;
        result.ipv6_status = v6_status; result.ipv6_error = v6_error;
        add_source(result, source_hint);
        result.doh_fallback = provider;
        {
            std::lock_guard<std::mutex> report_lock(g_result_mtx);
            auto& rows = report_rows(result);
            result.report_index = rows.size();
            rows.push_back(entry_from_result(result));
            report_revision.fetch_add(1, std::memory_order_relaxed);
        }
        const bool resolved = result.dns_status == "resolved";
        const auto index = results.size();
        results.push_back(std::move(result));
        result_indices.emplace(host, index);
        if (!resolved) return std::nullopt;
        ++found_count;
        return index;
    };
    auto process_resolved = [&](std::size_t index) {
        if (g_cancel_token.cancelled) return;
        SubResult result;
        { std::lock_guard<std::mutex> lock(state_mtx); result = results.at(index); }
        const auto& sub = result.sub;
        if (enrich_active && !g_cancel_token.cancelled) {
            if (features.cname) result.cname = dns.resolve_cname(sub);
            if (g_cancel_token.cancelled) return;
            if (features.http) http_jitter();
            if (g_cancel_token.cancelled) return;
            if (features.http) {
                const bool head_only = !deep_passive && !features.tech;
                auto addresses = result.ips;
                addresses.insert(addresses.end(), result.ipv6.begin(), result.ipv6.end());
                auto response = fast_probe(sub, HTTP_TIMEOUT, head_only, addresses);
                result.http_observations = std::move(response.attempts);
                if (!g_cancel_token.cancelled && features.js && !head_only && is_html_response(response)) {
                    std::lock_guard<std::mutex> lock(state_mtx);
                    constexpr std::size_t cache_limit = 2 * 1024 * 1024;
                    if (js_cache_entries < 64 && response.body.size() <= cache_limit - js_cache_bytes) {
                        result.js_html = response.body;
                        js_cache_bytes += response.body.size();
                        ++js_cache_entries;
                    }
                }
                if (response.http_code > 0) {
                    result.http_code = std::to_string(response.http_code);
                    if (response.headers_complete) result.server = server_from_headers(response.headers);
                    if (!head_only && response.body_complete) result.title = parse_title(response.body);
                    if (!g_cancel_token.cancelled && features.tech && response.headers_complete) {
                        const auto body = response.body_complete ? response.body : std::string{};
                        result.waf = detect_waf(response.headers, body, response.headers);
                        result.tech = detect_tech(response.headers, body, response.headers);
                    }
                }
            }
        }
        result.server = sanitize_subdomain_text(result.server, 80);
        result.title = sanitize_subdomain_text(result.title, 512);
        {
            std::lock_guard<std::mutex> lock(state_mtx);
            const auto& current = results.at(index);
            result.ips = current.ips; result.ipv6 = current.ipv6;
            result.wildcard_match = current.wildcard_match;
            result.dns_status = current.dns_status;
            result.ipv4_status = current.ipv4_status; result.ipv6_status = current.ipv6_status;
            result.ipv4_error = current.ipv4_error; result.ipv6_error = current.ipv6_error;
            result.source = current.source; result.doh_fallback = current.doh_fallback;
            result.discovery_sources = current.discovery_sources;
            results.at(index) = result;
            std::lock_guard<std::mutex> report_lock(g_result_mtx);
            g_result.subdomains.at(result.report_index) = entry_from_result(result);
            report_revision.fetch_add(1, std::memory_order_relaxed);
        }
        if (g_cancel_token.cancelled) return;
        std::lock_guard<std::mutex> print_lock(g_print_mtx);
        progress_line.hide();
        const auto http_summary = OutputWriter::summarize_subdomain_http(result.http_observations, result.http_code);
        std::cout << "  " << BOLD << sub << RESET << "  [DNS resolved]";
        if (http_summary.has_status)
            std::cout << "  " << value_color << http_summary.status_token << RESET;
        const auto outcome = static_cast<std::size_t>(web_outcome(result));
        std::cout << "  [Web: " << web_outcome_labels[outcome] << ']';
        if (!http_summary.note.empty())
            std::cout << " " << YELLOW << http_summary.note << RESET;
        if (!result.waf.name.empty()) {
            std::cout << "  [WAF: " << value_color << result.waf.name << RESET;
            if (!result.waf.confidence.empty())
                std::cout << " (" << result.waf.confidence << ')';
            std::cout << ']';
        }
        std::cout << DIM << " (" << result.source << ")" << RESET << '\n';
        print_addresses("IPv4", result.ips);
        if (result.ipv4_status == "failed")
            std::cout << "    " << YELLOW << "IPv4:  lookup failed"
                      << (result.ipv4_error.empty() ? "" : " (" + sanitize_subdomain_text(result.ipv4_error, 120) + ")")
                      << RESET << '\n';
        print_addresses("IPv6", result.ipv6);
        if (result.ipv6_status == "failed")
            std::cout << "    " << YELLOW << "IPv6:  lookup failed"
                      << (result.ipv6_error.empty() ? "" : " (" + sanitize_subdomain_text(result.ipv6_error, 120) + ")")
                      << RESET << '\n';
        if (!result.cname.empty())
            std::cout << "    " << value_color << "CNAME: " << result.cname << RESET << '\n';
        progress_line.show();
    };

    print_section("ASYNC DNS + DoH → PIPELINE HTTP");
    std::cout << BLOOD_RED << "  wordlist: " << WHITE
              << (passive_only ? "disabled" : stream_file_wordlist ? "streaming" : "builtin")
              << BLOOD_RED << " | passive: " << WHITE << passive_subs.size()
              << BLOOD_RED << " | enrichment workers: " << WHITE << HTTP_WORKERS
              << BLOOD_RED << " | DNS batch: " << WHITE << DNS_BATCH_SIZE
              << BLOOD_RED << " | DNS concurrency: " << WHITE << DNS_CONCURRENCY_MAX
              << BLOOD_RED << " | pipeline ON\n\n" << RESET;

    PipelineQueue<DnsPending> http_pipe(1024);

    std::vector<std::thread> http_threads;
    http_threads.reserve(static_cast<size_t>(HTTP_WORKERS));
    PipelineJoinGuard<DnsPending> join_http(http_pipe, http_threads);
    for (int i=0; i<HTTP_WORKERS; i++) {
        http_threads.emplace_back([&](){
            struct TaskDoneGuard {
                PipelineQueue<DnsPending>& pipe;
                explicit TaskDoneGuard(PipelineQueue<DnsPending>& p) : pipe(p) {}
                ~TaskDoneGuard() { pipe.task_done(); }
                TaskDoneGuard(const TaskDoneGuard&) = delete;
                TaskDoneGuard& operator=(const TaskDoneGuard&) = delete;
            };
            DnsPending item;
            while (http_pipe.pop(item)) {
                TaskDoneGuard done(http_pipe);
                try { process_resolved(item.result_index); }
                catch (const std::exception& error) { subdomain_error("subdomain enrichment: " + std::string(error.what())); }
                catch (...) { subdomain_error("subdomain enrichment failed with an unknown exception"); }
            }
        });
    }
    auto wait_enrichment_idle = [&](bool close_first) {
        if (close_first) http_pipe.close();
        while (!http_pipe.wait_idle_for(std::chrono::milliseconds(200))) {
            if (!g_cancel_token.cancelled) maybe_write_checkpoint(false, "enrichment");
        }
    };

    std::size_t doh_attempts = 0;
    std::size_t dns_retry_checks = 0, dns_recovered = 0;
    std::size_t dns_incomplete = 0, dns_partial = 0, dns_ipv4_failed = 0, dns_ipv6_failed = 0;
    std::string dns_failure_example;
    auto resolve_and_queue_slice = [&](const std::vector<std::string>& input,
                                       const std::string& source_hint,
                                       bool allow_passive_doh,
                                       const std::string& resolved_doh_provider) {
        if (input.empty() || g_cancel_token.cancelled) return;
        std::vector<std::string> parents;
        parents.reserve(input.size());
        for (const auto& host : input) parents.push_back(scope_for(host));
        prepare_scopes(parents);
        refresh_scope_stats();
        std::vector<std::string> batch;
        batch.reserve(input.size());
        auto& skipped = dns_stats.skipped_candidates;
        for (const auto& host : input) {
            if (g_cancel_token.cancelled) break;
            const auto cached = wildcard_scopes.find(scope_for(host));
            const auto scope = cached == wildcard_scopes.end() ? WildcardState::Unknown : cached->second;
            const bool generated = source_hint == "brute" || source_hint == "permutation";
            const bool independent = !generated || passive_set_uset.count(host);
            if (!independent && scope != WildcardState::Clear) {
                if (cached == wildcard_scopes.end()) {
                    if (scope_limit_warned) ++skipped.scope_limit;
                } else if (scope == WildcardState::Wildcard) {
                    ++skipped.wildcard;
                } else {
                    const auto reason = unknown_reasons.find(cached->first);
                    switch (reason == unknown_reasons.end() ? UnknownReason::Cancelled : reason->second) {
                        case UnknownReason::ProbeFailure: ++skipped.probe_failure; break;
                        case UnknownReason::Inconclusive: ++skipped.inconclusive; break;
                        case UnknownReason::Unprobeable: ++skipped.unprobeable; break;
                        case UnknownReason::Cancelled: break; // only after cancellation; run is reported as cancelled
                    }
                }
                continue;
            }
            batch.push_back(host);
        }
        publish_dns_stats();
        if (batch.empty() || g_cancel_token.cancelled) return;
        auto answers = checked_chunks(batch, dns_concurrency_current, DNS_TIMEOUT_MS, nullptr, true);
        const auto temporary_failures = std::count_if(answers.begin(), answers.end(), [](const auto& entry) {
            return (entry.second.ipv4_attempted && entry.second.ipv4_retryable && !entry.second.ipv4_deadline_exceeded) ||
                   (entry.second.ipv6_attempted && entry.second.ipv6_retryable && !entry.second.ipv6_deadline_exceeded);
        });
        const bool any_failed = std::any_of(answers.begin(), answers.end(),
            [](const auto& entry) { return entry.second.failed; });
        if (temporary_failures > 0 && static_cast<std::size_t>(temporary_failures) * 20 >= batch.size()) {
            dns_concurrency_current = std::max(16, dns_concurrency_current / 2);
            if (probed_up) clean_slices_required = std::min<unsigned int>(8u, clean_slices_required * 2u);
            clean_slices = 0;
            probed_up = false;
        } else if (temporary_failures > 0 || any_failed) {
            clean_slices = 0;
            probed_up = false;
        } else {
            if (probed_up) {
                probed_up = false;
                clean_slices_required = 2;
            }
            ++clean_slices;
            if (dns_concurrency_current < DNS_CONCURRENCY_MAX && clean_slices >= clean_slices_required) {
                const int step = std::clamp(dns_concurrency_current / 4, 8, 32);
                dns_concurrency_current = std::min(DNS_CONCURRENCY_MAX, dns_concurrency_current + step);
                clean_slices = 0;
                probed_up = true;
            }
        }

        dns_stats.concurrency_min = std::min(dns_stats.concurrency_min, dns_concurrency_current);
        dns_stats.concurrency_final = dns_concurrency_current;
        for (int attempt = 0; attempt < DNS_RETRIES && !g_cancel_token.cancelled; ++attempt) {
            std::vector<std::string> retry_hosts;
            for (const auto& host : batch) {
                const auto it = answers.find(host);
                if (it != answers.end() && (it->second.ipv4_retryable || it->second.ipv6_retryable))
                    retry_hosts.push_back(host);
            }
            if (retry_hosts.empty()) break;
            // Short, cancellable backoff; the engine rotates resolver shards on each call.
            for (int tick = 0; tick < 10 * (attempt + 1) && !g_cancel_token.cancelled; ++tick)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if (g_cancel_token.cancelled) break;
            const int retry_concurrency = std::min(256, dns_concurrency_current);
            const int retry_timeout = std::min(5000, DNS_TIMEOUT_MS * (attempt + 2));
            dns_retry_checks += retry_hosts.size();
            const auto retried = checked_chunks(retry_hosts, retry_concurrency, retry_timeout, &answers, true);
            for (const auto& host : retry_hosts) {
                const auto it = retried.find(host);
                if (it == retried.end()) continue;
                auto& answer = answers.at(host);
                merge_dns_retry(answer, it->second);
                if (!answer.failed) ++dns_recovered;
            }
        }
        const auto unavailable = std::count_if(answers.begin(), answers.end(), [](const auto& entry) {
            return entry.second.failed && entry.second.ipv4.empty() && entry.second.ipv6.empty();
        });
        // Negative DNS answers are successful observations, never an outage.
        if (!g_cancel_token.cancelled && batch.size() >= 8 &&
            static_cast<std::size_t>(unavailable) * 100 >= batch.size() * 95)
            ++unavailable_batches;
        else unavailable_batches = 0;
        if (unavailable_batches >= 3) {
            dns_stopped = dns_stats.stopped_early = true;
            dns_stats.stop_reason = "DNS discovery stopped after 3 consecutive batches with at least 95% failed, addressless checks after retries; remaining candidates were not checked. Check resolver connectivity and rerun.";
            subdomain_error(dns_stats.stop_reason);
        }
        std::vector<DnsPending> pending;
        for (const auto& host : batch) {
            const auto it = answers.find(host);
            if (it == answers.end()) {
                if (!g_cancel_token.cancelled) {
                    ++dns_incomplete;
                    ++dns_ipv4_failed;
                    ++dns_ipv6_failed;
                    if (dns_failure_example.empty()) dns_failure_example = "missing DNS result for " + host;
                }
                continue;
            }
            auto& answer = it->second;
            const bool unattempted_cancelled = g_cancel_token.cancelled && answer.failed &&
                !answer.ipv4_attempted && !answer.ipv6_attempted &&
                answer.ipv4.empty() && answer.ipv6.empty();
            if (!unattempted_cancelled) ++dns_checked;
            if (answer.failed && !g_cancel_token.cancelled) {
                ++dns_incomplete;
                if (!answer.ipv4.empty() || !answer.ipv6.empty()) ++dns_partial;
                const bool v4_fail = answer.ipv4_failed || (!answer.ipv6_failed && answer.ipv4.empty());
                const bool v6_fail = answer.ipv6_failed || (!answer.ipv4_failed && answer.ipv6.empty());
                if (v4_fail) ++dns_ipv4_failed;
                if (v6_fail) ++dns_ipv6_failed;
                if (dns_failure_example.empty()) dns_failure_example = host + ": " + answer.error;
            }
            if (const auto index = retain_dns(host, answer, resolved_doh_provider, source_hint))
                pending.push_back({*index});
        }
        dns_stats.candidate_checks = static_cast<uint64_t>(dns_checked.load());
        dns_stats.incomplete_checks = dns_incomplete;
        dns_stats.partial_checks = dns_partial;
        dns_stats.ipv4_failed_checks = dns_ipv4_failed;
        dns_stats.ipv6_failed_checks = dns_ipv6_failed;
        dns_stats.retry_checks = dns_retry_checks;
        dns_stats.recovered_checks = dns_recovered;
        publish_dns_stats();
        for (auto& item : pending) {
            if (g_cancel_token.cancelled) break;
            if (enrich_active) { if (!http_pipe.push(std::move(item))) break; }
        }
        if (!allow_passive_doh || dns_stopped || g_cancel_token.cancelled) return;
        std::vector<std::string> fallback;
        for (const auto& host : batch) {
            const auto it = answers.find(host);
            if (it == answers.end() || !it->second.failed || !it->second.ipv4.empty() ||
                !it->second.ipv6.empty() || !passive_set_uset.count(host)) continue;
            if (doh_attempts >= 500) {
                subdomain_warning("DoH fallback limit of 500 candidates reached; remaining fallbacks skipped");
                break;
            }
            ++doh_attempts;
            fallback.push_back(host);
        }
        if (fallback.empty()) return;
        ThreadPool pool(std::min<std::size_t>(fallback.size(), 16));
        std::vector<std::future<void>> futures;
        for (const auto& host : fallback) futures.push_back(pool.submit([&, host] {
            if (g_cancel_token.cancelled) return;
            std::string provider_a, provider_aaaa, err_a, err_aaaa;
            DnsLookupResult answer;
            answer.ipv4_attempted = true;
            answer.ipv4 = doh_query(host, "A", &provider_a, &err_a);
            answer.ipv4_failed = provider_a.empty();
            if (answer.ipv4_failed) answer.ipv4_error = err_a.empty() ? "DoH A lookup failed" : err_a;
            if (!g_cancel_token.cancelled) {
                answer.ipv6_attempted = true;
                answer.ipv6 = doh_query(host, "AAAA", &provider_aaaa, &err_aaaa);
                answer.ipv6_failed = provider_aaaa.empty();
                if (answer.ipv6_failed) answer.ipv6_error = err_aaaa.empty() ? "DoH AAAA lookup failed" : err_aaaa;
            }
            answer.failed = answer.ipv4_failed || answer.ipv6_failed;
            std::string provider = answer.ipv4.empty() ? "" : provider_a;
            if (!answer.ipv6.empty() && !provider_aaaa.empty() && provider_aaaa != provider) {
                if (!provider.empty()) provider += ',';
                provider += provider_aaaa;
            }
            const auto index = retain_dns(host, answer, provider, "passive");
            if (!answer.ipv4.empty() || !answer.ipv6.empty()) ++doh_used;
            if (!index) return;
            if (enrich_active && !g_cancel_token.cancelled)
                http_pipe.push({*index});
        }));
        for (auto& future : futures) future.get();
        publish_dns_stats();
    };

    auto resolve_and_queue_batch = [&](const std::vector<std::string>& input,
                                       const std::string& source, bool allow_doh,
                                       const std::string& provider) {
        const bool wordlist_stage = source == "brute";
        const auto stage = wordlist_stage ? "wordlist" : source.c_str();
        auto update_progress = [&] {
            std::ostringstream line;
            line << '[' << stage << ']';
            if (wordlist_stage) line << " lines read " << dns_stats.wordlist.lines_read;
            line << " | DNS " << dns_stats.candidate_checks
                 << " | resolved " << found_count.load()
                 << " | timeouts " << dns_stats.transient_failures.timeout_queries;
            progress_line.update(line.str());
        };
        if (interactive_progress) {
            std::lock_guard<std::mutex> lock(g_print_mtx);
            update_progress();
        }
        for (std::size_t start = 0; start < input.size() && !dns_stopped && !g_cancel_token.cancelled;) {
            const auto end = std::min(input.size(), start + subdomain_dns_batch_limit(dns_concurrency_current, DNS_TIMEOUT_MS));
            const std::vector<std::string> slice(input.begin() + static_cast<std::ptrdiff_t>(start),
                                                  input.begin() + static_cast<std::ptrdiff_t>(end));
            resolve_and_queue_slice(slice, source, allow_doh, provider);
            start = end;
            const auto now = std::chrono::steady_clock::now();
            if (interactive_progress && !dns_stopped) {
                std::lock_guard<std::mutex> lock(g_print_mtx);
                update_progress();
            }
            if (dns_stopped || (!interactive_progress && input.size() > slice.size() && now >= next_dns_progress)) {
                next_dns_progress = now + std::chrono::seconds(5);
                const auto& skip_now = dns_stats.skipped_candidates;
                const uint64_t unchecked_now = skip_now.probe_failure + skip_now.inconclusive +
                                               skip_now.unprobeable + skip_now.scope_limit;
                std::lock_guard<std::mutex> lock(g_print_mtx);
                progress_line.clear();
                std::cout << "  [dns progress] stage=" << stage;
                if (wordlist_stage) std::cout << " wordlist_lines_read=" << dns_stats.wordlist.lines_read;
                std::cout << " checked_names=" << dns_stats.candidate_checks
                          << " dns_resolved=" << found_count.load()
                          << " timeout_queries=" << dns_stats.transient_failures.timeout_queries
                          << " incomplete_names=" << dns_stats.incomplete_checks
                          << " unchecked_skipped=" << unchecked_now
                          << " wildcard_filtered=" << skip_now.wildcard
                          << " retry_names_scheduled=" << dns_stats.retry_checks
                          << " recovered_names=" << dns_stats.recovered_checks
                          << " query_ops=" << dns_stats.submitted_queries
                          << " concurrency_limit=" << dns_concurrency_current
                          << (dns_stopped ? " stopped: resolver failures" : "") << '\n' << std::flush;
            }
            maybe_write_checkpoint(false, "dns-slice");
        }
        if (interactive_progress) {
            std::lock_guard<std::mutex> lock(g_print_mtx);
            progress_line.clear();
        }
    };

    if (!dns_stopped && !g_cancel_token.cancelled && !passive_subs.empty()) {
        std::cout << "  resolving " << passive_subs.size() << " passive candidates first...\n";
        std::vector<std::string> passive_batch;
        passive_batch.reserve(DNS_BATCH_SIZE);
        for (const auto& sub : passive_subs) {
            if (dns_stopped || g_cancel_token.cancelled) break;
            passive_batch.push_back(sub);
            if (passive_batch.size() >= static_cast<std::size_t>(DNS_BATCH_SIZE)) {
                resolve_and_queue_batch(passive_batch, "passive", true, "");
                passive_batch.clear();
            }
        }
        if (!dns_stopped && !g_cancel_token.cancelled)
            resolve_and_queue_batch(passive_batch, "passive", true, "");
        passive_subs.clear();
    }

    std::vector<std::string> wordlist_batch;
    wordlist_batch.reserve(DNS_BATCH_SIZE);
    std::unordered_set<std::string> wordlist_batch_dedup;
    wordlist_batch_dedup.reserve(DNS_BATCH_SIZE * 2);
    uint64_t candidates_seen = 0;
    uint64_t candidates_queued = 0;
    uint64_t candidates_skipped = 0;
    uint64_t wordlist_batches = 0;

    auto flush_wordlist_batch = [&]() {
        if (wordlist_batch.empty()) return;
        dns_stats.wordlist.lines_read = candidates_seen;
        const size_t batch_size = wordlist_batch.size();
        const auto submitted_before = dns_stats.submitted_queries;
        auto batch_start = std::chrono::steady_clock::now();
        resolve_and_queue_batch(wordlist_batch, "brute", false, "");
        auto elapsed = std::chrono::steady_clock::now() - batch_start;
        const double elapsed_seconds = std::chrono::duration<double>(elapsed).count();
        const auto submitted = dns_stats.submitted_queries - submitted_before;
        const double query_rate = elapsed_seconds > 0.0 ? static_cast<double>(submitted) / elapsed_seconds : 0.0;
        wordlist_batches++;
        wordlist_batch.clear();
        wordlist_batch_dedup.clear();
        if (!interactive_progress) {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED << "  [dns] wordlist batch " << WHITE << wordlist_batches
                      << BLOOD_RED << " size=" << WHITE << batch_size
                      << BLOOD_RED << " elapsed=" << WHITE << format_elapsed_seconds(elapsed) << "s"
                      << BLOOD_RED << " submitted_queries=" << WHITE << submitted
                      << BLOOD_RED << " submitted_queries/s=" << WHITE << format_rate(query_rate)
                      << BLOOD_RED << " processed=" << WHITE << candidates_seen
                      << BLOOD_RED << " queued=" << WHITE << candidates_queued
                      << BLOOD_RED << " skipped=" << WHITE << candidates_skipped
                      << BLOOD_RED << " pipe=" << WHITE << http_pipe.size()
                      << BLOOD_RED << " dns_resolved=" << WHITE << found_count.load()
                      << RESET << '\n' << std::flush;
        }
        maybe_write_checkpoint(false, "wordlist-batch");
    };

    auto queue_wordlist_candidate = [&](const std::string& line) {
        candidates_seen++;
        auto fqdn = normalize_wordlist_candidate_to_fqdn(line, scan_domain);
        if (!fqdn || !wordlist_batch_dedup.insert(*fqdn).second) {
            candidates_skipped++;
            return;
        }
        wordlist_batch.push_back(std::move(*fqdn));
        candidates_queued++;
        if ((int)wordlist_batch.size() >= DNS_BATCH_SIZE) flush_wordlist_batch();
    };

    if (passive_only) {
        std::lock_guard<std::mutex> print_lock(g_print_mtx);
        std::cout << "  generated discovery disabled by --passive-only\n";
    } else if (stream_file_wordlist) {
        std::string line;
        bool overlong = false;
        bool overlong_warned = false;
        while (!dns_stopped && !g_cancel_token.cancelled && read_bounded_line(wordlist_stream, line, 4096, overlong)) {
            if (overlong) {
                ++candidates_seen;
                ++candidates_skipped;
                if (!overlong_warned) {
                    overlong_warned = true;
                    subdomain_warning("Skipped one or more wordlist lines exceeding 4096 bytes");
                }
                continue;
            }
            queue_wordlist_candidate(line);
        }
        if (wordlist_stream.bad()) {
            subdomain_error("error while reading wordlist: " + wordlist_path);
        }
        if (!dns_stopped && !g_cancel_token.cancelled && candidates_queued == 0) {
            subdomain_error("explicit wordlist contains no valid candidates: " + wordlist_path);
        }
    } else {
        for (const auto& word : builtin_wordlist()) {
            if (dns_stopped || g_cancel_token.cancelled) break;
            queue_wordlist_candidate(word);
        }
    }
    if (!dns_stopped && !g_cancel_token.cancelled) flush_wordlist_batch();
    {
        std::lock_guard<std::mutex> lk(g_print_mtx);
        std::cout << "\n" << BLOOD_RED << "  [=] wordlist processed=" << WHITE << candidates_seen
                  << BLOOD_RED << " queued=" << WHITE << candidates_queued
                  << BLOOD_RED << " skipped=" << WHITE << candidates_skipped
                  << BLOOD_RED << " batches=" << WHITE << wordlist_batches << "\n" << RESET;
    }
    dns_stats.wordlist.lines_read = candidates_seen;
    publish_dns_stats();

    std::set<std::string> found_snapshot;
    if (run_permutations && !passive_only && !dns_stopped && !g_cancel_token.cancelled) {
        {
            std::lock_guard<std::mutex> print_lock(g_print_mtx);
            std::cout << BLOOD_RED << "  [*] waiting for base enrichment pipeline...\n" << RESET;
        }
        wait_enrichment_idle(false);
        if (!g_cancel_token.cancelled) {
            maybe_write_checkpoint(true, "base-idle");
            std::lock_guard<std::mutex> lk(state_mtx);
            for (const auto& result : results)
                if (result.dns_status == "resolved") found_snapshot.insert(result.sub);
            constexpr std::size_t max_seeds = 64;
            if (found_snapshot.size() > max_seeds) {
                found_snapshot.erase(std::next(found_snapshot.begin(), max_seeds), found_snapshot.end());
                subdomain_warning("Permutation seed limit of 64 reached; remaining resolved names are not expanded");
            }
        }
    }
    if (run_permutations && !found_snapshot.empty() && !dns_stopped && !g_cancel_token.cancelled) {
        print_section("PERMUTATION ENGINE");
        std::cout << BLOOD_RED << "  [*] streaming permutations resolving...\n" << RESET;
        std::vector<std::string> perm_batch;
        perm_batch.reserve(static_cast<size_t>(DNS_BATCH_SIZE));
        size_t perm_generated = 0;
        size_t perm_queued = 0;
        size_t perm_batches = 0;
        bool permutation_limit = false;

        auto flush_perm_batch = [&]() {
            if (perm_batch.empty() || dns_stopped || g_cancel_token.cancelled) return;
            const size_t batch_index = perm_batches + 1;
            const size_t batch_size = perm_batch.size();
            {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << BLOOD_RED << "  [perm-dns] batch " << WHITE << batch_index
                          << BLOOD_RED << " size=" << WHITE << batch_size
                          << BLOOD_RED << " started...\n" << RESET << std::flush;
            }
            auto batch_start = std::chrono::steady_clock::now();
            resolve_and_queue_batch(perm_batch, "permutation", false, "");
            auto elapsed = std::chrono::steady_clock::now() - batch_start;
            perm_batches++;
            size_t pipe_size = http_pipe.size();
            size_t found_size = current_found_size();
            {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << BLOOD_RED << "  [perm-dns] batch " << WHITE << batch_index
                          << BLOOD_RED << " size=" << WHITE << batch_size
                          << BLOOD_RED << " done elapsed=" << WHITE << format_elapsed_seconds(elapsed)
                          << BLOOD_RED << "s pipe=" << WHITE << pipe_size
                          << BLOOD_RED << " found=" << WHITE << found_size << "\n" << RESET;
            }
            perm_batch.clear();
            maybe_write_checkpoint(false, "permutation-batch");
        };

        for_each_permutation_candidate(found_snapshot, scan_domain, [&](std::string&& candidate) {
            perm_generated++;
            if (dns_stopped || g_cancel_token.cancelled) return;
            if (perm_queued >= 5000) { permutation_limit = true; return; }
            if (!normalize_subdomain_name(candidate, scan_domain)) return;
            if (derived_dedup.insert(candidate).second) {
                perm_batch.push_back(std::move(candidate));
                perm_queued++;
                if (perm_batch.size() >= static_cast<size_t>(DNS_BATCH_SIZE)) flush_perm_batch();
            }
        });
        if (permutation_limit)
            subdomain_warning("Permutation candidate limit of 5000 reached; remaining generated variants were skipped");
        if (!dns_stopped && !g_cancel_token.cancelled) flush_perm_batch();
        {
            std::lock_guard<std::mutex> print_lock(g_print_mtx);
            std::cout << BLOOD_RED << "  [=] permutations generated=" << WHITE << perm_generated
                      << BLOOD_RED << " queued=" << WHITE << perm_queued
                      << BLOOD_RED << " batches=" << WHITE << perm_batches << "\n" << RESET;
        }
    }
    derived_dedup.clear();
    derived_dedup.rehash(0);

    std::vector<SubdomainJsTarget> js_targets;
    if (features.js && !dns_stopped && !g_cancel_token.cancelled) {
        size_t pipe_size = http_pipe.size();
        size_t found_size = current_found_size();
        {
            std::lock_guard<std::mutex> print_lock(g_print_mtx);
            std::cout << BLOOD_RED << "  [*] waiting for enrichment pipeline..."
                      << BLOOD_RED << " pipe=" << WHITE << pipe_size
                      << BLOOD_RED << " found=" << WHITE << found_size << "\n" << RESET;
        }
        wait_enrichment_idle(false);
        if (!g_cancel_token.cancelled) {
            maybe_write_checkpoint(true, "permutation-idle");
            {
                std::lock_guard<std::mutex> lk(state_mtx);
                std::vector<std::size_t> eligible;
                auto rank = [](const SubResult& row) {
                    if (row.js_html) return 0;
                    const auto code = row.http_observations.back().http_code;
                    return code >= 200 && code < 300 ? 1 : 2;
                };
                for (std::size_t i = 0; i < results.size(); ++i) {
                    const auto& r = results[i];
                    if (r.dns_status != "resolved" || r.http_observations.empty()) continue;
                    const auto code = r.http_observations.back().http_code;
                    if ((code >= 200 && code < 300) || code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                        eligible.push_back(i);
                }
                std::sort(eligible.begin(), eligible.end(), [&](std::size_t a, std::size_t b) {
                    const int a_rank = rank(results[a]), b_rank = rank(results[b]);
                    return a_rank == b_rank ? results[a].sub < results[b].sub : a_rank < b_rank;
                });
                if (eligible.size() > js_options.page_attempt_limit) {
                    subdomain_warning("JS discovery target limit of 64 reached; remaining targets skipped");
                    eligible.resize(js_options.page_attempt_limit);
                }
                for (const auto index : eligible) {
                    auto& r = results[index];
                    const auto& observation = r.http_observations.back();
                    const auto url = observation.effective_url.empty() ? observation.requested_url : observation.effective_url;
                    if (!url.empty()) js_targets.push_back({url, std::move(r.js_html)});
                }
            }
            std::cout << BLOOD_RED << "  [*] JS targets: " << WHITE << js_targets.size() << "\n" << RESET;
        }
    }
    if (features.js && !js_targets.empty() && !dns_stopped && !g_cancel_token.cancelled) {
        print_section("JS SCRAPING");
        const auto js_result = scrape_js_subdomains(js_targets, scan_domain, js_options,
            [&](const SubdomainJsProgress& progress) {
                std::lock_guard<std::mutex> lock(g_print_mtx);
                std::cout << "  [js] pages=" << progress.pages_processed << '/' << js_options.page_limit
                          << " attempts=" << progress.pages_attempted << '/' << js_options.page_attempt_limit
                          << " cached=" << progress.cached_pages << " scripts=" << progress.scripts_completed
                          << '/' << progress.scripts_total << " candidates=" << progress.candidates
                          << " page_downloads_ok=" << progress.page_downloads_ok
                          << " page_downloads_failed=" << progress.page_downloads_failed
                          << " script_downloads_ok=" << progress.script_downloads_ok
                          << " script_downloads_failed=" << progress.script_downloads_failed
                          << (progress.budget_exhausted ? " budget exhausted" : "") << '\n' << std::flush;
            });
        std::vector<std::string> new_js;
        for (const auto& s : js_result.names) {
            if (dns_stopped || g_cancel_token.cancelled) break;
            std::lock_guard<std::mutex> lock(state_mtx);
            const auto existing = result_indices.find(s);
            if (existing != result_indices.end()) {
                auto& result = results.at(existing->second);
                add_source(result, "js");
                std::lock_guard<std::mutex> report_lock(g_result_mtx);
                report_rows(result).at(result.report_index) = entry_from_result(result);
                report_revision.fetch_add(1, std::memory_order_relaxed);
            } else {
                // An independent JS observation is eligible even after generated-name suppression.
                new_js.push_back(s);
            }
        }
        std::cout << BLOOD_RED << "  [*] " << WHITE << new_js.size()
                  << BLOOD_RED << " new JS candidates resolving...\n" << RESET;
        if (!new_js.empty()) {
            int total_batches = ((int)new_js.size() + DNS_BATCH_SIZE - 1) / DNS_BATCH_SIZE;
            for (int bs=0; bs<(int)new_js.size() && !dns_stopped && !g_cancel_token.cancelled; bs+=DNS_BATCH_SIZE) {
                int be = std::min(bs+DNS_BATCH_SIZE, (int)new_js.size());
                int batch_index = bs / DNS_BATCH_SIZE + 1;
                std::vector<std::string> batch(new_js.begin()+bs, new_js.begin()+be);
                {
                    std::lock_guard<std::mutex> lk(g_print_mtx);
                    std::cout << BLOOD_RED << "  [js-dns] batch " << WHITE << batch_index
                              << BLOOD_RED << "/" << WHITE << total_batches
                              << BLOOD_RED << " size=" << WHITE << batch.size()
                              << BLOOD_RED << " started...\n" << RESET << std::flush;
                }
                auto batch_start = std::chrono::steady_clock::now();
                resolve_and_queue_batch(batch, "js", false, "");
                auto elapsed = std::chrono::steady_clock::now() - batch_start;
                size_t pipe_size = http_pipe.size();
                size_t found_size = current_found_size();
                {
                    std::lock_guard<std::mutex> lk(g_print_mtx);
                    std::cout << BLOOD_RED << "  [js-dns] batch " << WHITE << batch_index
                              << BLOOD_RED << "/" << WHITE << total_batches
                              << BLOOD_RED << " size=" << WHITE << batch.size()
                              << BLOOD_RED << " done elapsed=" << WHITE << format_elapsed_seconds(elapsed)
                              << BLOOD_RED << "s pipe=" << WHITE << pipe_size
                              << BLOOD_RED << " found=" << WHITE << found_size << "\n" << RESET;
                }
                maybe_write_checkpoint(false, "js-batch");
            }
        }
    }

    publish_dns_stats();
    maybe_write_checkpoint(true, "dns-complete");
    {
        std::lock_guard<std::mutex> print_lock(g_print_mtx);
        std::cout << "\n" << BLOOD_RED << "  [*] DNS done. Waiting for "
                  << http_pipe.size() << " pending enrichments...\n" << RESET;
    }
    wait_enrichment_idle(true);
    for (auto& t : http_threads) t.join();

    std::size_t http_complete = 0;
    std::size_t http_truncated_headers = 0;
    std::size_t http_truncated_body = 0;
    std::size_t http_partial_transfer = 0;
    std::size_t http_no_response = 0;
    for (const auto& r : results) {
        if (r.dns_status != "resolved" || r.http_observations.empty()) continue;
        const auto& last = r.http_observations.back();
        const bool timed_out = last.timed_out || last.transport_code == CURLE_OPERATION_TIMEDOUT;
        if (last.truncated && !last.headers_complete && !timed_out) {
            ++http_truncated_headers;
        } else if (last.http_code <= 0) {
            ++http_no_response;
        } else if (last.truncated) {
            ++http_truncated_body;
        } else if (!last.headers_complete || !last.body_complete) {
            ++http_partial_transfer;
        } else {
            ++http_complete;
        }
    }
    if (http_truncated_headers > 0)
        subdomain_warning("HTTP enrichment reached the 64 KiB header capture limit on " +
            std::to_string(http_truncated_headers) +
            " host(s); incomplete header blocks and body-based metadata were skipped");
    if (http_truncated_body > 0)
        subdomain_warning("HTTP enrichment reached the 50000-byte body capture limit on " +
            std::to_string(http_truncated_body) +
            " host(s); HTTP status was kept, while titles and body-based detection were skipped");
    if (http_partial_transfer > 0)
        subdomain_warning("HTTP enrichment had incomplete transfers after receiving an HTTP status on " +
            std::to_string(http_partial_transfer) +
            " host(s); see http_observations for details");

    if (dns_incomplete)
        subdomain_error("DNS lookup incomplete for " + std::to_string(dns_incomplete) +
            " candidate checks (" + std::to_string(dns_partial) + " with an address, " +
            std::to_string(dns_incomplete - dns_partial) + " without an address before DoH fallback). Example: " +
            dns_failure_example);
    const auto& skipped = dns_stats.skipped_candidates;
    if (skipped.probe_failure)
        subdomain_error("Wildcard DNS checks failed in " + std::to_string(dns_stats.wildcard_scopes.probe_failure) +
            " scope(s) after retries; " + std::to_string(skipped.probe_failure) +
            " generated candidates were skipped without DNS checks. Check resolver connectivity and rerun.");
    if (skipped.wildcard)
        subdomain_warning("Filtered " + std::to_string(skipped.wildcard) +
            " generated candidates matching wildcard DNS; shared-address names may require independent verification");
    if (skipped.inconclusive)
        subdomain_warning("Skipped " + std::to_string(skipped.inconclusive) +
            " generated candidates in scopes with inconsistent wildcard probe answers");
    if (skipped.unprobeable)
        subdomain_warning("Skipped " + std::to_string(skipped.unprobeable) +
            " generated candidates in scopes whose wildcard probes would exceed DNS name limits");
    if (skipped.scope_limit)
        subdomain_warning("Skipped " + std::to_string(skipped.scope_limit) +
            " generated candidates in scopes beyond the 64-scope wildcard budget");
    const auto candidate_count = results.size() - static_cast<std::size_t>(found_count.load());
    if (candidate_count)
        subdomain_warning(std::to_string(candidate_count) +
            " independent DNS observations remain uncertain; see subdomain_candidates and module dns_status fields");

    std::cout << "\n";

    {
        std::lock_guard<std::mutex> lk(state_mtx);
        std::sort(results.begin(), results.end(),
                  [](const SubResult& a, const SubResult& b){ return a.sub < b.sub; });
    }

    print_section("SUMMARY");
    std::cout << "  DNS-resolved names and web responses for the probed root URL.\n";
    if (!features.full_addresses && std::any_of(results.begin(), results.end(), [](const auto& row) {
            return row.dns_status == "resolved" && (row.ips.size() > 1 || row.ipv6.size() > 1);
        }))
        std::cout << "  Addresses: first per family (+N); use --full-addresses to display every address.\n";
    std::cout << "\n" << BLOOD_RED << BOLD
              << "  " << std::left << std::setw(42) << "SUBDOMAIN"
              << std::setw(16) << "IPv4" << std::setw(6) << "v6"
              << std::setw(12) << "HTTP" << std::setw(17) << "WEB OUTCOME" << std::setw(16) << "WAF"
              << std::setw(12) << "TECH" << "TITLE\n"
              << "  " << std::string(129,'-') << "\n" << RESET;

    int cnt_cname=0, cnt_waf=0, cnt_ipv6=0;
    std::array<std::size_t, web_outcome_labels.size()> web_counts{};
    std::map<std::string,int> server_stats, waf_stats, lang_stats, cms_stats, source_stats;

    for (auto& r : results) {
        if (r.dns_status != "resolved") continue;
        std::cout << BLOOD_RED << "  " << WHITE << std::left << std::setw(42) << r.sub;
        if (!r.ips.empty())  std::cout << value_color << std::setw(16) << r.ips[0] << RESET;
        else if (r.ipv4_status == "failed") std::cout << YELLOW << std::setw(16) << "err" << RESET;
        else                 std::cout << DIM << std::setw(16) << "-" << RESET;
        if (!r.ipv6.empty()) { std::cout << value_color << std::setw(6) << "v6" << RESET; cnt_ipv6++; }
        else if (r.ipv6_status == "failed") std::cout << YELLOW << std::setw(6) << "err" << RESET;
        else                   std::cout << DIM << std::setw(6) << "-" << RESET;
        const auto http_summary = OutputWriter::summarize_subdomain_http(r.http_observations, r.http_code);
        if (http_summary.has_status)
            std::cout << value_color << std::setw(12) << http_summary.status_token << RESET;
        else std::cout << DIM << std::setw(12) << "-" << RESET;
        const auto outcome = static_cast<std::size_t>(web_outcome(r));
        ++web_counts[outcome];
        std::cout << std::setw(17) << web_outcome_labels[outcome];
        if (!r.waf.name.empty()) {
            std::string wn=r.waf.name; if(wn.size()>14) wn=wn.substr(0,14);
            std::cout << value_color << std::setw(16) << wn << RESET; cnt_waf++;
        } else { std::cout << DIM << std::setw(16) << "-" << RESET; }
        std::string ts=r.tech.language; if(!r.tech.cms.empty()) ts+="/"+r.tech.cms;
        if (ts.size()>12) ts=ts.substr(0,12);
        std::cout << (ts.empty() ? DIM : value_color) << std::setw(12) << (ts.empty()?"-":ts) << RESET;
        std::cout << WHITE << sanitize(r.title) << RESET;
        if (!http_summary.note.empty())
            std::cout << YELLOW << " " << http_summary.note << RESET;
        std::cout << '\n';
        if (r.ips.size() > 1) print_addresses("IPv4", r.ips);
        if (!r.cname.empty()) { std::cout << "    -> " << value_color << "CNAME: " << r.cname << RESET << "\n"; cnt_cname++; }
        if (!r.ipv6.empty()) print_addresses("IPv6", r.ipv6);
        if (r.ipv4_status == "failed")
            std::cout << "    -> " << YELLOW << "IPv4 lookup failed"
                      << (r.ipv4_error.empty() ? "" : ": " + sanitize_subdomain_text(r.ipv4_error, 120))
                      << RESET << '\n';
        if (r.ipv6_status == "failed")
            std::cout << "    -> " << YELLOW << "IPv6 lookup failed"
                      << (r.ipv6_error.empty() ? "" : ": " + sanitize_subdomain_text(r.ipv6_error, 120))
                      << RESET << '\n';
        if (!r.tech.stack.empty()) { std::cout << "    -> stack: " << value_color; for (auto& s:r.tech.stack) std::cout<<s<<" "; std::cout<<RESET<<"\n"; }
        if (!r.server.empty()) server_stats[r.server]++;
        if (!r.waf.name.empty()) waf_stats[r.waf.name]++;
        if (!r.tech.language.empty()) lang_stats[r.tech.language]++;
        if (!r.tech.cms.empty()) cms_stats[r.tech.cms]++;
        source_stats[r.source]++;
    }

    if (features.service_hints && !g_cancel_token.cancelled) {
        print_section("CNAME SERVICE HINTS");
        std::size_t inspected = 0;
        for (auto& result : results) {
            if (g_cancel_token.cancelled) break;
            if (result.dns_status != "resolved") continue;
            if (result.cname.empty()) continue;
            if (inspected >= 64) { subdomain_warning("CNAME service inspection limit of 64 reached"); break; }
            const auto matched = match_cname_service(result.cname);
            if (!matched) continue;
            const std::string name = dns_response::name_key(result.cname);
            ++inspected;
            const auto answers = dns.resolve_batch_checked({name}, 2, 5000, DNS_TIMEOUT_MS);
            if (g_cancel_token.cancelled) break;
            const auto answer = answers.find(name);
            std::string status = "UNKNOWN";
            if (answer != answers.end()) {
                if (!answer->second.ipv4.empty() || !answer->second.ipv6.empty()) {
                    status = observe_cname_http(result, matched->fingerprints);
                } else if (!answer->second.failed) {
                    status = "DNS_NO_ADDRESS";
                }
            }
            if (g_cancel_token.cancelled || status == "CANCELLED") break;
            {
                std::lock_guard<std::mutex> report_lock(g_result_mtx);
                auto& entry = g_result.subdomains.at(result.report_index);
                entry.cname_service = matched->service;
                entry.cname_service_status = status;
                report_revision.fetch_add(1, std::memory_order_relaxed);
            }
            std::cout << "  " << result.sub << " -> " << value_color << name << RESET
                      << " (" << value_color << matched->service << RESET << "): "
                      << YELLOW << status << RESET << "; manual verification required\n";
            maybe_write_checkpoint(false, "service-hints");
        }
    }

    print_section("STATISTICS");
    const auto& scope_stats = dns_stats.wildcard_scopes;
    const uint64_t uncertain_scopes = scope_stats.probe_failure + scope_stats.inconclusive +
        scope_stats.unprobeable + scope_stats.cancelled;
    std::size_t uncertain_doh = 0;
    std::size_t uncertain_wildcard = 0;
    std::size_t uncertain_scope = 0;
    for (const auto& r : results) {
        if (r.dns_status == "resolved") continue;
        if (!r.doh_fallback.empty()) ++uncertain_doh;
        else if (r.dns_status == "wildcard") ++uncertain_wildcard;
        else ++uncertain_scope;
    }
    const std::string module_status = [&] {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        return OutputWriter::completion_status(g_result, g_cancel_token.cancelled);
    }();
    const auto coverage = OutputWriter::subdomain_coverage(dns_stats, module_status);
    const auto unchecked_skipped = coverage.at("unchecked_candidates").get<uint64_t>();
    const bool coverage_complete = coverage.at("complete").get<bool>();
    std::cout << "  [dns resolved]    " << value_color << found_count.load() << RESET << '\n';
    std::cout << "  [web outcomes]    ";
    for (std::size_t i = 0; i < web_counts.size(); ++i) {
        if (i != 0) std::cout << " | ";
        std::cout << web_outcome_labels[i] << ' ' << web_counts[i];
    }
    std::cout << '\n';
    if (features.http &&
        (http_complete + http_truncated_headers + http_truncated_body +
         http_partial_transfer + http_no_response) > 0) {
        std::cout << "  [http transfers]  complete=" << http_complete
                  << " truncated_headers=" << http_truncated_headers
                  << " truncated_body=" << http_truncated_body
                  << " partial_transfer=" << http_partial_transfer
                  << " no_response=" << http_no_response << '\n';
    }
    std::cout << "  [uncertain names] " << (candidate_count ? YELLOW : DIM) << candidate_count << RESET
              << " (excluded from resolved names";
    if (candidate_count > 0) {
        std::cout << "; doh=" << uncertain_doh
                  << " wildcard=" << uncertain_wildcard
                  << " unverified_scope=" << uncertain_scope
                  << "; saved in subdomain_candidates";
    }
    std::cout << ")\n";
    std::cout << "  [dns coverage]    " << (coverage_complete ? value_color : YELLOW)
              << coverage.at("status").get<std::string>() << RESET << '\n';
    std::cout << "  [dns checked]     " << value_color << dns_checked.load() << RESET << " candidate name checks\n";
    std::cout << "  [dns incomplete]  " << value_color << dns_incomplete << RESET
              << " candidate name checks before DoH (partial=" << dns_partial
              << " no_address=" << (dns_incomplete - dns_partial)
              << " A_failed=" << dns_ipv4_failed
              << " AAAA_failed=" << dns_ipv6_failed << ")\n";
    std::cout << "  [unchecked skipped] " << unchecked_skipped
              << " generated candidates in unverified scopes (probe_failure=" << skipped.probe_failure
              << " inconclusive=" << skipped.inconclusive
              << " unprobeable=" << skipped.unprobeable
              << " scope_limit=" << skipped.scope_limit << ")\n";
    std::cout << BLOOD_RED << "  [wildcard filtered] " << WHITE << skipped.wildcard
              << " generated candidates (confirmed wildcard scopes)\n" << RESET;
    std::cout << "  [wildcard scopes] scopes=" << scope_stats.total
              << " clear=" << scope_stats.clear << " wildcard=" << scope_stats.wildcard
              << " uncertain=" << uncertain_scopes << " limit=" << scope_stats.limit
              << " reached=" << (scope_stats.limit_reached ? "yes" : "no")
              << " probe_failed=" << scope_stats.probe_failure
              << " inconclusive=" << scope_stats.inconclusive
              << " unprobeable=" << scope_stats.unprobeable << '\n';
    std::cout << "  [dns retried]     " << value_color << dns_retry_checks << RESET
              << " candidate names scheduled for retry (batches=" << dns_stats.retry_batches << ")\n";
    std::cout << "  [dns recovered]   " << value_color << dns_recovered << RESET
              << " candidate name checks recovered on retry\n";
    std::cout << "  [dns query ops]   " << value_color << dns_stats.submitted_queries << RESET
              << " A/AAAA queries submitted; transient query failures=" << dns_stats.temporary_failures
              << " (timeouts=" << dns_stats.transient_failures.timeout_queries
              << " servfail=" << dns_stats.transient_failures.servfail_queries
              << " refused=" << dns_stats.transient_failures.refused_queries
              << " other=" << dns_stats.transient_failures.other_queries
              << " deadline=" << dns_stats.transient_failures.deadline_queries
              << " queued_unattempted=" << dns_stats.unattempted_queries << ")\n";
    std::cout << "  [wildcard retry]  " << value_color << dns_stats.wildcard_retries.retry_probes << RESET
              << " probes scheduled for retry (batches=" << dns_stats.wildcard_retries.retry_batches
              << " recovered_probes=" << dns_stats.wildcard_retries.recovered_probes
              << " query_timeouts=" << dns_stats.wildcard_retries.timeout_queries
              << " resolver_errors=" << dns_stats.wildcard_retries.resolver_error_queries
              << " deadlines=" << dns_stats.wildcard_retries.deadline_queries << ")\n";
    std::cout << "  [dns concurrency] adaptive query limit initial=" << dns_stats.concurrency_initial
              << " min=" << dns_stats.concurrency_min
              << " final=" << dns_stats.concurrency_final << '\n';
    std::cout << "  [DoH fallbacks]   " << value_color << doh_used.load() << RESET << '\n';
    std::cout << "  [with CNAME]      " << value_color << cnt_cname << RESET << '\n';
    std::cout << "  [with IPv6]       " << value_color << cnt_ipv6 << RESET << '\n';
    std::cout << "  [WAF signals]     " << value_color << cnt_waf << RESET << '\n';
    std::cout << BLOOD_RED << "  [enrich workers]  " << WHITE << HTTP_WORKERS           << "\n" << RESET;

    auto print_dist=[&](const std::map<std::string,int>& m, const std::string& label){
        if (m.empty()) return;
        std::cout << BLOOD_RED << "\n  [" << WHITE << label << BLOOD_RED << "]\n" << RESET;
        std::vector<std::pair<std::string,int>> v(m.begin(),m.end());
        std::sort(v.begin(),v.end(),[](auto& a,auto& b){return a.second>b.second;});
        for (auto& [k,cnt]:v)
            std::cout << "    " << value_color << std::left << std::setw(30) << k
                      << RESET << value_color << cnt << RESET << '\n';
    };
    print_dist(source_stats,"sources");
    print_dist(waf_stats,"WAF");
    print_dist(lang_stats,"languages");
    print_dist(cms_stats,"CMS");
    print_dist(server_stats,"server distribution");

    maybe_write_checkpoint(true, "module-finished");

    LOG_INFO("subdomain_scan","done domain="+scan_domain
        +" resolved="+std::to_string(found_count.load())
        +" uncertain="+std::to_string(candidate_count)
        +" doh="+std::to_string(doh_used.load())
        +" workers="+std::to_string(HTTP_WORKERS));
}
