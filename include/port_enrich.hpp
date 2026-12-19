#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <sys/types.h>
#include "port_scan_engine.hpp"

bool port_is_tls_http_port(int port);
bool port_is_http_candidate(int port);
bool port_is_tls_candidate(int port);
int port_service_priority(int port);
std::string port_extract_version(const std::string& banner_raw, int port);
bool port_banner_usable(const std::string& s);
std::string port_format_http_host(const std::string& host);
std::string port_format_http_host(const std::string& host, int port, bool is_tls);
std::string port_normalize_sni_host(const std::string& candidate);
std::string port_resolve_sni_host(const std::string& scan_ip);
std::string port_resolve_sni_host(const std::string& scan_ip,
                                  const std::string& target_hint,
                                  const std::string& ptr_hostname);

std::string port_probe_redis_ping(const std::string& ip, int port, int timeout_ms);
std::string port_probe_mongo_ping(const std::string& ip, int port, int timeout_ms);
std::string port_probe_ssh_banner(const std::string& ip, int port, int timeout_ms);
std::string port_probe_ftp_banner(const std::string& ip, int port, int timeout_ms);
std::string port_probe_smtp_banner(const std::string& ip, int port, int timeout_ms);
std::string port_probe_mysql_banner(const std::string& ip, int port, int timeout_ms);
std::string port_probe_postgres_banner(const std::string& ip, int port, int timeout_ms);
void port_parse_http_response(const std::string& raw, HttpInfo& info);
std::string port_parse_mysql_handshake(const uint8_t* data, size_t len);
std::string port_parse_postgres_response(const uint8_t* data, size_t len);
std::string port_parse_mongo_response(const uint8_t* data, size_t len, uint32_t expected_response_to = 1U);

enum class PortProtoReplyStatus {
    Invalid,
    Partial,
    Refused,
    Confirmed
};

struct PortProtoParseResult {
    PortProtoReplyStatus status = PortProtoReplyStatus::Invalid;
    std::string banner;
};

PortProtoParseResult port_parse_mysql_handshake_status(const uint8_t* data, size_t len);
PortProtoParseResult port_parse_redis_ping_status(std::string_view raw);
PortProtoParseResult port_parse_redis_info_status(std::string_view raw);
PortProtoParseResult port_parse_mongo_response_status(const uint8_t* data,
                                                      size_t len,
                                                      uint32_t expected_response_to = 1U);

bool port_tls_support_compiled();
TLSInfo port_inspect_tls(const std::string& ip, int port, int timeout_ms, const std::string& sni_host);
std::vector<std::string> port_format_tls_summary_lines(const TLSInfo& tls);
std::vector<std::string> port_build_openssl_sclient_args(const std::string& ip, int port,
                                                         const std::string& sni_host);
#ifdef HAVE_OPENSSL
#include <openssl/x509.h>
std::string port_asn1_time_to_string(const ASN1_TIME* t);
void port_populate_tls_cert_fields(TLSInfo& tls, X509* cert);
#endif
bool port_resolve_tls_redirect(const std::string& location,
                               const std::string& base_host,
                               int base_port,
                               const std::string& current_path,
                               std::string& next_path_out);
TlsHttpResult port_probe_tls_http(const std::string& ip, int port, int timeout_ms,
                                  const std::string& sni_host, int max_redirects);
HttpInfo port_probe_http(const std::string& ip, int port, int timeout_ms, bool aggressive,
                         const std::string& host_header);

struct PortHttpStreamOps {
    virtual ~PortHttpStreamOps() = default;
    virtual PortWaitStatus wait_readable(short& revents_out) = 0;
    virtual ssize_t recv_bytes(char* buf, size_t max_len, int& err_out) = 0;
};

void port_collect_http_main_response(PortHttpStreamOps& stream,
                                     HttpInfo& info,
                                     bool* allow_aggressive_paths_out = nullptr);
bool port_collect_http_path_response(const std::string& path,
                                     PortHttpStreamOps& stream,
                                     HttpInfo& info);

void print_port_http_enrichment(const HttpInfo& http);
void print_port_powered_by_line(const HttpInfo& http);
void print_port_stack_disclosures(const ScanResults& r);
void print_port_tls_enrichment(const TLSInfo& tls);
