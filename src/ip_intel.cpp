#include "../include/dark_nexus.hpp"
#include "../include/port_enrich.hpp"
#include "../include/port_probe.hpp"
#include "../include/security.hpp"
#include "process.hpp"
#include <cctype>

namespace {

bool is_public_ipv4_for_dnsbl(const std::string& ip, std::string& reversed_out) {
    in_addr a4{};
    if (!InputGuard::is_valid_ipv4(ip) || inet_pton(AF_INET, ip.c_str(), &a4) != 1) return false;
    const uint32_t h = ntohl(a4.s_addr);
    if (!InputGuard::is_public_ipv4_host_order(h)) return false;
    reversed_out = std::to_string(h & 0xFFU) + "." +
                   std::to_string((h >> 8U) & 0xFFU) + "." +
                   std::to_string((h >> 16U) & 0xFFU) + "." +
                   std::to_string((h >> 24U) & 0xFFU);
    return true;
}

} // namespace

void ip_intel(const std::string& ip) {
    if (port_is_cancelled()) return;
    print_header("IP INTELLIGENCE // " + sanitize(ip));
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        if (g_result.target.empty()) g_result.target = ip;
        if (g_result.resolved_ip.empty()) g_result.resolved_ip = ip;
        if (g_result.start_time.empty()) g_result.start_time = now_str();
    }

    print_section("GEOLOCATION");
    if (!InputGuard::is_valid_ipv4(ip) && !InputGuard::is_valid_ipv6(ip)) {
        std::cout << BLOOD_RED << "  invalid ip\n" << RESET;
        return;
    }
    if (port_is_cancelled()) return;
    const bool public_ip = InputGuard::is_public_ip(ip);
    std::string body;
    if (!public_ip) {
        std::cout << BLOOD_RED << "  skipped (loopback/private/reserved IP; no external lookup)\n" << RESET;
    } else {
        std::cout << BLOOD_RED << "  fetching...\n" << RESET;
        body = safe_curl("http://ip-api.com/json/" + ip + "?fields=...");
    }
    if (port_is_cancelled()) return;

    if(!body.empty()){
        auto g=[&](const std::string& k){return json_val(body,k);};
        if(g("status")!="fail"){
            print_row("ip",      g("query").empty()?ip:g("query"));
            print_row("country", g("country")+" ("+g("countryCode")+")");
            print_row("region",  g("regionName"));
            print_row("city",    g("city"));
            print_row("zip",     g("zip"));
            print_row("coords",  g("lat")+", "+g("lon"));
            print_row("timezone",g("timezone"));
            print_section("NETWORK");
            print_row("isp",     g("isp"));
            print_row("org",     g("org"));
            print_row("as",      g("as"));
            print_row("as name", g("asname"));
            print_row("hostname",g("reverse"));
            print_section("FLAGS");
            auto proxy=g("proxy"), hosting=g("hosting"), mobile=g("mobile");
            std::cout<<BLOOD_RED<<"  [proxy/vpn]    "<<WHITE<<(proxy=="true"?"YES  detected":"no")<<"\n";
            std::cout<<BLOOD_RED<<"  [hosting/dc]   "<<WHITE<<(hosting=="true"?"yes - datacenter":"no - residential")<<"\n";
            std::cout<<BLOOD_RED<<"  [mobile]       "<<WHITE<<(mobile=="true"?"yes":"no")<<"\n";

            {
                std::lock_guard<std::mutex> lk(g_result_mtx);
                g_result.geo_country = sanitize(g("country"));
                g_result.geo_city = sanitize(g("city"));
                g_result.geo_isp = sanitize(g("isp"));
                g_result.geo_as = sanitize(g("as"));
                g_result.proxy = (proxy == "true");
                g_result.hosting = (hosting == "true");
            }

            const std::string clean_lat = sanitize(g("lat"));
            const std::string clean_lon = sanitize(g("lon"));
            if (!clean_lat.empty()) {
                std::cout << "\n" << BLOOD_RED << "  map: " << WHITE
                          << "https://maps.google.com/?q=" << clean_lat << "," << clean_lon
                          << "\n" << RESET;
            }
        }
    }

    if (port_is_cancelled()) return;
    print_section("REVERSE DNS");
    auto rdns=safe_exec({"host",ip},5);
    if (port_is_cancelled()) return;
    if (rdns.empty()) {
        std::cout << BLOOD_RED << "  none\n" << RESET;
    } else {
        std::istringstream ss(rdns);
        std::string l;
        bool printed = false;
        while (std::getline(ss, l)) {
            if (!l.empty() && l.back() == '\r') l.pop_back();
            const std::string clean_l = sanitize(l);
            if (!clean_l.empty()) {
                std::cout << WHITE << clean_l << RESET << "\n";
                printed = true;
            }
        }
        if (!printed) std::cout << BLOOD_RED << "  none\n" << RESET;
    }

    if (port_is_cancelled()) return;
    print_section("ASN / BGP");
    auto bgp = public_ip ? safe_exec({"whois","-h","whois.radb.net",ip},8) : std::string{};
    if (port_is_cancelled()) return;
    if (!public_ip) {
        std::cout << BLOOD_RED << "  skipped (non-public IP)\n" << RESET;
    } else if(bgp.empty()){std::cout<<BLOOD_RED<<"  no bgp info\n"<<RESET;}
    else{
        std::istringstream ss(bgp); std::string line; int c=0;
        while(std::getline(ss,line)&&c<6){
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if(line.find("route:")!=std::string::npos||line.find("origin:")!=std::string::npos||line.find("descr:")!=std::string::npos){
                auto col=line.find(':');
                if(col!=std::string::npos)
                    std::cout<<BLOOD_RED<<"  ["<<std::left<<std::setw(8)<<sanitize_display(line.substr(0,col))<<"] "<<WHITE<<sanitize_display(line.substr(col+1))<<"\n";
                c++;
            }
        }
    }

    if (port_is_cancelled()) return;
    print_section("ABUSE CONTACTS");
    if (!public_ip) {
        std::cout << BLOOD_RED << "  skipped (non-public IP)\n" << RESET;
    }
    auto whois = public_ip ? safe_exec({"whois",ip},10) : std::string{};
    if (port_is_cancelled()) return;
    if(!whois.empty()){
        std::istringstream ss(whois); std::string line; int c=0;
        std::vector<std::string> want={"OrgAbuseEmail","abuse","OrgName","Phone"};
        while(std::getline(ss,line)&&c<8){
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::string ll=line;
            std::transform(ll.begin(), ll.end(), ll.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            for(auto& w:want){
                std::string wl=w;
                std::transform(wl.begin(), wl.end(), wl.begin(),
                               [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
                if(ll.find(wl)!=std::string::npos){
                    auto col=line.find(':');
                    if(col!=std::string::npos)
                        std::cout<<BLOOD_RED<<"  ["<<std::left<<std::setw(16)<<sanitize_display(line.substr(0,col))<<"] "<<WHITE<<sanitize_display(line.substr(col+1))<<RESET<<"\n";
                    c++; break;
                }
            }
        }
    }

    if (port_is_cancelled()) return;
    print_section("BLACKLIST");
    std::string rev;
    if (!is_public_ipv4_for_dnsbl(ip, rev)) {
        std::cout<<BLOOD_RED<<"  skipped (reserved/non-public IP)\n"<<RESET;
    } else {
        std::vector<std::string> lists={"zen.spamhaus.org","bl.spamcop.net","dnsbl.sorbs.net","b.barracudacentral.org"};
        for(auto& bl:lists){
            if (port_is_cancelled()) return;
            std::string hit=resolve(rev+"."+bl);
            if (port_is_cancelled()) return;
            std::cout<<BLOOD_RED<<"  ["<<std::left<<std::setw(28)<<bl<<"] "<<WHITE<<(hit.empty()?"clean":"LISTED")<<RESET<<"\n";
        }
    }

    if (port_is_cancelled()) return;
    print_section("OPEN PORTS (quick)");
    std::vector<int> top={21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,5900,6379,8080,8443,27017};
    std::cout<<BLOOD_RED<<BOLD<<"  PORT        SERVICE         RISK      BANNER\n  "<<std::string(65,'-')<<"\n"<<RESET;
    bool any=false;
    for(int p:top){
        if (port_is_cancelled()) return;
        if (!tcp_probe(ip, p, 600)) {
            if (port_is_cancelled()) return;
            continue;
        }
        any = true;
        const std::string s = svc(p);
        const std::string r_lbl = risk_label(p);
        const std::string b = port_is_cancelled() ? std::string{} : banner(ip, p);
        std::string risk_color = WHITE;
        if (r_lbl == "HIGH") risk_color = BLOOD_RED;
        std::cout<<WHITE<<"  "<<std::left<<std::setw(12)<<p<<std::setw(16)<<s<<risk_color<<std::setw(10)<<r_lbl<<WHITE<<sanitize_display(b, 40U)<<"\n";
        {
            std::lock_guard<std::mutex> lk(g_result_mtx);
            auto oit = std::find_if(g_result.open_ports.begin(), g_result.open_ports.end(),
                                    [p](const std::pair<int, std::string>& cur) { return cur.first == p; });
            if (oit != g_result.open_ports.end()) {
                oit->second = s;
            } else {
                g_result.open_ports.push_back({p, s});
            }

            PortEntry entry;
            entry.port = p; entry.protocol = "tcp"; entry.service = s;
            entry.banner = sanitize(b); entry.risk = r_lbl;
            auto pit = std::find_if(g_result.ports.begin(), g_result.ports.end(),
                                    [p](const PortEntry& cur) { return cur.port == p && cur.protocol == "tcp"; });
            if (pit != g_result.ports.end()) {
                if (!entry.banner.empty() && pit->banner.empty()) {
                    pit->banner = entry.banner;
                }
            } else {
                g_result.ports.push_back(std::move(entry));
            }
        }
        if (port_is_cancelled()) return;
    }
    if(!any) std::cout<<BLOOD_RED<<"  top ports closed\n"<<RESET;

    if (port_is_cancelled()) return;
    if (tcp_probe(ip, 443, 500) && !port_is_cancelled()) {
        print_section("SSL CERTIFICATE");
        std::string target_hint;
        {
            std::lock_guard<std::mutex> lk(g_result_mtx);
            target_hint = g_result.target;
        }
        const std::string sni_host = port_normalize_sni_host(target_hint);
        std::vector<std::string> cert_lines;
        if (port_tls_support_compiled()) {
            const TLSInfo tls = port_inspect_tls(ip, 443, 5000, sni_host);
            if (port_is_cancelled()) return;
            cert_lines = port_format_tls_summary_lines(tls);
        } else {
            const auto args = port_build_openssl_sclient_args(ip, 443, sni_host);
            const ProcessResult res = run_process(args, 10000, &g_cancel_token.cancelled);
            if (port_is_cancelled()) return;
            std::istringstream ss(res.out);
            std::string l;
            while (std::getline(ss, l)) {
                if (!l.empty() && l.back() == '\r') l.pop_back();
                const std::string clean_l = sanitize(l);
                if (clean_l.rfind("subject=", 0) == 0 ||
                    clean_l.rfind("issuer=", 0) == 0 ||
                    clean_l.rfind("notBefore=", 0) == 0 ||
                    clean_l.rfind("notAfter=", 0) == 0 ||
                    clean_l.find("Protocol  :") != std::string::npos ||
                    clean_l.find("Cipher    :") != std::string::npos) {
                    cert_lines.push_back(clean_l);
                }
            }
        }
        if (cert_lines.empty()) {
            std::cout << BLOOD_RED << "  could not fetch cert\n" << RESET;
        } else {
            for (const auto& l : cert_lines) {
                std::cout << WHITE << "  " << sanitize_display(l) << "\n" << RESET;
            }
        }
    }
    LOG_INFO("ip_intel","done target="+ip);
}
