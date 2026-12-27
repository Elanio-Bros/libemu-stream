#include "mdns_advertiser.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
inline int closesocket(int s) { return close(s); }
inline int _strnicmp(const char* a, const char* b, size_t n) { return strncasecmp(a, b, n); }
#endif

#include "mdns.h"

namespace emustream {

namespace {

struct MdnsServiceState {
    std::string service;       // "_nvstream._tcp.local."
    std::string service_inst;  // "<name>._nvstream._tcp.local."
    std::string hostname_qual; // "<name>.local."
    struct sockaddr_in addr_ipv4{};
    uint16_t port{ 47989 };
    mdns_record_t record_ptr{};
    mdns_record_t record_srv{};
    mdns_record_t record_a{};
    mdns_record_t record_txt{};
};

std::string to_lower_ascii(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool looks_virtual_name(const std::string& name, const std::string& desc = "") {
    const std::string combined = to_lower_ascii(name + " " + desc);
    static constexpr const char* kVirtualHints[] = {
        "vethernet", "hyper-v", "wsl", "docker", "vmware", "virtualbox",
        "vbox", "loopback", "radmin", "zerotier", "tailscale", "wireguard",
        "openvpn", "tap-windows", "wintun", "hamachi", "nordlynx", "tun",
        "veth", "virbr", "br-", "zt", "wg"
    };
    for (const char* hint : kVirtualHints) {
        if (combined.find(hint) != std::string::npos)
            return true;
    }
    return false;
}

bool is_apipa_or_loopback(const std::string& ip) {
    return ip.empty() || ip == "0.0.0.0" || ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0;
}

#if defined(_WIN32)
std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !wstr[0]) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), needed, nullptr, nullptr);
    return out;
}
#endif

std::string sanitize_dns_label(const std::string& name) {
    std::string out;
    for (char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-') {
            out.push_back(c);
        } else if (c == ' ' || c == '_') {
            out.push_back('-');
        }
    }
    if (out.empty()) out = "EmuStream";
    if (out.size() > 40) out.resize(40);
    return out;
}

int mdns_service_callback(int sock, const struct sockaddr* from, size_t addrlen,
                          mdns_entry_type_t entry, uint16_t query_id, uint16_t rtype,
                          uint16_t rclass, uint32_t /*ttl*/, const void* data, size_t size,
                          size_t name_offset, size_t /*name_length*/, size_t /*record_offset*/,
                          size_t /*record_length*/, void* user_data) {
    if (entry != MDNS_ENTRYTYPE_QUESTION)
        return 0;

    auto* st = static_cast<MdnsServiceState*>(user_data);
    char namebuf[256];
    size_t offset = name_offset;
    mdns_string_t qname = mdns_string_extract(data, size, &offset, namebuf, sizeof(namebuf));

    const char dns_sd[] = "_services._dns-sd._udp.local.";
    char sendbuf[1024];
    uint16_t unicast = (rclass & MDNS_UNICAST_RESPONSE);

    if (qname.length == sizeof(dns_sd) - 1 && _strnicmp(qname.str, dns_sd, qname.length) == 0) {
        if (rtype == MDNS_RECORDTYPE_PTR || rtype == MDNS_RECORDTYPE_ANY) {
            mdns_record_t answer{};
            answer.name.str = dns_sd;
            answer.name.length = sizeof(dns_sd) - 1;
            answer.type = MDNS_RECORDTYPE_PTR;
            answer.data.ptr.name = st->record_ptr.name;
            if (unicast)
                mdns_query_answer_unicast(sock, from, addrlen, sendbuf, sizeof(sendbuf), query_id,
                                          static_cast<mdns_record_type_t>(rtype), qname.str, qname.length, answer, nullptr, 0, nullptr, 0);
            else
                mdns_query_answer_multicast(sock, sendbuf, sizeof(sendbuf), answer, nullptr, 0, nullptr, 0);
        }
        return 0;
    }

    if (qname.length == st->service.size() && _strnicmp(qname.str, st->service.c_str(), qname.length) == 0) {
        if (rtype == MDNS_RECORDTYPE_PTR || rtype == MDNS_RECORDTYPE_ANY) {
            mdns_record_t additional[3] = { st->record_srv, st->record_a, st->record_txt };
            if (unicast)
                mdns_query_answer_unicast(sock, from, addrlen, sendbuf, sizeof(sendbuf), query_id,
                                          static_cast<mdns_record_type_t>(rtype), qname.str, qname.length,
                                          st->record_ptr, nullptr, 0, additional, 3);
            else
                mdns_query_answer_multicast(sock, sendbuf, sizeof(sendbuf), st->record_ptr, nullptr, 0, additional, 3);
        }
        return 0;
    }

    if (qname.length == st->service_inst.size() && _strnicmp(qname.str, st->service_inst.c_str(), qname.length) == 0) {
        if (rtype == MDNS_RECORDTYPE_SRV || rtype == MDNS_RECORDTYPE_ANY) {
            mdns_record_t additional[2] = { st->record_a, st->record_txt };
            if (unicast)
                mdns_query_answer_unicast(sock, from, addrlen, sendbuf, sizeof(sendbuf), query_id,
                                          static_cast<mdns_record_type_t>(rtype), qname.str, qname.length,
                                          st->record_srv, nullptr, 0, additional, 2);
            else
                mdns_query_answer_multicast(sock, sendbuf, sizeof(sendbuf), st->record_srv, nullptr, 0, additional, 2);
        }
        return 0;
    }

    if (qname.length == st->hostname_qual.size() && _strnicmp(qname.str, st->hostname_qual.c_str(), qname.length) == 0) {
        if (rtype == MDNS_RECORDTYPE_A || rtype == MDNS_RECORDTYPE_ANY) {
            if (unicast)
                mdns_query_answer_unicast(sock, from, addrlen, sendbuf, sizeof(sendbuf), query_id,
                                          static_cast<mdns_record_type_t>(rtype), qname.str, qname.length,
                                          st->record_a, nullptr, 0, nullptr, 0);
            else
                mdns_query_answer_multicast(sock, sendbuf, sizeof(sendbuf), st->record_a, nullptr, 0, nullptr, 0);
        }
    }
    return 0;
}

} // namespace

MdnsAdvertiser::~MdnsAdvertiser() {
    stop();
}

bool MdnsAdvertiser::is_specific_ipv4(const std::string& ip) {
    if (ip.empty() || ip == "0.0.0.0")
        return false;
    in_addr addr{};
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1 && addr.s_addr != INADDR_ANY;
}

std::vector<NetworkAdapterInfo> MdnsAdvertiser::list_ipv4_adapters() {
    std::vector<NetworkAdapterInfo> result;

#if defined(_WIN32)
    ULONG buf_len = 16384;
    std::vector<uint8_t> buf(buf_len);
    ULONG rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                    nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    }
    if (rc == NO_ERROR) {
        for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
            if (aa->OperStatus != IfOperStatusUp)
                continue;
            if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK || aa->IfType == IF_TYPE_TUNNEL)
                continue;

            std::string friendly = wide_to_utf8(aa->FriendlyName);
            std::string desc = wide_to_utf8(aa->Description);
            if (friendly.empty()) friendly = desc.empty() ? "Network Adapter" : desc;

            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET)
                    continue;
                auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                char ip_buf[64]{};
                if (!inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf)))
                    continue;
                std::string ip(ip_buf);
                if (is_apipa_or_loopback(ip))
                    continue;

                NetworkAdapterInfo info;
                info.ipv4 = ip;
                info.name = friendly;
                info.is_virtual = looks_virtual_name(friendly, desc);
                info.label = friendly + " (" + ip + ")";
                result.push_back(std::move(info));
            }
        }
    }
#else
    struct ifaddrs* ifa_list = nullptr;
    if (getifaddrs(&ifa_list) == 0 && ifa_list) {
        for (struct ifaddrs* ifa = ifa_list; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
                continue;
            auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
            char ip_buf[64]{};
            if (!inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf)))
                continue;
            std::string ip(ip_buf);
            if (is_apipa_or_loopback(ip))
                continue;

            std::string ifname = ifa->ifa_name ? ifa->ifa_name : "eth";
            NetworkAdapterInfo info;
            info.ipv4 = ip;
            info.name = ifname;
            info.is_virtual = looks_virtual_name(ifname);
            info.label = ifname + " (" + ip + ")";
            result.push_back(std::move(info));
        }
        freeifaddrs(ifa_list);
    }
#endif

    // Physical adapters first, then virtual adapters; preserve OS order within each group
    std::stable_sort(result.begin(), result.end(), [](const NetworkAdapterInfo& a, const NetworkAdapterInfo& b) {
        return static_cast<int>(a.is_virtual) < static_cast<int>(b.is_virtual);
    });
    return result;
}

std::string MdnsAdvertiser::detect_local_ipv4(const std::string& preferred_bind_ip) {
    if (is_specific_ipv4(preferred_bind_ip))
        return preferred_bind_ip;

    auto adapters = list_ipv4_adapters();

    // Try UDP route probe first; accept it immediately if it belongs to a non-virtual adapter
    std::string routed_ip;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s != INVALID_SOCKET) {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        inet_pton(AF_INET, "8.8.8.8", &dst.sin_addr);
        if (connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
            sockaddr_in local{};
            socklen_t len = sizeof(local);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&local), &len) == 0) {
                char buf[64]{};
                if (inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf))) {
                    std::string candidate(buf);
                    if (!is_apipa_or_loopback(candidate))
                        routed_ip = candidate;
                }
            }
        }
        closesocket(s);
    }

    if (!routed_ip.empty()) {
        for (const auto& a : adapters) {
            if (a.ipv4 == routed_ip && !a.is_virtual)
                return routed_ip;
        }
    }

    // Prefer first physical adapter (works even on offline LAN / hotspot / direct tether!)
    for (const auto& a : adapters) {
        if (!a.is_virtual)
            return a.ipv4;
    }

    if (!routed_ip.empty())
        return routed_ip;
    if (!adapters.empty())
        return adapters.front().ipv4;
    return "127.0.0.1";
}

bool MdnsAdvertiser::start(const std::string& host_name, uint16_t http_port, const std::string& bind_ip) {
    if (m_running.exchange(true))
        return true;
    m_host_name = host_name.empty() ? "EmuStream" : host_name;
    m_http_port = http_port;
    m_bind_ip = is_specific_ipv4(bind_ip) ? bind_ip : "";
    m_thread = std::thread(&MdnsAdvertiser::thread_func, this);
    return true;
}

void MdnsAdvertiser::stop() {
    if (!m_running.exchange(false))
        return;
    if (m_thread.joinable())
        m_thread.join();
}

void MdnsAdvertiser::thread_func() {
    std::string local_ip = detect_local_ipv4(m_bind_ip);

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(MDNS_PORT);
    if (is_specific_ipv4(m_bind_ip)) {
        inet_pton(AF_INET, m_bind_ip.c_str(), &bind_addr.sin_addr);
    } else {
        bind_addr.sin_addr.s_addr = INADDR_ANY;
    }

    int sock = mdns_socket_open_ipv4(&bind_addr);
    if (sock < 0 && is_specific_ipv4(m_bind_ip)) {
        // Fallback to INADDR_ANY while still setting IP_MULTICAST_IF if specific bind failed
        bind_addr.sin_addr.s_addr = INADDR_ANY;
        sock = mdns_socket_open_ipv4(&bind_addr);
        if (sock >= 0) {
            in_addr mif{};
            inet_pton(AF_INET, m_bind_ip.c_str(), &mif);
            setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char*>(&mif), sizeof(mif));
        }
    }
    if (sock < 0)
        return;

    MdnsServiceState st{};
    std::string label = sanitize_dns_label(m_host_name);
    st.service = "_nvstream._tcp.local.";
    st.service_inst = label + "._nvstream._tcp.local.";
    st.hostname_qual = label + ".local.";
    st.port = m_http_port;

    st.addr_ipv4.sin_family = AF_INET;
    st.addr_ipv4.sin_port = htons(m_http_port);
    inet_pton(AF_INET, local_ip.c_str(), &st.addr_ipv4.sin_addr);

    st.record_ptr.name = { st.service.c_str(), st.service.size() };
    st.record_ptr.type = MDNS_RECORDTYPE_PTR;
    st.record_ptr.data.ptr.name = { st.service_inst.c_str(), st.service_inst.size() };
    st.record_ptr.rclass = MDNS_CLASS_IN;
    st.record_ptr.ttl = 120;

    st.record_srv.name = { st.service_inst.c_str(), st.service_inst.size() };
    st.record_srv.type = MDNS_RECORDTYPE_SRV;
    st.record_srv.data.srv.priority = 0;
    st.record_srv.data.srv.weight = 0;
    st.record_srv.data.srv.port = m_http_port;
    st.record_srv.data.srv.name = { st.hostname_qual.c_str(), st.hostname_qual.size() };
    st.record_srv.rclass = MDNS_CLASS_IN;
    st.record_srv.ttl = 120;

    st.record_a.name = { st.hostname_qual.c_str(), st.hostname_qual.size() };
    st.record_a.type = MDNS_RECORDTYPE_A;
    st.record_a.data.a.addr = st.addr_ipv4;
    st.record_a.rclass = MDNS_CLASS_IN;
    st.record_a.ttl = 120;

    static const char kTxtKey[] = "ver";
    static const char kTxtVal[] = "1";
    st.record_txt.name = { st.service_inst.c_str(), st.service_inst.size() };
    st.record_txt.type = MDNS_RECORDTYPE_TXT;
    st.record_txt.data.txt.key = { kTxtKey, sizeof(kTxtKey) - 1 };
    st.record_txt.data.txt.value = { kTxtVal, sizeof(kTxtVal) - 1 };
    st.record_txt.rclass = MDNS_CLASS_IN;
    st.record_txt.ttl = 120;

    // Initial multicast announcement so Moonlight discovers immediately
    char ann_buf[1024];
    mdns_record_t additional[3] = { st.record_srv, st.record_a, st.record_txt };
    mdns_announce_multicast(sock, ann_buf, sizeof(ann_buf), st.record_ptr, nullptr, 0, additional, 3);

    char recv_buf[2048];
    auto last_announce = std::chrono::steady_clock::now();

    while (m_running.load(std::memory_order_acquire)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200000; // 200ms
        int res = select(sock + 1, &rfds, nullptr, nullptr, &tv);
        if (res > 0) {
            mdns_socket_listen(sock, recv_buf, sizeof(recv_buf), mdns_service_callback, &st);
        }
        auto now = std::chrono::steady_clock::now();
        if (now - last_announce > std::chrono::seconds(15)) {
            mdns_announce_multicast(sock, ann_buf, sizeof(ann_buf), st.record_ptr, nullptr, 0, additional, 3);
            last_announce = now;
        }
    }

    mdns_goodbye_multicast(sock, ann_buf, sizeof(ann_buf), st.record_ptr, nullptr, 0, additional, 3);
    mdns_socket_close(sock);
}

} // namespace emustream
