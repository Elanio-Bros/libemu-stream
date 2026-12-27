#include "nvhttp_server.h"
#include "mdns_advertiser.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
inline void close_sock(intptr_t s) { if (s >= 0) closesocket(static_cast<SOCKET>(s)); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
inline int closesocket(int s) { return close(s); }
inline void close_sock(intptr_t s) { if (s >= 0) close(static_cast<int>(s)); }
#endif

#include <openssl/err.h>

namespace emustream {

namespace {

// Minimal valid 1x1 blue PNG for /appasset
static const uint8_t kPlaceholderPng[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
    0x54, 0x08, 0xD7, 0x63, 0x60, 0x98, 0xF8, 0x0F,
    0x00, 0x01, 0x04, 0x01, 0x02, 0x1A, 0x9F, 0x0C,
    0x61, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82
};

std::string xml_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            auto bytes = crypto::hex_decode(s.substr(i + 1, 2));
            if (bytes.size() == 1) {
                out.push_back(static_cast<char>(bytes[0]));
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

void parse_http_request_line(const std::string& req, std::string& out_path,
                             std::unordered_map<std::string, std::string>& out_query) {
    out_path.clear();
    out_query.clear();
    auto line_end = req.find("\r\n");
    std::string line = (line_end != std::string::npos) ? req.substr(0, line_end) : req;
    auto sp1 = line.find(' ');
    if (sp1 == std::string::npos) return;
    auto sp2 = line.find(' ', sp1 + 1);
    std::string target = (sp2 != std::string::npos) ? line.substr(sp1 + 1, sp2 - sp1 - 1) : line.substr(sp1 + 1);

    auto qpos = target.find('?');
    if (qpos == std::string::npos) {
        out_path = target;
        return;
    }
    out_path = target.substr(0, qpos);
    std::string qs = target.substr(qpos + 1);
    size_t pos = 0;
    while (pos < qs.size()) {
        auto amp = qs.find('&', pos);
        std::string pair = (amp == std::string::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
        auto eq = pair.find('=');
        if (eq != std::string::npos) {
            out_query[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
        } else if (!pair.empty()) {
            out_query[url_decode(pair)] = "";
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
}

std::string get_local_ip_for_sock(intptr_t sock) {
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    if (getsockname(static_cast<SOCKET>(sock), reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        char buf[64]{};
        if (inet_ntop(AF_INET, &addr.sin_addr, buf, sizeof(buf))) {
            if (std::string(buf) != "0.0.0.0")
                return std::string(buf);
        }
    }
    return MdnsAdvertiser::detect_local_ipv4();
}

intptr_t create_listen_socket(uint16_t port, const std::string& bind_ip) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
#if defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&yes), sizeof(yes));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (MdnsAdvertiser::is_specific_ipv4(bind_ip)) {
        inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr);
    } else {
        addr.sin_addr.s_addr = INADDR_ANY;
    }
    addr.sin_port = htons(port);
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 16) != 0) {
        closesocket(s);
        return -1;
    }
    return static_cast<intptr_t>(s);
}

std::string build_http_response(const std::string& body, const std::string& content_type, int code = 200) {
    std::ostringstream ss;
    ss << "HTTP/1.1 " << code << (code == 200 ? " OK" : " ERROR") << "\r\n"
       << "Content-Type: " << content_type << "\r\n"
       << "Content-Length: " << body.size() << "\r\n"
       << "Connection: close\r\n\r\n";
    std::string hdr = ss.str();
    hdr.append(body);
    return hdr;
}

} // namespace

NvHttpServer::~NvHttpServer() {
    stop();
}

int NvHttpServer::ssl_verify_cb(int /*preverify_ok*/, X509_STORE_CTX* /*ctx*/) {
    // Accept self-signed/expired client certs during TLS handshake; we verify exact X509 match afterwards.
    return 1;
}

bool NvHttpServer::start(const std::string& host_name,
                         const std::string& app_name,
                         const std::string& state_dir,
                         const std::string& bind_ip,
                         uint16_t http_port,
                         uint16_t https_port,
                         uint16_t rtsp_port,
                         uint32_t default_width,
                         uint32_t default_height,
                         bool hevc_supported,
                         LogFn on_log,
                         PairingStateFn on_pairing_state,
                         LaunchFn on_launch,
                         CancelFn on_cancel,
                         IsStreamingFn is_streaming) {
    if (m_running.exchange(true))
        return true;

    m_host_name = host_name.empty() ? "EmuStream" : host_name;
    m_app_name = app_name.empty() ? m_host_name : app_name;
    m_state_dir = state_dir;
    m_bind_ip = MdnsAdvertiser::is_specific_ipv4(bind_ip) ? bind_ip : "";
    m_http_port = http_port;
    m_https_port = https_port;
    m_rtsp_port = rtsp_port;
    m_default_width = (default_width >= 128) ? default_width : 854u;
    m_default_height = (default_height >= 128) ? default_height : 480u;
    m_hevc_supported = hevc_supported;
    m_on_log = std::move(on_log);
    m_on_pairing_state = std::move(on_pairing_state);
    m_on_launch = std::move(on_launch);
    m_on_cancel = std::move(on_cancel);
    m_is_streaming = std::move(is_streaming);

    if (!crypto::load_or_generate_credentials(m_state_dir, m_creds)) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "Failed to load/generate server TLS credentials");
        m_running = false;
        return false;
    }

    {
        std::lock_guard lock(m_clients_mtx);
        crypto::load_paired_clients(m_state_dir, m_creds.unique_id, m_clients);
    }

    m_ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!m_ssl_ctx) {
        m_running = false;
        return false;
    }

    X509* server_cert = crypto::parse_x509_pem(m_creds.cert_pem);
    EVP_PKEY* server_key = crypto::parse_pkey_pem(m_creds.key_pem);
    bool ssl_ok = (server_cert && server_key &&
                   SSL_CTX_use_certificate(m_ssl_ctx, server_cert) == 1 &&
                   SSL_CTX_use_PrivateKey(m_ssl_ctx, server_key) == 1);
    if (server_cert) X509_free(server_cert);
    if (server_key) EVP_PKEY_free(server_key);
    if (!ssl_ok) {
        SSL_CTX_free(m_ssl_ctx);
        m_ssl_ctx = nullptr;
        m_running = false;
        return false;
    }

    SSL_CTX_set_verify(m_ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, &NvHttpServer::ssl_verify_cb);

    m_http_listen_sock = create_listen_socket(m_http_port, m_bind_ip);
    m_https_listen_sock = create_listen_socket(m_https_port, m_bind_ip);
    if (m_http_listen_sock < 0 || m_https_listen_sock < 0) {
        if (m_on_log) {
            m_on_log(EMU_STREAM_LOG_ERROR,
                "Failed to bind HTTP (" + std::to_string(m_http_port) + ") or HTTPS (" +
                std::to_string(m_https_port) + ") ports. Is Sunshine or another GameStream host running?");
        }
        close_sock(m_http_listen_sock);  m_http_listen_sock = -1;
        close_sock(m_https_listen_sock); m_https_listen_sock = -1;
        SSL_CTX_free(m_ssl_ctx);         m_ssl_ctx = nullptr;
        m_running = false;
        return false;
    }

    m_http_thread = std::thread(&NvHttpServer::accept_loop_http, this);
    m_https_thread = std::thread(&NvHttpServer::accept_loop_https, this);

    if (m_on_log) {
        m_on_log(EMU_STREAM_LOG_INFO,
            "GameStream HTTP:" + std::to_string(m_http_port) +
            " HTTPS:" + std::to_string(m_https_port) +
            " listening (paired clients=" + std::to_string(paired_client_count()) + ")");
    }
    return true;
}

void NvHttpServer::stop() {
    if (!m_running.exchange(false))
        return;

    // Wake any pending PIN waiters
    {
        std::lock_guard lock(m_pair_mtx);
        for (auto& [id, pp] : m_pending_pairs) {
            std::lock_guard lk(pp->cv_mtx);
            pp->pin_cancelled = true;
            pp->cv.notify_all();
        }
        m_pending_pairs.clear();
    }

    close_sock(m_http_listen_sock);  m_http_listen_sock = -1;
    close_sock(m_https_listen_sock); m_https_listen_sock = -1;

    if (m_http_thread.joinable())  m_http_thread.join();
    if (m_https_thread.joinable()) m_https_thread.join();

    if (m_ssl_ctx) {
        SSL_CTX_free(m_ssl_ctx);
        m_ssl_ctx = nullptr;
    }
}

uint32_t NvHttpServer::paired_client_count() const {
    std::lock_guard lock(m_clients_mtx);
    return static_cast<uint32_t>(m_clients.size());
}

int32_t NvHttpServer::unpair_all() {
    {
        std::lock_guard lock(m_clients_mtx);
        m_clients.clear();
        crypto::save_paired_clients(m_state_dir, m_creds.unique_id, m_clients);
    }
    if (m_on_pairing_state) m_on_pairing_state(false, 0, "");
    if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Unpaired all Moonlight clients");
    return EMU_STREAM_OK;
}

int32_t NvHttpServer::submit_pairing_pin(const std::string& pin) {
    if (pin.size() != 4 || !std::all_of(pin.begin(), pin.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
        return EMU_STREAM_ERR_INVALID_ARG;

    std::shared_ptr<PendingPair> target;
    {
        std::lock_guard lock(m_pair_mtx);
        for (auto& [uid, pp] : m_pending_pairs) {
            if (pp->phase == 0 && !pp->pin_ready) {
                target = pp;
                break;
            }
        }
    }

    if (!target) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_WARN, "SubmitPairingPin: no client is currently waiting for a PIN");
        return EMU_STREAM_ERR_PAIRING_FAILED;
    }

    auto salt_bytes = crypto::hex_decode(target->salt_hex);
    if (salt_bytes.size() < 16)
        return EMU_STREAM_ERR_PAIRING_FAILED;

    std::array<uint8_t, 16> salt{};
    std::memcpy(salt.data(), salt_bytes.data(), 16);

    {
        std::lock_guard lk(target->cv_mtx);
        target->aes_key = crypto::gen_pairing_aes_key(salt, pin);
        target->pin_ready = true;
    }
    target->cv.notify_all();
    if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "PIN submitted for pairing client '" + target->device_name + "'");
    return EMU_STREAM_OK;
}

bool NvHttpServer::verify_paired_x509(X509* cert, std::string& out_name) {
    if (!cert) return false;
    std::lock_guard lock(m_clients_mtx);
    for (const auto& c : m_clients) {
        X509* stored = crypto::parse_x509_pem(c.cert_pem);
        if (!stored) continue;
        bool match = (X509_cmp(stored, cert) == 0);
        X509_free(stored);
        if (match) {
            out_name = c.name;
            return true;
        }
    }
    return false;
}

void NvHttpServer::accept_loop_http() {
    while (m_running.load(std::memory_order_acquire)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<SOCKET>(m_http_listen_sock), &rfds);
        timeval tv{ 0, 200000 };
        if (select(static_cast<int>(m_http_listen_sock) + 1, &rfds, nullptr, nullptr, &tv) <= 0)
            continue;

        sockaddr_in cli{};
        socklen_t clilen = sizeof(cli);
        SOCKET client = accept(static_cast<SOCKET>(m_http_listen_sock), reinterpret_cast<sockaddr*>(&cli), &clilen);
        if (client == INVALID_SOCKET)
            continue;
        // Handle each HTTP connection in a detached worker so /pair?phrase=getservercert can wait for PIN without blocking /serverinfo
        std::thread([this, c = static_cast<intptr_t>(client)]() {
            handle_http_client(c);
        }).detach();
    }
}

void NvHttpServer::accept_loop_https() {
    while (m_running.load(std::memory_order_acquire)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<SOCKET>(m_https_listen_sock), &rfds);
        timeval tv{ 0, 200000 };
        if (select(static_cast<int>(m_https_listen_sock) + 1, &rfds, nullptr, nullptr, &tv) <= 0)
            continue;

        sockaddr_in cli{};
        socklen_t clilen = sizeof(cli);
        SOCKET client = accept(static_cast<SOCKET>(m_https_listen_sock), reinterpret_cast<sockaddr*>(&cli), &clilen);
        if (client == INVALID_SOCKET)
            continue;
        std::thread([this, c = static_cast<intptr_t>(client)]() {
            handle_https_client(c);
        }).detach();
    }
}

void NvHttpServer::handle_http_client(intptr_t sock) {
#if defined(_WIN32)
    DWORD timeout = 5000;
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#endif
    std::string req;
    char buf[4096];
    while (req.find("\r\n\r\n") == std::string::npos && req.size() < 65536) {
        int n = recv(static_cast<SOCKET>(sock), buf, sizeof(buf), 0);
        if (n <= 0) break;
        req.append(buf, static_cast<size_t>(n));
    }
    if (!req.empty()) {
        std::string path;
        std::unordered_map<std::string, std::string> query;
        parse_http_request_line(req, path, query);
        bool is_bin = false;
        std::string ctype = "application/xml";
        std::string body = route_request(false, path, query, get_local_ip_for_sock(sock), "", is_bin, ctype);
        std::string resp = build_http_response(body, ctype, 200);
        send(static_cast<SOCKET>(sock), resp.data(), static_cast<int>(resp.size()), 0);
    }
    close_sock(sock);
}

void NvHttpServer::handle_https_client(intptr_t sock) {
#if defined(_WIN32)
    DWORD timeout = 5000;
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#endif
    SSL* ssl = SSL_new(m_ssl_ctx);
    if (!ssl) {
        close_sock(sock);
        return;
    }
    SSL_set_fd(ssl, static_cast<int>(sock));
    if (SSL_accept(ssl) == 1) {
        X509* peer_cert = SSL_get1_peer_certificate(ssl);
        std::string client_name;
        bool authorized = verify_paired_x509(peer_cert, client_name);
        if (peer_cert) X509_free(peer_cert);

        if (authorized) {
            std::string req;
            char buf[4096];
            while (req.find("\r\n\r\n") == std::string::npos && req.size() < 65536) {
                int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                req.append(buf, static_cast<size_t>(n));
            }
            if (!req.empty()) {
                std::string path;
                std::unordered_map<std::string, std::string> query;
                parse_http_request_line(req, path, query);
                bool is_bin = false;
                std::string ctype = "application/xml";
                std::string body = route_request(true, path, query, get_local_ip_for_sock(sock), client_name, is_bin, ctype);
                std::string resp = build_http_response(body, ctype, 200);
                SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
            }
        } else {
            std::string body = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"401\" status_message=\"Unauthorized\"/>";
            std::string resp = build_http_response(body, "application/xml", 401);
            SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
        }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close_sock(sock);
}

std::string NvHttpServer::route_request(bool is_https, const std::string& path,
                                        const std::unordered_map<std::string, std::string>& query,
                                        const std::string& local_ip,
                                        const std::string& client_name,
                                        bool& out_is_binary,
                                        std::string& out_content_type) {
    out_is_binary = false;
    out_content_type = "application/xml";

    if (path == "/serverinfo") return handle_serverinfo(is_https, query, local_ip);
    if (path == "/pair")       return handle_pair(is_https, query);
    if (path == "/unpair")     return handle_unpair(query);
    if (is_https) {
        if (path == "/applist")  return handle_applist();
        if (path == "/launch")   return handle_launch_or_resume(false, query, local_ip, client_name);
        if (path == "/resume")   return handle_launch_or_resume(true, query, local_ip, client_name);
        if (path == "/cancel")   return handle_cancel();
        if (path == "/appasset") {
            out_is_binary = true;
            out_content_type = "image/png";
            return std::string(reinterpret_cast<const char*>(kPlaceholderPng), sizeof(kPlaceholderPng));
        }
    }
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"404\"/>";
}

std::string NvHttpServer::handle_serverinfo(bool is_https,
                                            const std::unordered_map<std::string, std::string>& query,
                                            const std::string& local_ip) {
    int pair_status = is_https ? 1 : 0;
    bool streaming = m_is_streaming ? m_is_streaming() : false;
    int current_game = streaming ? 1 : 0;

    const std::string reported_ip = MdnsAdvertiser::is_specific_ipv4(m_bind_ip) ? m_bind_ip : local_ip;
    const uint32_t codec_modes = m_hevc_supported ? 259u : 3u; // SCM_H264 (3) | SCM_HEVC (0x100)
    const uint32_t max_hevc_luma = m_hevc_supported ? 1869449984u : 0u;

    std::ostringstream ss;
    ss << "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
       << "<root status_code=\"200\">"
       << "<hostname>" << xml_escape(m_host_name) << "</hostname>"
       << "<appversion>7.1.431.-1</appversion>"
       << "<GfeVersion>3.23.0.74</GfeVersion>"
       << "<uniqueid>" << m_creds.unique_id << "</uniqueid>"
       << "<HttpsPort>" << m_https_port << "</HttpsPort>"
       << "<ExternalPort>" << m_http_port << "</ExternalPort>"
       << "<MaxLumaPixelsHEVC>" << max_hevc_luma << "</MaxLumaPixelsHEVC>"
       << "<mac>00:00:00:00:00:00</mac>"
       << "<LocalIP>" << reported_ip << "</LocalIP>"
       << "<ServerCodecModeSupport>" << codec_modes << "</ServerCodecModeSupport>"
       << "<SupportedDisplayMode>"
       << "<DisplayMode><Width>" << m_default_width << "</Width><Height>" << m_default_height << "</Height><RefreshRate>60</RefreshRate></DisplayMode>"
       << "<DisplayMode><Width>1280</Width><Height>720</Height><RefreshRate>60</RefreshRate></DisplayMode>"
       << "</SupportedDisplayMode>"
       << "<PairStatus>" << pair_status << "</PairStatus>"
       << "<currentgame>" << current_game << "</currentgame>"
       << "<state>" << (streaming ? "SUNSHINE_SERVER_BUSY" : "SUNSHINE_SERVER_FREE") << "</state>"
       << "</root>";
    return ss.str();
}

std::string NvHttpServer::handle_pair(bool is_https, const std::unordered_map<std::string, std::string>& query) {
    auto it_uid = query.find("uniqueid");
    if (it_uid == query.end())
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";

    const std::string& uid = it_uid->second;
    auto it_phrase = query.find("phrase");

    // Phase 5 (HTTPS): pairchallenge
    if (it_phrase != query.end() && it_phrase->second == "pairchallenge") {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired></root>";
    }

    // Phase 1 (HTTP): getservercert -> block waiting for user PIN in Cemu UI
    if (it_phrase != query.end() && it_phrase->second == "getservercert") {
        auto it_salt = query.find("salt");
        auto it_cert = query.find("clientcert");
        if (it_salt == query.end() || it_cert == query.end())
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";

        auto cert_bytes = crypto::hex_decode(it_cert->second);
        auto pp = std::make_shared<PendingPair>();
        pp->unique_id = uid;
        pp->salt_hex = it_salt->second;
        pp->client_cert_pem.assign(reinterpret_cast<const char*>(cert_bytes.data()), cert_bytes.size());
        pp->device_name = query.count("devicename") ? query.at("devicename") : "Moonlight";
        pp->created_at = std::chrono::steady_clock::now();

        {
            std::lock_guard lock(m_pair_mtx);
            m_pending_pairs[uid] = pp;
        }

        if (m_on_pairing_state) m_on_pairing_state(true, paired_client_count(), pp->device_name);
        if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Pairing requested by '" + pp->device_name + "' - enter the 4-digit PIN in Cemu");

        // Wait up to 90 seconds for user to submit the 4-digit PIN
        bool got_pin = false;
        {
            std::unique_lock lk(pp->cv_mtx);
            got_pin = pp->cv.wait_for(lk, std::chrono::seconds(90), [&]() {
                return pp->pin_ready || pp->pin_cancelled || !m_running.load();
            });
            got_pin = got_pin && pp->pin_ready && !pp->pin_cancelled;
        }

        if (!got_pin) {
            std::lock_guard lock(m_pair_mtx);
            m_pending_pairs.erase(uid);
            if (m_on_pairing_state) m_on_pairing_state(false, paired_client_count(), "");
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"408\"><paired>0</paired></root>";
        }

        pp->phase = 1;
        std::string cert_hex = crypto::hex_encode(m_creds.cert_pem, true);
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><plaincert>" + cert_hex + "</plaincert></root>";
    }

    std::shared_ptr<PendingPair> pp;
    {
        std::lock_guard lock(m_pair_mtx);
        auto it = m_pending_pairs.find(uid);
        if (it == m_pending_pairs.end())
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";
        pp = it->second;
    }

    // Phase 2: clientchallenge
    if (auto it = query.find("clientchallenge"); it != query.end()) {
        auto enc_chal = crypto::hex_decode(it->second);
        std::vector<uint8_t> dec_chal;
        if (!crypto::aes_ecb_decrypt(pp->aes_key.data(), enc_chal.data(), enc_chal.size(), dec_chal))
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";

        X509* scert = crypto::parse_x509_pem(m_creds.cert_pem);
        auto sig = crypto::x509_signature(scert);
        X509_free(scert);

        pp->server_secret = crypto::random_bytes(16);
        pp->server_challenge = crypto::random_bytes(16);

        std::vector<uint8_t> to_hash = dec_chal;
        to_hash.insert(to_hash.end(), sig.begin(), sig.end());
        to_hash.insert(to_hash.end(), pp->server_secret.begin(), pp->server_secret.end());
        auto hash = crypto::sha256(to_hash.data(), to_hash.size());

        std::vector<uint8_t> plain;
        plain.insert(plain.end(), hash.begin(), hash.end());
        plain.insert(plain.end(), pp->server_challenge.begin(), pp->server_challenge.end());

        std::vector<uint8_t> enc_resp;
        crypto::aes_ecb_encrypt(pp->aes_key.data(), plain.data(), plain.size(), enc_resp);
        pp->phase = 2;

        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><challengeresponse>" +
               crypto::hex_encode(enc_resp, true) + "</challengeresponse></root>";
    }

    // Phase 3: serverchallengeresp
    if (auto it = query.find("serverchallengeresp"); it != query.end()) {
        auto enc_resp = crypto::hex_decode(it->second);
        if (!crypto::aes_ecb_decrypt(pp->aes_key.data(), enc_resp.data(), enc_resp.size(), pp->client_hash))
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";

        EVP_PKEY* pkey = crypto::parse_pkey_pem(m_creds.key_pem);
        auto sig = crypto::rsa_sign_sha256(pkey, pp->server_secret.data(), pp->server_secret.size());
        EVP_PKEY_free(pkey);

        std::vector<uint8_t> secret_and_sig = pp->server_secret;
        secret_and_sig.insert(secret_and_sig.end(), sig.begin(), sig.end());
        pp->phase = 3;

        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><pairingsecret>" +
               crypto::hex_encode(secret_and_sig, true) + "</pairingsecret></root>";
    }

    // Phase 4: clientpairingsecret
    if (auto it = query.find("clientpairingsecret"); it != query.end()) {
        auto raw = crypto::hex_decode(it->second);
        bool paired = false;
        if (raw.size() > 16) {
            X509* ccert = crypto::parse_x509_pem(pp->client_cert_pem);
            if (ccert) {
                auto csig = crypto::x509_signature(ccert);
                std::vector<uint8_t> to_hash = pp->server_challenge;
                to_hash.insert(to_hash.end(), csig.begin(), csig.end());
                to_hash.insert(to_hash.end(), raw.begin(), raw.begin() + 16);
                auto expected_hash = crypto::sha256(to_hash.data(), to_hash.size());

                bool hash_ok = (pp->client_hash.size() == 32 &&
                                std::memcmp(pp->client_hash.data(), expected_hash.data(), 32) == 0);
                bool sig_ok = crypto::rsa_verify_sha256(ccert, raw.data(), 16, raw.data() + 16, raw.size() - 16);

                if (hash_ok && sig_ok) {
                    std::string canon_pem = crypto::x509_to_pem(ccert);
                    std::lock_guard lock(m_clients_mtx);
                    m_clients.erase(std::remove_if(m_clients.begin(), m_clients.end(), [&](const crypto::PairedClient& existing) {
                        X509* ex = crypto::parse_x509_pem(existing.cert_pem);
                        bool same = (ex && X509_cmp(ex, ccert) == 0);
                        if (ex) X509_free(ex);
                        return same;
                    }), m_clients.end());

                    crypto::PairedClient nc;
                    nc.uuid = crypto::generate_uuid_v4();
                    nc.name = pp->device_name;
                    nc.cert_pem = canon_pem;
                    m_clients.push_back(std::move(nc));
                    crypto::save_paired_clients(m_state_dir, m_creds.unique_id, m_clients);
                    paired = true;
                }
                X509_free(ccert);
            }
        }

        {
            std::lock_guard lock(m_pair_mtx);
            m_pending_pairs.erase(uid);
        }
        if (m_on_pairing_state) m_on_pairing_state(false, paired_client_count(), paired ? pp->device_name : "");
        if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, paired ? ("Moonlight client '" + pp->device_name + "' paired successfully!") : "Pairing failed (wrong PIN or invalid signature)");
        return std::string("<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>") + (paired ? "1" : "0") + "</paired></root>";
    }

    (void)is_https;
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><paired>0</paired></root>";
}

std::string NvHttpServer::handle_applist() {
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
           "<root status_code=\"200\">"
           "<App><IsHdrSupported>0</IsHdrSupported><AppTitle>" + xml_escape(m_app_name) + "</AppTitle><ID>1</ID></App>"
           "</root>";
}

std::string NvHttpServer::handle_launch_or_resume(bool is_resume,
                                                  const std::unordered_map<std::string, std::string>& query,
                                                  const std::string& local_ip,
                                                  const std::string& client_name) {
    auto it_key = query.find("rikey");
    auto it_id  = query.find("rikeyid");
    if (it_key == query.end() || it_id == query.end())
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\"><gamesession>0</gamesession></root>";

    auto sess = std::make_shared<LaunchSession>();
    sess->id = ++m_session_id_counter;
    sess->width = m_default_width;
    sess->height = m_default_height;
    sess->client_name = client_name.empty() ? "Moonlight" : client_name;
    if (auto it = query.find("uniqueid"); it != query.end()) sess->unique_id = it->second;

    auto key_bytes = crypto::hex_decode(it_key->second);
    if (key_bytes.size() >= 16)
        std::memcpy(sess->gcm_key.data(), key_bytes.data(), 16);

    sess->rikeyid = static_cast<uint32_t>(std::strtoll(it_id->second.c_str(), nullptr, 10));
    sess->av_iv.fill(0);
    sess->av_iv[0] = static_cast<uint8_t>((sess->rikeyid >> 24) & 0xFF);
    sess->av_iv[1] = static_cast<uint8_t>((sess->rikeyid >> 16) & 0xFF);
    sess->av_iv[2] = static_cast<uint8_t>((sess->rikeyid >> 8) & 0xFF);
    sess->av_iv[3] = static_cast<uint8_t>(sess->rikeyid & 0xFF);

    if (auto it = query.find("mode"); it != query.end()) {
        int w = 0, h = 0, fps = 0;
        if (std::sscanf(it->second.c_str(), "%dx%dx%d", &w, &h, &fps) >= 2) {
            if (w > 0 && h > 0) {
                sess->width = static_cast<uint32_t>(w);
                sess->height = static_cast<uint32_t>(h);
            }
            if (fps > 0) sess->fps = static_cast<uint32_t>(fps);
        }
    }

    if (auto it = query.find("corever"); it != query.end())
        sess->corever = static_cast<uint32_t>(std::strtoul(it->second.c_str(), nullptr, 10));
    sess->rtsp_encrypted = (sess->corever >= 1);

    if (auto it = query.find("localAudioPlayMode"); it != query.end())
        sess->host_audio = (it->second == "1");

    sess->av_ping_payload = crypto::hex_encode(crypto::random_bytes(8), true);
    auto cd = crypto::random_bytes(4);
    std::memcpy(&sess->control_connect_data, cd.data(), 4);

    if (m_on_launch) m_on_launch(sess);

    std::string scheme = sess->rtsp_encrypted ? "rtspenc://" : "rtsp://";
    std::string url = scheme + local_ip + ":" + std::to_string(m_rtsp_port);
    std::string tag = is_resume ? "resume" : "gamesession";

    if (m_on_log) {
        m_on_log(EMU_STREAM_LOG_INFO,
            (is_resume ? "Resuming" : "Launching") + std::string(" GamePad stream for '") +
            sess->client_name + "' (" + std::to_string(sess->width) + "x" +
            std::to_string(sess->height) + "@" + std::to_string(sess->fps) + ", " + url + ")");
    }

    return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
           "<root status_code=\"200\">"
           "<" + tag + ">1</" + tag + ">"
           "<sessionUrl0>" + url + "</sessionUrl0>"
           "</root>";
}

std::string NvHttpServer::handle_cancel() {
    if (m_on_cancel) m_on_cancel();
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><cancel>1</cancel></root>";
}

std::string NvHttpServer::handle_unpair(const std::unordered_map<std::string, std::string>& /*query*/) {
    unpair_all();
    return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"/>";
}

} // namespace emustream
