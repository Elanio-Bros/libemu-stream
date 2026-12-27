#pragma once

#include "crypto_util.h"
#include "emu_stream.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <openssl/ssl.h>

namespace emustream {

struct LaunchSession {
    uint32_t id{ 0 };
    std::array<uint8_t, 16> gcm_key{};
    std::array<uint8_t, 16> av_iv{};
    uint32_t rikeyid{ 0 };
    uint32_t width{ 854 };
    uint32_t height{ 480 };
    uint32_t fps{ 60 };
    uint32_t corever{ 0 };
    bool rtsp_encrypted{ false };
    uint32_t rtsp_iv_counter{ 0 };
    std::string av_ping_payload;      // 16 hex chars (8 random bytes)
    uint32_t control_connect_data{ 0 };
    std::string client_name;
    std::string unique_id;
    bool host_audio{ false };
};

class NvHttpServer {
public:
    using LogFn = std::function<void(int32_t level, const std::string& msg)>;
    using PairingStateFn = std::function<void(bool pairing_requested, uint32_t paired_count, const std::string& client_name)>;
    using LaunchFn = std::function<void(std::shared_ptr<LaunchSession>)>;
    using CancelFn = std::function<void()>;
    using IsStreamingFn = std::function<bool()>;

    NvHttpServer() = default;
    ~NvHttpServer();

    bool start(const std::string& host_name,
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
               IsStreamingFn is_streaming);

    void stop();

    int32_t submit_pairing_pin(const std::string& pin);
    int32_t unpair_all();
    uint32_t paired_client_count() const;

private:
    struct PendingPair {
        std::string unique_id;
        std::string client_cert_pem;
        std::string device_name;
        std::string salt_hex;
        int phase{ 0 };
        bool pin_ready{ false };
        bool pin_cancelled{ false };
        std::array<uint8_t, 16> aes_key{};
        std::vector<uint8_t> server_secret;
        std::vector<uint8_t> server_challenge;
        std::vector<uint8_t> client_hash;
        std::chrono::steady_clock::time_point created_at;
        std::mutex cv_mtx;
        std::condition_variable cv;
    };

    void accept_loop_http();
    void accept_loop_https();
    void handle_http_client(intptr_t sock);
    void handle_https_client(intptr_t sock);

    std::string route_request(bool is_https, const std::string& path,
                              const std::unordered_map<std::string, std::string>& query,
                              const std::string& local_ip,
                              const std::string& client_name,
                              bool& out_is_binary,
                              std::string& out_content_type);

    std::string handle_serverinfo(bool is_https, const std::unordered_map<std::string, std::string>& query, const std::string& local_ip);
    std::string handle_pair(bool is_https, const std::unordered_map<std::string, std::string>& query);
    std::string handle_applist();
    std::string handle_launch_or_resume(bool is_resume, const std::unordered_map<std::string, std::string>& query, const std::string& local_ip, const std::string& client_name);
    std::string handle_cancel();
    std::string handle_unpair(const std::unordered_map<std::string, std::string>& query);

    bool verify_paired_x509(X509* cert, std::string& out_name);
    static int ssl_verify_cb(int preverify_ok, X509_STORE_CTX* ctx);

    std::atomic<bool> m_running{ false };
    std::string m_host_name;
    std::string m_app_name;
    std::string m_state_dir;
    std::string m_bind_ip;
    uint16_t m_http_port{ 47989 };
    uint16_t m_https_port{ 47984 };
    uint16_t m_rtsp_port{ 48010 };
    uint32_t m_default_width{ 854 };
    uint32_t m_default_height{ 480 };
    bool m_hevc_supported{ false };

    crypto::ServerCredentials m_creds;
    mutable std::mutex m_clients_mtx;
    std::vector<crypto::PairedClient> m_clients;

    std::mutex m_pair_mtx;
    std::unordered_map<std::string, std::shared_ptr<PendingPair>> m_pending_pairs;
    std::atomic<uint32_t> m_session_id_counter{ 0 };

    SSL_CTX* m_ssl_ctx{ nullptr };
    intptr_t m_http_listen_sock{ -1 };
    intptr_t m_https_listen_sock{ -1 };
    std::thread m_http_thread;
    std::thread m_https_thread;

    LogFn m_on_log;
    PairingStateFn m_on_pairing_state;
    LaunchFn m_on_launch;
    CancelFn m_on_cancel;
    IsStreamingFn m_is_streaming;
};

} // namespace emustream
