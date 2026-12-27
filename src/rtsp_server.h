#pragma once

#include "nvhttp_server.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace emustream {

struct NegotiatedStreamConfig {
    uint32_t width{ 854 };
    uint32_t height{ 480 };
    uint32_t fps{ 60 };
    uint32_t bitrate_kbps{ 8000 };
    uint32_t packet_size{ 1392 };
    uint32_t min_required_fec_packets{ 0 };
    uint32_t encryption_flags{ 0 }; // bit0=CONTROL_V2(1), bit1=VIDEO(2), bit2=AUDIO(4)
    uint32_t ml_feature_flags{ 0 };
    uint32_t control_protocol_type{ 13 };
    uint32_t audio_channels{ 2 };
    uint32_t audio_packet_duration_ms{ 5 };
    uint32_t video_format{ 0 }; // 0 = H.264, 1 = HEVC
    std::string client_ip;
};

class RtspServer {
public:
    using LogFn = std::function<void(int32_t level, const std::string& msg)>;
    using StartStreamFn = std::function<bool(std::shared_ptr<LaunchSession>, const NegotiatedStreamConfig&)>;

    RtspServer() = default;
    ~RtspServer();

    bool start(const std::string& bind_ip,
               uint16_t rtsp_port,
               uint16_t video_port,
               uint16_t audio_port,
               uint16_t control_port,
               uint32_t default_width,
               uint32_t default_height,
               bool hevc_supported,
               LogFn on_log,
               StartStreamFn on_start_stream);
    void stop();

    void queue_launch_session(std::shared_ptr<LaunchSession> session);

private:
    void accept_loop();
    void handle_client(intptr_t sock, const std::string& client_ip);

    bool read_rtsp_message(intptr_t sock, LaunchSession& sess, std::string& out_msg);
    bool send_rtsp_response(intptr_t sock, LaunchSession& sess, int cseq,
                            const std::vector<std::pair<std::string, std::string>>& headers,
                            const std::string& body,
                            int status_code = 200,
                            const char* status_text = "OK");

    std::atomic<bool> m_running{ false };
    std::string m_bind_ip;
    uint16_t m_rtsp_port{ 48010 };
    uint16_t m_video_port{ 47998 };
    uint16_t m_audio_port{ 48000 };
    uint16_t m_control_port{ 47999 };
    uint32_t m_default_width{ 854 };
    uint32_t m_default_height{ 480 };
    bool m_hevc_supported{ false };

    intptr_t m_listen_sock{ -1 };
    std::thread m_thread;

    std::mutex m_sess_mtx;
    std::shared_ptr<LaunchSession> m_pending_session;

    LogFn m_on_log;
    StartStreamFn m_on_start_stream;
};

} // namespace emustream
