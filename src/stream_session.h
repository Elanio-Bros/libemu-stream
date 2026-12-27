#pragma once

#include "audio_encoder.h"
#include "emu_stream.h"
#include "nvhttp_server.h"
#include "rtsp_server.h"
#include "video_encoder.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace emustream {

class StreamSession {
public:
    using LogFn = std::function<void(int32_t level, const std::string& msg)>;
    using EndedFn = std::function<void()>;

    StreamSession() = default;
    ~StreamSession();

    bool start(std::shared_ptr<LaunchSession> launch,
               const NegotiatedStreamConfig& neg,
               const std::string& bind_ip,
               EmuStreamEncoderPref encoder_pref,
               bool enable_audio,
               bool preserve_aspect_ratio,
               uint32_t target_screen_id,
               uint16_t video_port,
               uint16_t audio_port,
               uint16_t control_port,
               const EmuStreamCallbacks& callbacks,
               LogFn on_log,
               EndedFn on_ended);

    void stop();

    bool is_running() const { return m_running.load(std::memory_order_acquire); }

    void update_live_config(uint32_t bitrate_kbps, bool enable_audio, bool preserve_aspect_ratio);
    void set_target_screen_id(uint32_t screen_id) { m_target_screen_id.store(screen_id, std::memory_order_release); }
    void send_rumble(uint16_t low_freq, uint16_t high_freq);

    void submit_video_frame(const EmuStreamVideoFrame& frame);
    void submit_audio_frame(const EmuStreamAudioFrame& frame);

    EmuStreamEncoderPref active_encoder() const { return m_video_encoder.active_encoder(); }
    VideoCodec active_codec() const { return m_video_encoder.active_codec(); }
    uint64_t frames_submitted() const { return m_frames_submitted.load(std::memory_order_relaxed); }
    uint64_t frames_dropped() const { return m_frames_dropped.load(std::memory_order_relaxed); }
    float current_fps() const { return m_current_fps.load(std::memory_order_relaxed); }
    uint32_t bitrate_kbps() const { return m_video_encoder.bitrate_kbps(); }
    std::string client_name() const { return m_launch ? m_launch->client_name : ""; }

private:
    struct PendingFrame {
        std::vector<uint8_t> pixels;
        uint32_t width{ 0 };
        uint32_t height{ 0 };
        uint32_t stride{ 0 };
        uint32_t format{ 0 };
        uint64_t frame_index{ 0 };
        uint64_t timestamp_ns{ 0 };
        bool ready{ false };
    };

    void video_thread_func();
    void audio_thread_func();
    void control_thread_func();

    void send_video_packet_rtp(const EncodedVideoPacket& pkt);
    void send_audio_packet_rtp(const std::vector<uint8_t>& opus_pkt);
    void handle_input_packet(const uint8_t* data, size_t len);
    void handle_fec_status_packet(const uint8_t* data, size_t len);
    void send_control_encrypted(void* enet_peer, const void* plain, size_t plain_size);
    void send_set_motion_event(void* enet_peer, uint16_t controller_id, uint8_t motion_type, uint16_t report_rate_hz);
    void send_rumble_packet(void* enet_peer, uint16_t controller_id, uint16_t low_freq, uint16_t high_freq);
    void map_stream_to_content(float sx, float sy, float& out_x, float& out_y) const;

    std::atomic<bool> m_running{ false };
    std::shared_ptr<LaunchSession> m_launch;
    NegotiatedStreamConfig m_neg{};
    std::string m_bind_ip;
    std::atomic<bool> m_enable_audio{ true };
    std::atomic<uint32_t> m_target_screen_id{ 0 };
    uint16_t m_video_port{ 47998 };
    uint16_t m_audio_port{ 48000 };
    uint16_t m_control_port{ 47999 };
    EmuStreamCallbacks m_callbacks{};
    LogFn m_on_log;
    EndedFn m_on_ended;

    VideoEncoder m_video_encoder;
    AudioEncoder m_audio_encoder;

    intptr_t m_video_sock{ -1 };
    intptr_t m_audio_sock{ -1 };

    std::mutex m_peer_mtx;
    bool m_video_peer_known{ false };
    bool m_audio_peer_known{ false };
    uint32_t m_video_peer_ip{ 0 };
    uint16_t m_video_peer_port{ 0 };
    uint32_t m_audio_peer_ip{ 0 };
    uint16_t m_audio_peer_port{ 0 };

    // Latest-frame slot (non-blocking from emulator render thread)
    std::mutex m_frame_mtx;
    std::condition_variable m_frame_cv;
    PendingFrame m_pending_frame;

    // Video RTP & adaptive FEC state
    uint32_t m_video_seq{ 0 };
    uint64_t m_video_gcm_iv_counter{ 0 };
    std::chrono::steady_clock::time_point m_video_epoch{};
    std::atomic<uint32_t> m_adaptive_fec_pct{ 20 };
    std::chrono::steady_clock::time_point m_last_loss_time{};
    std::chrono::steady_clock::time_point m_last_fec_idr_time{};

    // Audio RTP + FEC state
    uint16_t m_audio_seq{ 0 };
    uint32_t m_audio_ts{ 0 };
    std::vector<uint8_t> m_audio_fec_shards[6]; // 4 data + 2 parity
    uint16_t m_audio_fec_base_seq{ 0 };
    uint32_t m_audio_fec_base_ts{ 0 };
    void* m_audio_rs{ nullptr };

    // Control stream state
    uint32_t m_control_out_seq{ 0 };
    std::array<uint8_t, 16> m_legacy_input_iv{};
    void* m_active_enet_host{ nullptr };
    void* m_active_enet_peer{ nullptr };

    // Pending rumble (lock-free handoff from emulator CPU thread -> control thread)
    std::atomic<bool> m_rumble_dirty{ false };
    std::atomic<uint32_t> m_rumble_packed{ 0 }; // low16 | (high16 << 16)

    // Input merge state (touch, pen, abs/rel mouse -> touch & accel+gyro -> combined motion)
    bool     m_has_active_touch{ false };
    uint32_t m_active_touch_id{ 0 };
    float    m_mouse_norm_x{ 0.5f };
    float    m_mouse_norm_y{ 0.5f };
    bool     m_mouse_left_down{ false };
    bool     m_logged_touch{ false };
    bool     m_logged_abs_mouse{ false };
    bool     m_logged_gamepad{ false };
    bool     m_logged_motion{ false };
    bool     m_saw_pointer_move{ false };
    bool     m_warned_trackpad{ false };
    uint32_t m_center_clicks_without_move{ 0 };
    float    m_last_accel[3]{ 0.0f, -1.0f, 0.0f };
    float    m_last_gyro[3]{ 0.0f, 0.0f, 0.0f };

    // Stats
    std::atomic<uint64_t> m_frames_submitted{ 0 };
    std::atomic<uint64_t> m_frames_dropped{ 0 };
    std::atomic<float> m_current_fps{ 0.0f };

    std::thread m_video_thread;
    std::thread m_audio_thread;
    std::thread m_control_thread;
};

} // namespace emustream
