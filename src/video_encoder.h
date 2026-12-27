#pragma once

#include "emu_stream.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

struct AVBufferRef;
struct AVCodecContext;
struct AVFrame;
struct AVPacket;
struct SwsContext;

namespace emustream {

enum class VideoCodec : uint32_t {
    H264 = 0,
    HEVC = 1
};

struct EncoderProbeResult {
    uint32_t capability_flags{ 0 };
    bool hevc_available{ false };
};

struct ContentRect {
    float u0{ 0.0f };
    float v0{ 0.0f };
    float u1{ 1.0f };
    float v1{ 1.0f };
};

struct EncodedVideoPacket {
    std::vector<uint8_t> data; // H.264 / HEVC Annex-B NALUs (with parameter sets on IDR)
    uint64_t frame_index{ 0 };
    uint64_t timestamp_ns{ 0 };
    bool is_idr{ false };
};

class VideoEncoder {
public:
    using LogFn = std::function<void(int32_t level, const std::string& msg)>;

    VideoEncoder() = default;
    ~VideoEncoder();

    // Probes actual available hardware/software encoders once and caches the result.
    static EncoderProbeResult probe_capabilities();

    bool init(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps,
              EmuStreamEncoderPref pref, VideoCodec codec, bool preserve_aspect_ratio, LogFn on_log);
    void shutdown();

    void request_idr() { m_force_idr.store(true, std::memory_order_release); }
    void set_bitrate_kbps(uint32_t bitrate_kbps);
    void set_preserve_aspect_ratio(bool preserve);

    bool encode_frame(const uint8_t* pixels, uint32_t src_w, uint32_t src_h, uint32_t src_stride,
                      uint32_t src_format, uint64_t frame_index, uint64_t timestamp_ns,
                      EncodedVideoPacket& out_pkt);

    EmuStreamEncoderPref active_encoder() const { return m_active_encoder; }
    VideoCodec active_codec() const { return m_active_codec; }
    std::string active_encoder_name() const { return m_encoder_name; }
    uint32_t bitrate_kbps() const { return m_bitrate_kbps.load(std::memory_order_relaxed); }
    ContentRect content_rect() const;

private:
    bool open_with_order_locked();
    bool try_open_encoder_locked(const char* name, EmuStreamEncoderPref kind, VideoCodec codec,
                                 uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps);
    void free_codec_locked();
    void free_sws_locked();
    void update_scaler_locked(uint32_t src_w, uint32_t src_h, uint32_t src_format);

    AVCodecContext* m_ctx{ nullptr };
    AVBufferRef* m_hw_device_ctx{ nullptr };
    AVFrame* m_frame{ nullptr };        // SW full-size NV12/YUV420P frame
    AVFrame* m_scaled_frame{ nullptr }; // SW sub-rect frame when letterboxing/pillarboxing
    AVFrame* m_hw_frame{ nullptr };     // VAAPI HW frame (Linux only)
    AVPacket* m_pkt{ nullptr };
    SwsContext* m_sws{ nullptr };

    int m_sw_pix_fmt{ -1 };
    uint32_t m_width{ 0 };
    uint32_t m_height{ 0 };
    uint32_t m_fps{ 60 };
    std::atomic<uint32_t> m_bitrate_kbps{ 8000 };
    std::atomic<uint32_t> m_pending_bitrate_kbps{ 0 };
    EmuStreamEncoderPref m_requested_pref{ EMU_STREAM_ENCODER_AUTO };
    VideoCodec m_requested_codec{ VideoCodec::H264 };
    std::atomic<bool> m_preserve_aspect_ratio{ true };

    uint32_t m_sws_src_w{ 0 };
    uint32_t m_sws_src_h{ 0 };
    uint32_t m_sws_src_fmt{ 0xFFFFFFFFu };
    bool m_sws_preserve_aspect{ true };
    uint32_t m_dst_off_x{ 0 };
    uint32_t m_dst_off_y{ 0 };
    uint32_t m_dst_scaled_w{ 0 };
    uint32_t m_dst_scaled_h{ 0 };

    int64_t m_pts{ 0 };
    std::atomic<bool> m_force_idr{ true };

    EmuStreamEncoderPref m_active_encoder{ EMU_STREAM_ENCODER_X264 };
    VideoCodec m_active_codec{ VideoCodec::H264 };
    std::string m_encoder_name;
    LogFn m_on_log;
    mutable std::mutex m_mtx;
    ContentRect m_content_rect{};
};

} // namespace emustream
