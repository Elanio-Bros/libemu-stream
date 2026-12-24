#pragma once

#include "emu_stream.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

struct AVCodecContext;
struct AVFrame;
struct AVPacket;
struct SwsContext;

namespace emustream {

struct EncodedVideoPacket {
    std::vector<uint8_t> data; // H.264 Annex-B NALUs (with SPS/PPS on IDR)
    uint64_t frame_index{ 0 };
    uint64_t timestamp_ns{ 0 };
    bool is_idr{ false };
};

class VideoEncoder {
public:
    using LogFn = std::function<void(int32_t level, const std::string& msg)>;

    VideoEncoder() = default;
    ~VideoEncoder();

    bool init(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps,
              EmuStreamEncoderPref pref, LogFn on_log);
    void shutdown();

    void request_idr() { m_force_idr.store(true, std::memory_order_release); }

    bool encode_frame(const uint8_t* pixels, uint32_t src_w, uint32_t src_h, uint32_t src_stride,
                      uint32_t src_format, uint64_t frame_index, uint64_t timestamp_ns,
                      EncodedVideoPacket& out_pkt);

    EmuStreamEncoderPref active_encoder() const { return m_active_encoder; }
    std::string active_encoder_name() const { return m_encoder_name; }

private:
    bool try_open_encoder(const char* name, EmuStreamEncoderPref kind,
                          uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps);

    AVCodecContext* m_ctx{ nullptr };
    AVFrame* m_frame{ nullptr };
    AVPacket* m_pkt{ nullptr };
    SwsContext* m_sws{ nullptr };

    uint32_t m_width{ 0 };
    uint32_t m_height{ 0 };
    uint32_t m_sws_src_w{ 0 };
    uint32_t m_sws_src_h{ 0 };
    uint32_t m_sws_src_fmt{ 0xFFFFFFFFu };
    int64_t m_pts{ 0 };
    std::atomic<bool> m_force_idr{ true };

    EmuStreamEncoderPref m_active_encoder{ EMU_STREAM_ENCODER_X264 };
    std::string m_encoder_name;
    LogFn m_on_log;
    std::mutex m_mtx;
};

} // namespace emustream
