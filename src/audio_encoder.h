#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <vector>

struct OpusEncoder;

namespace emustream {

class AudioEncoder {
public:
    static constexpr uint32_t kSampleRate = 48000;
    static constexpr uint32_t kChannels = 2;
    static constexpr uint32_t kFrameDurationMs = 5;
    static constexpr uint32_t kSamplesPerChannel = (kSampleRate * kFrameDurationMs) / 1000; // 240

    AudioEncoder() = default;
    ~AudioEncoder();

    bool init(uint32_t bitrate_bps = 128000);
    void shutdown();

    void push_pcm16(const int16_t* samples, uint32_t sample_rate, uint32_t channels, uint32_t frame_count);
    bool pop_encoded_packet(std::vector<uint8_t>& out_opus);
    bool pop_encoded_or_silence(std::vector<uint8_t>& out_opus);

private:
    int16_t process_sample(int16_t raw, int ch);

    OpusEncoder* m_enc{ nullptr };
    std::mutex m_mtx;
    std::vector<int16_t> m_pcm_accum;
    std::deque<std::vector<uint8_t>> m_encoded_queue;
    std::vector<uint8_t> m_silence_opus;
    bool m_primed{ false };

    // Clean DRC DSP state (DC blocker + dynamic envelope limiter)
    float m_dc_prev_in[2]{ 0.0f, 0.0f };
    float m_dc_prev_out[2]{ 0.0f, 0.0f };
    float m_limiter_env{ 0.0f };
};

} // namespace emustream
