#include "audio_encoder.h"

#include <algorithm>
#include <cmath>
#include <opus/opus.h>

namespace emustream {

AudioEncoder::~AudioEncoder() {
    shutdown();
}

int16_t AudioEncoder::process_sample(int16_t raw, int ch) {
    // 1. Convert to float [-1, 1] and apply DC blocker to remove any DC offset
    const float x0 = static_cast<float>(raw) / 32768.0f;
    const float dc = x0 - m_dc_prev_in[ch] + 0.995f * m_dc_prev_out[ch];
    m_dc_prev_in[ch] = x0;
    m_dc_prev_out[ch] = dc;

    // 2. Comfortable headroom (-5.2 dB) since Wii U DRC audio is mastered hot at 0 dBFS
    constexpr float kHeadroomGain = 0.55f;
    float s = dc * kHeadroomGain;

    // 3. Smooth dynamic peak limiter (fast ~0.5 ms attack, smooth ~60 ms release)
    // Keeps normal audio 100% linear while gently taming peaks without harsh harmonic clipping
    const float mag = std::fabs(s);
    if (mag > m_limiter_env) {
        m_limiter_env += 0.04f * (mag - m_limiter_env);
    } else {
        m_limiter_env += 0.00035f * (mag - m_limiter_env);
    }

    constexpr float kCeiling = 0.85f;
    if (m_limiter_env > kCeiling) {
        s *= (kCeiling / m_limiter_env);
    }

    s = std::clamp(s, -0.96f, 0.96f);
    return static_cast<int16_t>(s * 32767.0f);
}

bool AudioEncoder::init(uint32_t bitrate_bps) {
    shutdown();
    std::lock_guard lock(m_mtx);
    int err = OPUS_OK;
    m_enc = opus_encoder_create(static_cast<opus_int32>(kSampleRate),
                                static_cast<int>(kChannels),
                                OPUS_APPLICATION_RESTRICTED_LOWDELAY,
                                &err);
    if (err != OPUS_OK || !m_enc) {
        m_enc = nullptr;
        return false;
    }
    opus_encoder_ctl(m_enc, OPUS_SET_BITRATE(static_cast<opus_int32>(bitrate_bps)));
    opus_encoder_ctl(m_enc, OPUS_SET_VBR(0)); // CBR matches Moonlight/Sunshine FEC fixed block size
    opus_encoder_ctl(m_enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_MUSIC));
    opus_encoder_ctl(m_enc, OPUS_SET_BANDWIDTH(OPUS_BANDWIDTH_FULLBAND));
    opus_encoder_ctl(m_enc, OPUS_SET_COMPLEXITY(8));

    // Pre-encode a clean 5ms silence Opus frame using a separate throwaway encoder
    // so we NEVER inject silence into m_pcm_accum mid-stream (which caused pops/distortion!)
    m_silence_opus.clear();
    int serr = OPUS_OK;
    OpusEncoder* sil_enc = opus_encoder_create(static_cast<opus_int32>(kSampleRate),
                                               static_cast<int>(kChannels),
                                               OPUS_APPLICATION_RESTRICTED_LOWDELAY,
                                               &serr);
    if (serr == OPUS_OK && sil_enc) {
        opus_encoder_ctl(sil_enc, OPUS_SET_BITRATE(static_cast<opus_int32>(bitrate_bps)));
        opus_encoder_ctl(sil_enc, OPUS_SET_VBR(0));
        std::vector<int16_t> zeros(static_cast<size_t>(kSamplesPerChannel) * kChannels, 0);
        uint8_t sbuf[512];
        opus_int32 sn = opus_encode(sil_enc, zeros.data(), static_cast<int>(kSamplesPerChannel), sbuf, sizeof(sbuf));
        if (sn > 0)
            m_silence_opus.assign(sbuf, sbuf + sn);
        opus_encoder_destroy(sil_enc);
    }

    m_pcm_accum.clear();
    m_encoded_queue.clear();
    m_primed = false;
    m_dc_prev_in[0] = m_dc_prev_in[1] = 0.0f;
    m_dc_prev_out[0] = m_dc_prev_out[1] = 0.0f;
    m_limiter_env = 0.0f;
    return true;
}

void AudioEncoder::shutdown() {
    std::lock_guard lock(m_mtx);
    if (m_enc) {
        opus_encoder_destroy(m_enc);
        m_enc = nullptr;
    }
    m_pcm_accum.clear();
    m_encoded_queue.clear();
    m_silence_opus.clear();
    m_primed = false;
}

void AudioEncoder::push_pcm16(const int16_t* samples, uint32_t sample_rate, uint32_t channels, uint32_t frame_count) {
    if (!samples || frame_count == 0 || channels == 0)
        return;

    std::lock_guard lock(m_mtx);
    if (!m_enc)
        return;

    if (channels == 2 && sample_rate == kSampleRate) {
        m_pcm_accum.reserve(m_pcm_accum.size() + static_cast<size_t>(frame_count) * 2);
        for (uint32_t i = 0; i < frame_count; ++i) {
            m_pcm_accum.push_back(process_sample(samples[i * 2 + 0], 0));
            m_pcm_accum.push_back(process_sample(samples[i * 2 + 1], 1));
        }
    } else if (channels == 1) {
        m_pcm_accum.reserve(m_pcm_accum.size() + static_cast<size_t>(frame_count) * 2);
        for (uint32_t i = 0; i < frame_count; ++i) {
            const int16_t s = samples[i];
            m_pcm_accum.push_back(process_sample(s, 0));
            m_pcm_accum.push_back(process_sample(s, 1));
        }
    } else {
        m_pcm_accum.reserve(m_pcm_accum.size() + static_cast<size_t>(frame_count) * 2);
        for (uint32_t i = 0; i < frame_count; ++i) {
            m_pcm_accum.push_back(process_sample(samples[i * channels + 0], 0));
            m_pcm_accum.push_back(process_sample(samples[i * channels + 1], 1));
        }
    }

    const size_t needed = static_cast<size_t>(kSamplesPerChannel) * kChannels;
    uint8_t out_buf[512];
    while (m_pcm_accum.size() >= needed) {
        opus_int32 n = opus_encode(m_enc, m_pcm_accum.data(), static_cast<int>(kSamplesPerChannel), out_buf, sizeof(out_buf));
        m_pcm_accum.erase(m_pcm_accum.begin(), m_pcm_accum.begin() + static_cast<std::ptrdiff_t>(needed));
        if (n > 0) {
            // Keep max ~120ms latency cap (24 x 5ms packets)
            while (m_encoded_queue.size() >= 24)
                m_encoded_queue.pop_front();
            m_encoded_queue.emplace_back(out_buf, out_buf + n);
        }
    }
}

bool AudioEncoder::pop_encoded_packet(std::vector<uint8_t>& out_opus) {
    std::lock_guard lock(m_mtx);
    if (m_encoded_queue.empty())
        return false;
    out_opus = std::move(m_encoded_queue.front());
    m_encoded_queue.pop_front();
    return true;
}

bool AudioEncoder::pop_encoded_or_silence(std::vector<uint8_t>& out_opus) {
    std::lock_guard lock(m_mtx);
    // Small 2-packet (10 ms) jitter priming smooths 3ms AX DMA blocks into 5ms Opus RTP ticks
    if (!m_primed) {
        if (m_encoded_queue.size() >= 2) {
            m_primed = true;
        } else {
            out_opus = m_silence_opus;
            return !out_opus.empty();
        }
    }

    if (m_encoded_queue.empty()) {
        m_primed = false;
        out_opus = m_silence_opus;
        return !out_opus.empty();
    }

    out_opus = std::move(m_encoded_queue.front());
    m_encoded_queue.pop_front();
    return true;
}

} // namespace emustream
