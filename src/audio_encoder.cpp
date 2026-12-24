#include "audio_encoder.h"

#include <opus/opus.h>

namespace emustream {

AudioEncoder::~AudioEncoder() {
    shutdown();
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
    m_pcm_accum.clear();
    m_encoded_queue.clear();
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
}

void AudioEncoder::push_pcm16(const int16_t* samples, uint32_t sample_rate, uint32_t channels, uint32_t frame_count) {
    if (!samples || frame_count == 0 || channels == 0)
        return;

    std::lock_guard lock(m_mtx);
    if (!m_enc)
        return;

    // Resample / upmix trivially if needed (Cemu DRC is already 48kHz stereo!)
    if (channels == 2 && sample_rate == kSampleRate) {
        m_pcm_accum.insert(m_pcm_accum.end(), samples, samples + (size_t)frame_count * 2);
    } else if (channels == 1) {
        m_pcm_accum.reserve(m_pcm_accum.size() + (size_t)frame_count * 2);
        for (uint32_t i = 0; i < frame_count; ++i) {
            m_pcm_accum.push_back(samples[i]);
            m_pcm_accum.push_back(samples[i]);
        }
    } else {
        m_pcm_accum.reserve(m_pcm_accum.size() + (size_t)frame_count * 2);
        for (uint32_t i = 0; i < frame_count; ++i) {
            m_pcm_accum.push_back(samples[i * channels]);
            m_pcm_accum.push_back(samples[i * channels + 1]);
        }
    }

    const size_t needed = static_cast<size_t>(kSamplesPerChannel) * kChannels;
    uint8_t out_buf[512];
    while (m_pcm_accum.size() >= needed) {
        opus_int32 n = opus_encode(m_enc, m_pcm_accum.data(), static_cast<int>(kSamplesPerChannel), out_buf, sizeof(out_buf));
        m_pcm_accum.erase(m_pcm_accum.begin(), m_pcm_accum.begin() + static_cast<std::ptrdiff_t>(needed));
        if (n > 0) {
            if (m_encoded_queue.size() >= 16)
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

} // namespace emustream
