#include "video_encoder.h"
#include "audio_encoder.h"
#include <cstdio>
#include <vector>

int main() {
    auto log_fn = [](int32_t lvl, const std::string& msg) {
        std::printf("[enc lvl=%d] %s\n", lvl, msg.c_str());
    };

    emustream::VideoEncoder ve;
    if (!ve.init(854, 480, 60, 8000, EMU_STREAM_ENCODER_AUTO, log_fn)) {
        std::fprintf(stderr, "VideoEncoder::init FAILED\n");
        return 1;
    }

    std::vector<uint8_t> rgba(854 * 480 * 4);
    for (uint32_t y = 0; y < 480; ++y)
        for (uint32_t x = 0; x < 854; ++x) {
            uint8_t* p = &rgba[(y * 854 + x) * 4];
            p[0] = (uint8_t)(x * 255 / 854);
            p[1] = (uint8_t)(y * 255 / 480);
            p[2] = 128;
            p[3] = 255;
        }

    emustream::EncodedVideoPacket pkt{};
    bool got = false;
    for (int i = 1; i <= 5; ++i) {
        if (ve.encode_frame(rgba.data(), 854, 480, 854 * 4, EMU_STREAM_PIXEL_RGBA8_UNORM, i, i * 16666667ull, pkt)) {
            std::printf("Frame #%d encoded: %zu bytes, is_idr=%d, head=%02x %02x %02x %02x %02x\n",
                        i, pkt.data.size(), pkt.is_idr ? 1 : 0,
                        pkt.data.size() > 0 ? pkt.data[0] : 0,
                        pkt.data.size() > 1 ? pkt.data[1] : 0,
                        pkt.data.size() > 2 ? pkt.data[2] : 0,
                        pkt.data.size() > 3 ? pkt.data[3] : 0,
                        pkt.data.size() > 4 ? pkt.data[4] : 0);
            got = true;
        }
    }
    if (!got) {
        std::fprintf(stderr, "No encoded video packets produced!\n");
        return 2;
    }

    emustream::AudioEncoder ae;
    if (!ae.init(96000)) {
        std::fprintf(stderr, "AudioEncoder::init FAILED\n");
        return 3;
    }
    std::vector<int16_t> pcm(240 * 2, 1000);
    ae.push_pcm16(pcm.data(), 48000, 2, 240);
    std::vector<uint8_t> opus;
    if (!ae.pop_encoded_packet(opus) || opus.empty()) {
        std::fprintf(stderr, "AudioEncoder produced no packet!\n");
        return 4;
    }
    std::printf("Audio Opus 5ms packet encoded: %zu bytes\n", opus.size());
    std::printf("VIDEO + AUDIO ENCODER TEST PASSED (active=%s)!\n", ve.active_encoder_name().c_str());
    return 0;
}
