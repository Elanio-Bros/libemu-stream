#include "video_encoder.h"

#include <cstring>
#include <vector>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
}

namespace emustream {

VideoEncoder::~VideoEncoder() {
    shutdown();
}

void VideoEncoder::shutdown() {
    std::lock_guard lock(m_mtx);
    if (m_sws) {
        sws_freeContext(m_sws);
        m_sws = nullptr;
    }
    if (m_pkt) {
        av_packet_free(&m_pkt);
        m_pkt = nullptr;
    }
    if (m_frame) {
        av_frame_free(&m_frame);
        m_frame = nullptr;
    }
    if (m_ctx) {
        avcodec_free_context(&m_ctx);
        m_ctx = nullptr;
    }
    m_sws_src_w = 0;
    m_sws_src_h = 0;
    m_sws_src_fmt = 0xFFFFFFFFu;
    m_pts = 0;
}

bool VideoEncoder::try_open_encoder(const char* name, EmuStreamEncoderPref kind,
                                    uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps) {
    const AVCodec* codec = avcodec_find_encoder_by_name(name);
    if (!codec)
        return false;

    AVCodecContext* ctx = avcodec_alloc_context3(codec);
    if (!ctx)
        return false;

    ctx->width = static_cast<int>(width);
    ctx->height = static_cast<int>(height);
    ctx->time_base = AVRational{ 1, static_cast<int>(fps > 0 ? fps : 60) };
    ctx->framerate = AVRational{ static_cast<int>(fps > 0 ? fps : 60), 1 };
    ctx->bit_rate = static_cast<int64_t>(bitrate_kbps > 0 ? bitrate_kbps : 8000) * 1000;
    ctx->rc_max_rate = ctx->bit_rate;
    ctx->rc_buffer_size = static_cast<int>(ctx->bit_rate / 2);
    ctx->gop_size = static_cast<int>((fps > 0 ? fps : 60) * 2);
    ctx->max_b_frames = 0;
    ctx->refs = 1;
    ctx->colorspace = AVCOL_SPC_BT709;
    ctx->color_primaries = AVCOL_PRI_BT709;
    ctx->color_trc = AVCOL_TRC_BT709;
    ctx->color_range = AVCOL_RANGE_MPEG;
    ctx->flags &= ~AV_CODEC_FLAG_GLOBAL_HEADER; // emit Annex-B SPS/PPS inline on IDR frames!

    if (kind == EMU_STREAM_ENCODER_AMF) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "usage", "ultralowlatency", 0);
        av_opt_set(ctx->priv_data, "profile", "high", 0);
        av_opt_set(ctx->priv_data, "quality", "balanced", 0);
        av_opt_set(ctx->priv_data, "rc", "cbr", 0);
        av_opt_set_int(ctx->priv_data, "vbaq", 1, 0);
        av_opt_set_int(ctx->priv_data, "forced_idr", 1, 0);
        av_opt_set_int(ctx->priv_data, "latency", 1, 0);
        av_opt_set_int(ctx->priv_data, "async_depth", 1, 0);
        av_opt_set_int(ctx->priv_data, "frame_skipping", 0, 0);
        av_opt_set_int(ctx->priv_data, "filler_data", 0, 0);
        av_opt_set_int(ctx->priv_data, "aud", 0, 0);
        av_opt_set_int(ctx->priv_data, "enforce_hrd", 1, 0);
    } else if (kind == EMU_STREAM_ENCODER_NVENC) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "profile", "high", 0);
        av_opt_set(ctx->priv_data, "preset", "p3", 0);
        av_opt_set(ctx->priv_data, "tune", "ull", 0);
        av_opt_set(ctx->priv_data, "rc", "cbr", 0);
        av_opt_set_int(ctx->priv_data, "zerolatency", 1, 0);
        av_opt_set_int(ctx->priv_data, "delay", 0, 0);
    } else if (kind == EMU_STREAM_ENCODER_QSV) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "profile", "high", 0);
        av_opt_set(ctx->priv_data, "preset", "fast", 0);
        av_opt_set_int(ctx->priv_data, "low_power", 1, 0);
        av_opt_set_int(ctx->priv_data, "async_depth", 1, 0);
    } else {
        // libx264 low-latency software fallback (superfast keeps CABAC & deblocking for cleaner edges)
        ctx->pix_fmt = AV_PIX_FMT_YUV420P;
        ctx->thread_count = 4;
        ctx->thread_type = FF_THREAD_SLICE;
        av_opt_set(ctx->priv_data, "profile", "high", 0);
        av_opt_set(ctx->priv_data, "preset", "superfast", 0);
        av_opt_set(ctx->priv_data, "tune", "zerolatency", 0);
        av_opt_set(ctx->priv_data, "x264-params", "repeat-headers=1:annexb=1:bframes=0:scenecut=0", 0);
    }

    if (avcodec_open2(ctx, codec, nullptr) < 0) {
        avcodec_free_context(&ctx);
        return false;
    }

    m_ctx = ctx;
    m_active_encoder = kind;
    m_encoder_name = name;
    return true;
}

bool VideoEncoder::init(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps,
                        EmuStreamEncoderPref pref, LogFn on_log) {
    shutdown();
    std::lock_guard lock(m_mtx);
    m_on_log = std::move(on_log);

    m_width = width & ~1u;
    m_height = height & ~1u;
    if (m_width < 128) m_width = 854;
    if (m_height < 128) m_height = 480;

    std::vector<std::pair<const char*, EmuStreamEncoderPref>> order;
    if (pref == EMU_STREAM_ENCODER_AMF) {
        order = { {"h264_amf", EMU_STREAM_ENCODER_AMF}, {"libx264", EMU_STREAM_ENCODER_X264} };
    } else if (pref == EMU_STREAM_ENCODER_NVENC) {
        order = { {"h264_nvenc", EMU_STREAM_ENCODER_NVENC}, {"libx264", EMU_STREAM_ENCODER_X264} };
    } else if (pref == EMU_STREAM_ENCODER_QSV) {
        order = { {"h264_qsv", EMU_STREAM_ENCODER_QSV}, {"libx264", EMU_STREAM_ENCODER_X264} };
    } else if (pref == EMU_STREAM_ENCODER_X264) {
        order = { {"libx264", EMU_STREAM_ENCODER_X264} };
    } else {
        // AUTO: prioritize AMD AMF (user GPU), then NVENC, QSV, then libx264
        order = {
            {"h264_amf",   EMU_STREAM_ENCODER_AMF},
            {"h264_nvenc", EMU_STREAM_ENCODER_NVENC},
            {"h264_qsv",   EMU_STREAM_ENCODER_QSV},
            {"libx264",    EMU_STREAM_ENCODER_X264}
        };
    }

    bool opened = false;
    for (const auto& [name, kind] : order) {
        if (try_open_encoder(name, kind, m_width, m_height, fps, bitrate_kbps)) {
            opened = true;
            break;
        }
    }

    if (!opened) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "VideoEncoder: failed to open any H.264 encoder");
        return false;
    }

    m_frame = av_frame_alloc();
    m_frame->format = m_ctx->pix_fmt;
    m_frame->width = m_ctx->width;
    m_frame->height = m_ctx->height;
    m_frame->colorspace = AVCOL_SPC_BT709;
    m_frame->color_primaries = AVCOL_PRI_BT709;
    m_frame->color_trc = AVCOL_TRC_BT709;
    m_frame->color_range = AVCOL_RANGE_MPEG;
    if (av_frame_get_buffer(m_frame, 32) < 0) {
        av_frame_free(&m_frame);
        avcodec_free_context(&m_ctx);
        return false;
    }

    m_pkt = av_packet_alloc();
    m_pts = 0;
    m_force_idr.store(true, std::memory_order_release);

    if (m_on_log) {
        m_on_log(EMU_STREAM_LOG_INFO,
            "VideoEncoder initialized: " + m_encoder_name + " (" +
            std::to_string(m_width) + "x" + std::to_string(m_height) + "@" +
            std::to_string(fps) + "fps, " + std::to_string(bitrate_kbps) + " kbps)");
    }
    return true;
}

bool VideoEncoder::encode_frame(const uint8_t* pixels, uint32_t src_w, uint32_t src_h, uint32_t src_stride,
                                uint32_t src_format, uint64_t frame_index, uint64_t timestamp_ns,
                                EncodedVideoPacket& out_pkt) {
    std::lock_guard lock(m_mtx);
    if (!m_ctx || !m_frame || !m_pkt || !pixels || src_w == 0 || src_h == 0)
        return false;

    AVPixelFormat av_src_fmt = (src_format == EMU_STREAM_PIXEL_BGRA8_UNORM) ? AV_PIX_FMT_BGRA : AV_PIX_FMT_RGBA;
    if (!m_sws || m_sws_src_w != src_w || m_sws_src_h != src_h || m_sws_src_fmt != src_format) {
        if (m_sws) sws_freeContext(m_sws);
        // Use high-precision Bicubic scaling + full chroma interpolation instead of FAST_BILINEAR
        // to avoid stair-stepping/aliasing when upscaling native 854x480 GamePad output to 720p/1080p.
        m_sws = sws_getContext(
            static_cast<int>(src_w), static_cast<int>(src_h), av_src_fmt,
            m_ctx->width, m_ctx->height, m_ctx->pix_fmt,
            SWS_BICUBIC | SWS_ACCURATE_RND | SWS_FULL_CHR_H_INT, nullptr, nullptr, nullptr);
        if (!m_sws) return false;
        const int* coeffs = sws_getCoefficients(SWS_CS_ITU709);
        sws_setColorspaceDetails(m_sws, coeffs, 1 /* src full-range RGB */,
                                 coeffs, 0 /* dst MPEG limited YUV */,
                                 0, 1 << 16, 1 << 16);
        m_sws_src_w = src_w;
        m_sws_src_h = src_h;
        m_sws_src_fmt = src_format;
    }

    if (av_frame_make_writable(m_frame) < 0)
        return false;

    const uint8_t* src_slices[1] = { pixels };
    int src_strides[1] = { static_cast<int>(src_stride) };
    sws_scale(m_sws, src_slices, src_strides, 0, static_cast<int>(src_h), m_frame->data, m_frame->linesize);

    m_frame->pts = m_pts++;
    bool want_idr = m_force_idr.exchange(false, std::memory_order_acq_rel);
    m_frame->pict_type = want_idr ? AV_PICTURE_TYPE_I : AV_PICTURE_TYPE_NONE;
#if defined(AV_FRAME_FLAG_KEY)
    if (want_idr) m_frame->flags |= AV_FRAME_FLAG_KEY;
    else          m_frame->flags &= ~AV_FRAME_FLAG_KEY;
#endif

    if (avcodec_send_frame(m_ctx, m_frame) < 0)
        return false;

    int rc = avcodec_receive_packet(m_ctx, m_pkt);
    if (rc < 0)
        return false;

    out_pkt.data.assign(m_pkt->data, m_pkt->data + m_pkt->size);
    out_pkt.frame_index = frame_index;
    out_pkt.timestamp_ns = timestamp_ns;
    // Detect true IDR strictly from the emitted packet (never from want_idr, which may belong to a buffered frame)
    out_pkt.is_idr = (m_pkt->flags & AV_PKT_FLAG_KEY) != 0;

    av_packet_unref(m_pkt);
    return !out_pkt.data.empty();
}

} // namespace emustream
