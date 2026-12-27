#include "video_encoder.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <tuple>
#include <vector>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/hwcontext.h>
#include <libavutil/imgutils.h>
#include <libavutil/log.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
}

namespace emustream {

namespace {

bool probe_single_encoder(const char* name, EmuStreamEncoderPref kind, VideoCodec codec) {
    const AVCodec* avc = avcodec_find_encoder_by_name(name);
    if (!avc)
        return false;

    AVCodecContext* ctx = avcodec_alloc_context3(avc);
    if (!ctx)
        return false;

    ctx->width = 256;
    ctx->height = 256;
    ctx->time_base = AVRational{ 1, 60 };
    ctx->framerate = AVRational{ 60, 1 };
    ctx->bit_rate = 2000000;
    ctx->gop_size = 60;
    ctx->max_b_frames = 0;

    AVBufferRef* hw_dev = nullptr;
    if (kind == EMU_STREAM_ENCODER_VAAPI) {
#if !defined(_WIN32)
        if (av_hwdevice_ctx_create(&hw_dev, AV_HWDEVICE_TYPE_VAAPI, nullptr, nullptr, 0) < 0) {
            if (av_hwdevice_ctx_create(&hw_dev, AV_HWDEVICE_TYPE_VAAPI, "/dev/dri/renderD128", nullptr, 0) < 0) {
                avcodec_free_context(&ctx);
                return false;
            }
        }
        AVBufferRef* hw_frames = av_hwframe_ctx_alloc(hw_dev);
        if (!hw_frames) {
            av_buffer_unref(&hw_dev);
            avcodec_free_context(&ctx);
            return false;
        }
        auto* fc = reinterpret_cast<AVHWFramesContext*>(hw_frames->data);
        fc->format = AV_PIX_FMT_VAAPI;
        fc->sw_format = AV_PIX_FMT_NV12;
        fc->width = ctx->width;
        fc->height = ctx->height;
        fc->initial_pool_size = 4;
        if (av_hwframe_ctx_init(hw_frames) < 0) {
            av_buffer_unref(&hw_frames);
            av_buffer_unref(&hw_dev);
            avcodec_free_context(&ctx);
            return false;
        }
        ctx->pix_fmt = AV_PIX_FMT_VAAPI;
        ctx->hw_frames_ctx = hw_frames;
#else
        avcodec_free_context(&ctx);
        return false;
#endif
    } else if (kind == EMU_STREAM_ENCODER_X264) {
        ctx->pix_fmt = AV_PIX_FMT_YUV420P;
        av_opt_set(ctx->priv_data, "preset", "ultrafast", 0);
        av_opt_set(ctx->priv_data, "tune", "zerolatency", 0);
    } else {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        if (kind == EMU_STREAM_ENCODER_AMF) {
            av_opt_set(ctx->priv_data, "usage", "ultralowlatency", 0);
        } else if (kind == EMU_STREAM_ENCODER_NVENC) {
            av_opt_set(ctx->priv_data, "preset", "p1", 0);
            av_opt_set(ctx->priv_data, "tune", "ull", 0);
        }
    }
    (void)codec;

    bool ok = (avcodec_open2(ctx, avc, nullptr) >= 0);
    avcodec_free_context(&ctx);
    if (hw_dev) av_buffer_unref(&hw_dev);
    return ok;
}

void fill_frame_black(AVFrame* f) {
    if (!f) return;
    // MPEG limited-range black: Y = 16, U/V = 128
    if (f->data[0]) {
        for (int y = 0; y < f->height; ++y) {
            std::memset(f->data[0] + static_cast<size_t>(y) * f->linesize[0], 16, static_cast<size_t>(f->width));
        }
    }
    if (f->format == AV_PIX_FMT_NV12 && f->data[1]) {
        for (int y = 0; y < f->height / 2; ++y) {
            std::memset(f->data[1] + static_cast<size_t>(y) * f->linesize[1], 128, static_cast<size_t>(f->width));
        }
    } else if (f->format == AV_PIX_FMT_YUV420P && f->data[1] && f->data[2]) {
        for (int y = 0; y < f->height / 2; ++y) {
            std::memset(f->data[1] + static_cast<size_t>(y) * f->linesize[1], 128, static_cast<size_t>(f->width / 2));
            std::memset(f->data[2] + static_cast<size_t>(y) * f->linesize[2], 128, static_cast<size_t>(f->width / 2));
        }
    }
}

void blit_yuv_subrect(AVFrame* dst, const AVFrame* src, uint32_t off_x, uint32_t off_y) {
    // Copy Y plane
    for (int y = 0; y < src->height; ++y) {
        std::memcpy(
            dst->data[0] + static_cast<size_t>(off_y + y) * dst->linesize[0] + off_x,
            src->data[0] + static_cast<size_t>(y) * src->linesize[0],
            static_cast<size_t>(src->width));
    }
    if (dst->format == AV_PIX_FMT_NV12) {
        for (int y = 0; y < src->height / 2; ++y) {
            std::memcpy(
                dst->data[1] + static_cast<size_t>(off_y / 2 + y) * dst->linesize[1] + off_x,
                src->data[1] + static_cast<size_t>(y) * src->linesize[1],
                static_cast<size_t>(src->width));
        }
    } else if (dst->format == AV_PIX_FMT_YUV420P) {
        for (int y = 0; y < src->height / 2; ++y) {
            std::memcpy(
                dst->data[1] + static_cast<size_t>(off_y / 2 + y) * dst->linesize[1] + off_x / 2,
                src->data[1] + static_cast<size_t>(y) * src->linesize[1],
                static_cast<size_t>(src->width / 2));
            std::memcpy(
                dst->data[2] + static_cast<size_t>(off_y / 2 + y) * dst->linesize[2] + off_x / 2,
                src->data[2] + static_cast<size_t>(y) * src->linesize[2],
                static_cast<size_t>(src->width / 2));
        }
    }
}

} // namespace

VideoEncoder::~VideoEncoder() {
    shutdown();
}

EncoderProbeResult VideoEncoder::probe_capabilities() {
    static std::once_flag s_once;
    static EncoderProbeResult s_cached{};
    std::call_once(s_once, []() {
        const int prev_lvl = av_log_get_level();
        av_log_set_level(AV_LOG_QUIET);

        uint32_t caps = 0;
        bool hevc = false;

        if (probe_single_encoder("h264_amf", EMU_STREAM_ENCODER_AMF, VideoCodec::H264))
            caps |= EMU_STREAM_CAP_ENC_HW_AMF;
        if (probe_single_encoder("h264_nvenc", EMU_STREAM_ENCODER_NVENC, VideoCodec::H264))
            caps |= EMU_STREAM_CAP_ENC_HW_NVENC;
        if (probe_single_encoder("h264_qsv", EMU_STREAM_ENCODER_QSV, VideoCodec::H264))
            caps |= EMU_STREAM_CAP_ENC_HW_QSV;
        if (probe_single_encoder("h264_vaapi", EMU_STREAM_ENCODER_VAAPI, VideoCodec::H264))
            caps |= EMU_STREAM_CAP_ENC_HW_VAAPI;
        if (probe_single_encoder("libx264", EMU_STREAM_ENCODER_X264, VideoCodec::H264))
            caps |= EMU_STREAM_CAP_ENC_SW_X264;

        // Probe HW HEVC encoders (software HEVC is too slow for 60fps ultralowlatency)
        if ((caps & EMU_STREAM_CAP_ENC_HW_AMF) && probe_single_encoder("hevc_amf", EMU_STREAM_ENCODER_AMF, VideoCodec::HEVC))
            hevc = true;
        if (!hevc && (caps & EMU_STREAM_CAP_ENC_HW_NVENC) && probe_single_encoder("hevc_nvenc", EMU_STREAM_ENCODER_NVENC, VideoCodec::HEVC))
            hevc = true;
        if (!hevc && (caps & EMU_STREAM_CAP_ENC_HW_QSV) && probe_single_encoder("hevc_qsv", EMU_STREAM_ENCODER_QSV, VideoCodec::HEVC))
            hevc = true;
        if (!hevc && (caps & EMU_STREAM_CAP_ENC_HW_VAAPI) && probe_single_encoder("hevc_vaapi", EMU_STREAM_ENCODER_VAAPI, VideoCodec::HEVC))
            hevc = true;

        if (hevc)
            caps |= EMU_STREAM_CAP_VIDEO_HEVC;

        av_log_set_level(prev_lvl);
        s_cached.capability_flags = caps;
        s_cached.hevc_available = hevc;
    });
    return s_cached;
}

void VideoEncoder::free_sws_locked() {
    if (m_sws) {
        sws_freeContext(m_sws);
        m_sws = nullptr;
    }
    if (m_scaled_frame) {
        av_frame_free(&m_scaled_frame);
        m_scaled_frame = nullptr;
    }
    m_sws_src_w = 0;
    m_sws_src_h = 0;
    m_sws_src_fmt = 0xFFFFFFFFu;
}

void VideoEncoder::free_codec_locked() {
    free_sws_locked();
    if (m_pkt) {
        av_packet_free(&m_pkt);
        m_pkt = nullptr;
    }
    if (m_hw_frame) {
        av_frame_free(&m_hw_frame);
        m_hw_frame = nullptr;
    }
    if (m_frame) {
        av_frame_free(&m_frame);
        m_frame = nullptr;
    }
    if (m_ctx) {
        avcodec_free_context(&m_ctx);
        m_ctx = nullptr;
    }
    if (m_hw_device_ctx) {
        av_buffer_unref(&m_hw_device_ctx);
        m_hw_device_ctx = nullptr;
    }
    m_sw_pix_fmt = -1;
}

void VideoEncoder::shutdown() {
    std::lock_guard lock(m_mtx);
    free_codec_locked();
    m_pts = 0;
    m_content_rect = ContentRect{};
}

void VideoEncoder::set_bitrate_kbps(uint32_t bitrate_kbps) {
    if (bitrate_kbps < 500 || bitrate_kbps > 50000)
        return;
    if (bitrate_kbps == m_bitrate_kbps.load(std::memory_order_relaxed))
        return;
    m_pending_bitrate_kbps.store(bitrate_kbps, std::memory_order_release);
}

void VideoEncoder::set_preserve_aspect_ratio(bool preserve) {
    m_preserve_aspect_ratio.store(preserve, std::memory_order_release);
}

ContentRect VideoEncoder::content_rect() const {
    std::lock_guard lock(m_mtx);
    return m_content_rect;
}

bool VideoEncoder::try_open_encoder_locked(const char* name, EmuStreamEncoderPref kind, VideoCodec codec_kind,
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
    ctx->flags &= ~AV_CODEC_FLAG_GLOBAL_HEADER; // emit Annex-B SPS/PPS/VPS inline on IDR frames!

    AVBufferRef* hw_dev = nullptr;
    int sw_pix_fmt = AV_PIX_FMT_NV12;

    if (kind == EMU_STREAM_ENCODER_AMF) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        sw_pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "usage", "ultralowlatency", 0);
        if (codec_kind == VideoCodec::H264) {
            av_opt_set(ctx->priv_data, "profile", "high", 0);
            av_opt_set_int(ctx->priv_data, "vbaq", 1, 0);
            av_opt_set_int(ctx->priv_data, "frame_skipping", 0, 0);
        } else {
            av_opt_set(ctx->priv_data, "profile", "main", 0);
            av_opt_set(ctx->priv_data, "header_insertion_mode", "idr", 0);
            av_opt_set_int(ctx->priv_data, "vbaq", 1, 0);
        }
        av_opt_set(ctx->priv_data, "quality", "balanced", 0);
        av_opt_set(ctx->priv_data, "rc", "cbr", 0);
        av_opt_set_int(ctx->priv_data, "forced_idr", 1, 0);
        av_opt_set_int(ctx->priv_data, "latency", 1, 0);
        av_opt_set_int(ctx->priv_data, "async_depth", 1, 0);
        av_opt_set_int(ctx->priv_data, "filler_data", 0, 0);
        av_opt_set_int(ctx->priv_data, "aud", 0, 0);
        av_opt_set_int(ctx->priv_data, "enforce_hrd", 1, 0);
    } else if (kind == EMU_STREAM_ENCODER_NVENC) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        sw_pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "profile", codec_kind == VideoCodec::H264 ? "high" : "main", 0);
        av_opt_set(ctx->priv_data, "preset", "p3", 0);
        av_opt_set(ctx->priv_data, "tune", "ull", 0);
        av_opt_set(ctx->priv_data, "rc", "cbr", 0);
        av_opt_set_int(ctx->priv_data, "zerolatency", 1, 0);
        av_opt_set_int(ctx->priv_data, "forced-idr", 1, 0);
        av_opt_set_int(ctx->priv_data, "aud", 0, 0);
        av_opt_set_int(ctx->priv_data, "delay", 0, 0);
    } else if (kind == EMU_STREAM_ENCODER_QSV) {
        ctx->pix_fmt = AV_PIX_FMT_NV12;
        sw_pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "profile", codec_kind == VideoCodec::H264 ? "high" : "main", 0);
        av_opt_set(ctx->priv_data, "preset", "fast", 0);
        av_opt_set_int(ctx->priv_data, "forced_idr", 1, 0);
        av_opt_set_int(ctx->priv_data, "low_power", 1, 0);
        av_opt_set_int(ctx->priv_data, "async_depth", 1, 0);
    } else if (kind == EMU_STREAM_ENCODER_VAAPI) {
#if !defined(_WIN32)
        if (av_hwdevice_ctx_create(&hw_dev, AV_HWDEVICE_TYPE_VAAPI, nullptr, nullptr, 0) < 0) {
            if (av_hwdevice_ctx_create(&hw_dev, AV_HWDEVICE_TYPE_VAAPI, "/dev/dri/renderD128", nullptr, 0) < 0) {
                avcodec_free_context(&ctx);
                return false;
            }
        }
        AVBufferRef* hw_frames = av_hwframe_ctx_alloc(hw_dev);
        if (!hw_frames) {
            av_buffer_unref(&hw_dev);
            avcodec_free_context(&ctx);
            return false;
        }
        auto* fc = reinterpret_cast<AVHWFramesContext*>(hw_frames->data);
        fc->format = AV_PIX_FMT_VAAPI;
        fc->sw_format = AV_PIX_FMT_NV12;
        fc->width = ctx->width;
        fc->height = ctx->height;
        fc->initial_pool_size = 8;
        if (av_hwframe_ctx_init(hw_frames) < 0) {
            av_buffer_unref(&hw_frames);
            av_buffer_unref(&hw_dev);
            avcodec_free_context(&ctx);
            return false;
        }
        ctx->pix_fmt = AV_PIX_FMT_VAAPI;
        ctx->hw_frames_ctx = hw_frames;
        sw_pix_fmt = AV_PIX_FMT_NV12;
        av_opt_set(ctx->priv_data, "rc_mode", "CBR", 0);
        av_opt_set_int(ctx->priv_data, "async_depth", 1, 0);
        av_opt_set_int(ctx->priv_data, "aud", 0, 0);
#else
        avcodec_free_context(&ctx);
        return false;
#endif
    } else {
        // libx264 low-latency software fallback (superfast keeps CABAC & deblocking for cleaner edges)
        ctx->pix_fmt = AV_PIX_FMT_YUV420P;
        sw_pix_fmt = AV_PIX_FMT_YUV420P;
        ctx->thread_count = 4;
        ctx->thread_type = FF_THREAD_SLICE;
        av_opt_set(ctx->priv_data, "profile", "high", 0);
        av_opt_set(ctx->priv_data, "preset", "superfast", 0);
        av_opt_set(ctx->priv_data, "tune", "zerolatency", 0);
        av_opt_set(ctx->priv_data, "x264-params", "repeat-headers=1:annexb=1:bframes=0:scenecut=0", 0);
    }

    if (avcodec_open2(ctx, codec, nullptr) < 0) {
        avcodec_free_context(&ctx);
        if (hw_dev) av_buffer_unref(&hw_dev);
        return false;
    }

    m_ctx = ctx;
    m_hw_device_ctx = hw_dev;
    m_sw_pix_fmt = sw_pix_fmt;
    m_active_encoder = kind;
    m_active_codec = codec_kind;
    m_encoder_name = name;
    return true;
}

bool VideoEncoder::open_with_order_locked() {
    free_codec_locked();

    using Candidate = std::tuple<const char*, EmuStreamEncoderPref, VideoCodec>;
    std::vector<Candidate> order;

    auto add_codec_candidates = [&](VideoCodec c) {
        const bool is_hevc = (c == VideoCodec::HEVC);
        const char* amf   = is_hevc ? "hevc_amf"   : "h264_amf";
        const char* nvenc = is_hevc ? "hevc_nvenc" : "h264_nvenc";
        const char* qsv   = is_hevc ? "hevc_qsv"   : "h264_qsv";
        const char* vaapi = is_hevc ? "hevc_vaapi" : "h264_vaapi";

        if (m_requested_pref == EMU_STREAM_ENCODER_AMF) {
            order.emplace_back(amf, EMU_STREAM_ENCODER_AMF, c);
        } else if (m_requested_pref == EMU_STREAM_ENCODER_NVENC) {
            order.emplace_back(nvenc, EMU_STREAM_ENCODER_NVENC, c);
        } else if (m_requested_pref == EMU_STREAM_ENCODER_QSV) {
            order.emplace_back(qsv, EMU_STREAM_ENCODER_QSV, c);
        } else if (m_requested_pref == EMU_STREAM_ENCODER_VAAPI) {
            order.emplace_back(vaapi, EMU_STREAM_ENCODER_VAAPI, c);
        } else if (m_requested_pref == EMU_STREAM_ENCODER_X264) {
            if (!is_hevc) order.emplace_back("libx264", EMU_STREAM_ENCODER_X264, VideoCodec::H264);
        } else {
            order.emplace_back(amf,   EMU_STREAM_ENCODER_AMF,   c);
            order.emplace_back(nvenc, EMU_STREAM_ENCODER_NVENC, c);
            order.emplace_back(qsv,   EMU_STREAM_ENCODER_QSV,   c);
            order.emplace_back(vaapi, EMU_STREAM_ENCODER_VAAPI, c);
        }
    };

    if (m_requested_codec == VideoCodec::HEVC) {
        add_codec_candidates(VideoCodec::HEVC);
    }
    // Always allow H.264 fallback (hardware then software)
    add_codec_candidates(VideoCodec::H264);
    order.emplace_back("libx264", EMU_STREAM_ENCODER_X264, VideoCodec::H264);

    const uint32_t br = m_bitrate_kbps.load(std::memory_order_relaxed);
    bool opened = false;
    for (const auto& [name, kind, codec] : order) {
        if (try_open_encoder_locked(name, kind, codec, m_width, m_height, m_fps, br)) {
            opened = true;
            break;
        }
    }

    if (!opened) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "VideoEncoder: failed to open any video encoder");
        return false;
    }

    m_frame = av_frame_alloc();
    m_frame->format = m_sw_pix_fmt;
    m_frame->width = m_ctx->width;
    m_frame->height = m_ctx->height;
    m_frame->colorspace = AVCOL_SPC_BT709;
    m_frame->color_primaries = AVCOL_PRI_BT709;
    m_frame->color_trc = AVCOL_TRC_BT709;
    m_frame->color_range = AVCOL_RANGE_MPEG;
    if (av_frame_get_buffer(m_frame, 32) < 0) {
        free_codec_locked();
        return false;
    }
    fill_frame_black(m_frame);

    if (m_active_encoder == EMU_STREAM_ENCODER_VAAPI) {
        m_hw_frame = av_frame_alloc();
        if (!m_hw_frame) {
            free_codec_locked();
            return false;
        }
    }

    m_pkt = av_packet_alloc();
    m_force_idr.store(true, std::memory_order_release);
    return true;
}

bool VideoEncoder::init(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps,
                        EmuStreamEncoderPref pref, VideoCodec codec, bool preserve_aspect_ratio, LogFn on_log) {
    shutdown();
    std::lock_guard lock(m_mtx);
    m_on_log = std::move(on_log);

    m_width = width & ~1u;
    m_height = height & ~1u;
    if (m_width < 128) m_width = 854;
    if (m_height < 128) m_height = 480;
    m_fps = fps > 0 ? fps : 60;
    m_bitrate_kbps.store(bitrate_kbps > 0 ? bitrate_kbps : 8000, std::memory_order_relaxed);
    m_pending_bitrate_kbps.store(0, std::memory_order_relaxed);
    m_requested_pref = pref;
    m_requested_codec = codec;
    m_preserve_aspect_ratio.store(preserve_aspect_ratio, std::memory_order_relaxed);
    m_pts = 0;

    if (!open_with_order_locked())
        return false;

    if (m_on_log) {
        m_on_log(EMU_STREAM_LOG_INFO,
            "VideoEncoder initialized: " + m_encoder_name + " (" +
            std::to_string(m_width) + "x" + std::to_string(m_height) + "@" +
            std::to_string(m_fps) + "fps, " + std::to_string(m_bitrate_kbps.load()) + " kbps)");
    }
    return true;
}

void VideoEncoder::update_scaler_locked(uint32_t src_w, uint32_t src_h, uint32_t src_format) {
    const bool preserve = m_preserve_aspect_ratio.load(std::memory_order_relaxed);
    if (m_sws && m_sws_src_w == src_w && m_sws_src_h == src_h &&
        m_sws_src_fmt == src_format && m_sws_preserve_aspect == preserve) {
        return;
    }

    free_sws_locked();

    const float src_aspect = static_cast<float>(src_w) / static_cast<float>(src_h);
    const float dst_aspect = static_cast<float>(m_width) / static_cast<float>(m_height);

    uint32_t scaled_w = m_width;
    uint32_t scaled_h = m_height;
    uint32_t off_x = 0;
    uint32_t off_y = 0;

    if (preserve && std::fabs(src_aspect - dst_aspect) > 0.02f) {
        if (dst_aspect > src_aspect) {
            // Pillarbox (e.g. 16:9 or 4:3 screen on 20:9 ultrawide phone)
            scaled_h = m_height;
            scaled_w = static_cast<uint32_t>(std::lround(static_cast<float>(m_height) * src_aspect)) & ~1u;
            scaled_w = std::clamp<uint32_t>(scaled_w, 2u, m_width);
            off_x = ((m_width - scaled_w) / 2u) & ~1u;
            off_y = 0;
        } else {
            // Letterbox (e.g. 16:9 screen on 4:3 tablet)
            scaled_w = m_width;
            scaled_h = static_cast<uint32_t>(std::lround(static_cast<float>(m_width) / src_aspect)) & ~1u;
            scaled_h = std::clamp<uint32_t>(scaled_h, 2u, m_height);
            off_x = 0;
            off_y = ((m_height - scaled_h) / 2u) & ~1u;
        }
    }

    AVPixelFormat av_src_fmt = (src_format == EMU_STREAM_PIXEL_BGRA8_UNORM) ? AV_PIX_FMT_BGRA : AV_PIX_FMT_RGBA;
    m_sws = sws_getContext(
        static_cast<int>(src_w), static_cast<int>(src_h), av_src_fmt,
        static_cast<int>(scaled_w), static_cast<int>(scaled_h), static_cast<AVPixelFormat>(m_sw_pix_fmt),
        SWS_BICUBIC | SWS_ACCURATE_RND | SWS_FULL_CHR_H_INT, nullptr, nullptr, nullptr);
    if (!m_sws)
        return;

    const int* coeffs = sws_getCoefficients(SWS_CS_ITU709);
    sws_setColorspaceDetails(m_sws, coeffs, 1 /* src full-range RGB */,
                             coeffs, 0 /* dst MPEG limited YUV */,
                             0, 1 << 16, 1 << 16);

    if (scaled_w != m_width || scaled_h != m_height) {
        m_scaled_frame = av_frame_alloc();
        m_scaled_frame->format = m_sw_pix_fmt;
        m_scaled_frame->width = static_cast<int>(scaled_w);
        m_scaled_frame->height = static_cast<int>(scaled_h);
        if (av_frame_get_buffer(m_scaled_frame, 32) < 0) {
            av_frame_free(&m_scaled_frame);
            free_sws_locked();
            return;
        }
        fill_frame_black(m_frame);
    }

    m_dst_off_x = off_x;
    m_dst_off_y = off_y;
    m_dst_scaled_w = scaled_w;
    m_dst_scaled_h = scaled_h;
    m_sws_src_w = src_w;
    m_sws_src_h = src_h;
    m_sws_src_fmt = src_format;
    m_sws_preserve_aspect = preserve;

    m_content_rect.u0 = static_cast<float>(off_x) / static_cast<float>(m_width);
    m_content_rect.v0 = static_cast<float>(off_y) / static_cast<float>(m_height);
    m_content_rect.u1 = static_cast<float>(off_x + scaled_w) / static_cast<float>(m_width);
    m_content_rect.v1 = static_cast<float>(off_y + scaled_h) / static_cast<float>(m_height);
}

bool VideoEncoder::encode_frame(const uint8_t* pixels, uint32_t src_w, uint32_t src_h, uint32_t src_stride,
                                uint32_t src_format, uint64_t frame_index, uint64_t timestamp_ns,
                                EncodedVideoPacket& out_pkt) {
    std::lock_guard lock(m_mtx);

    // Apply live bitrate change seamlessly without dropping the session
    const uint32_t pending_br = m_pending_bitrate_kbps.exchange(0, std::memory_order_acq_rel);
    if (pending_br > 0 && m_ctx) {
        m_bitrate_kbps.store(pending_br, std::memory_order_relaxed);
        if (open_with_order_locked()) {
            if (m_on_log) {
                m_on_log(EMU_STREAM_LOG_INFO,
                    "VideoEncoder live bitrate updated: " + std::to_string(pending_br) + " kbps (" + m_encoder_name + ")");
            }
        }
    }

    if (!m_ctx || !m_frame || !m_pkt || !pixels || src_w == 0 || src_h == 0)
        return false;

    update_scaler_locked(src_w, src_h, src_format);
    if (!m_sws)
        return false;

    if (av_frame_make_writable(m_frame) < 0)
        return false;

    const uint8_t* src_slices[1] = { pixels };
    int src_strides[1] = { static_cast<int>(src_stride) };

    if (m_scaled_frame) {
        if (av_frame_make_writable(m_scaled_frame) < 0)
            return false;
        sws_scale(m_sws, src_slices, src_strides, 0, static_cast<int>(src_h),
                  m_scaled_frame->data, m_scaled_frame->linesize);
        fill_frame_black(m_frame);
        blit_yuv_subrect(m_frame, m_scaled_frame, m_dst_off_x, m_dst_off_y);
    } else {
        sws_scale(m_sws, src_slices, src_strides, 0, static_cast<int>(src_h),
                  m_frame->data, m_frame->linesize);
    }

    m_frame->pts = m_pts++;
    bool want_idr = m_force_idr.exchange(false, std::memory_order_acq_rel);
    m_frame->pict_type = want_idr ? AV_PICTURE_TYPE_I : AV_PICTURE_TYPE_NONE;
#if defined(AV_FRAME_FLAG_KEY)
    if (want_idr) m_frame->flags |= AV_FRAME_FLAG_KEY;
    else          m_frame->flags &= ~AV_FRAME_FLAG_KEY;
#endif

    AVFrame* submit_frame = m_frame;
    if (m_active_encoder == EMU_STREAM_ENCODER_VAAPI && m_hw_frame && m_ctx->hw_frames_ctx) {
        av_frame_unref(m_hw_frame);
        if (av_hwframe_get_buffer(m_ctx->hw_frames_ctx, m_hw_frame, 0) < 0)
            return false;
        if (av_hwframe_transfer_data(m_hw_frame, m_frame, 0) < 0)
            return false;
        m_hw_frame->pts = m_frame->pts;
        m_hw_frame->pict_type = m_frame->pict_type;
#if defined(AV_FRAME_FLAG_KEY)
        m_hw_frame->flags = m_frame->flags;
#endif
        submit_frame = m_hw_frame;
    }

    if (avcodec_send_frame(m_ctx, submit_frame) < 0)
        return false;

    int rc = avcodec_receive_packet(m_ctx, m_pkt);
    if (rc < 0)
        return false;

    out_pkt.data.assign(m_pkt->data, m_pkt->data + m_pkt->size);
    out_pkt.frame_index = frame_index;
    out_pkt.timestamp_ns = timestamp_ns;
    // Detect true IDR strictly from the emitted packet
    out_pkt.is_idr = (m_pkt->flags & AV_PKT_FLAG_KEY) != 0;

    av_packet_unref(m_pkt);
    return !out_pkt.data.empty();
}

} // namespace emustream
