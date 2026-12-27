#define EMU_STREAM_EXPORTS
#include "emu_stream.h"

#include "mdns_advertiser.h"
#include "nvhttp_server.h"
#include "rtsp_server.h"
#include "stream_session.h"
#include "video_encoder.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#endif

namespace {

void ensure_wsa() {
#if defined(_WIN32)
    static bool s_wsa_inited = false;
    if (!s_wsa_inited) {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        s_wsa_inited = true;
    }
#endif
}

} // namespace

struct EmuStreamInstance {
    std::mutex mutex;
    EmuStreamConfig config{};
    EmuStreamCallbacks callbacks{};
    EmuStreamStatus status{};
    bool running{ false };
    bool pairing_requested{ false };
    uint16_t active_http_port{ 0 };

    // Extended options (set via SetOption)
    std::string bind_address;          // "" = Auto (0.0.0.0)
    std::string app_name;              // "" = fallback to host_name / "EmuStream"
    uint32_t default_width{ 854 };
    uint32_t default_height{ 480 };
    uint32_t target_screen_id{ 0 };
    bool preserve_aspect_ratio{ true };

    emustream::NvHttpServer http_server;
    emustream::RtspServer rtsp_server;
    emustream::MdnsAdvertiser mdns;
    emustream::StreamSession session;

    void log(int32_t level, const std::string& msg) {
        if (callbacks.on_log)
            callbacks.on_log(level, msg.c_str(), callbacks.user_data);
    }

    void notify_status_locked() {
        status.struct_size = sizeof(EmuStreamStatus);
        status.paired_clients = http_server.paired_client_count();
        status.active_port = active_http_port;
        if (!running) {
            status.state = EMU_STREAM_STATE_STOPPED;
        } else if (session.is_running()) {
            status.state = EMU_STREAM_STATE_STREAMING;
            status.active_encoder = session.active_encoder();
            status.frames_submitted = session.frames_submitted();
            status.frames_dropped = session.frames_dropped();
            status.current_fps = session.current_fps();
            status.bitrate_kbps = session.bitrate_kbps();
            std::snprintf(status.client_name, sizeof(status.client_name), "%s", session.client_name().c_str());
        } else if (pairing_requested) {
            status.state = EMU_STREAM_STATE_PAIRING_REQUESTED;
        } else {
            status.state = EMU_STREAM_STATE_IDLE_WAITING;
            status.current_fps = 0.0f;
        }
        if (callbacks.on_status) {
            EmuStreamStatus snap = status;
            callbacks.on_status(&snap, callbacks.user_data);
        }
    }
};

namespace {

int32_t api_GetInfo(EmuStreamLibraryInfo* out_info) {
    if (!out_info) return EMU_STREAM_ERR_INVALID_ARG;
    if (out_info->struct_size < sizeof(EmuStreamLibraryInfo)) return EMU_STREAM_ERR_STRUCT_SIZE;

    const auto probed = emustream::VideoEncoder::probe_capabilities();

    std::memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = sizeof(EmuStreamLibraryInfo);
    out_info->api_version = EMU_STREAM_API_VERSION;
    out_info->capabilities =
        EMU_STREAM_CAP_VIDEO_RGBA8 |
        EMU_STREAM_CAP_VIDEO_BGRA8 |
        EMU_STREAM_CAP_AUDIO_PCM16 |
        EMU_STREAM_CAP_INPUT_TOUCH |
        EMU_STREAM_CAP_INPUT_GAMEPAD |
        EMU_STREAM_CAP_INPUT_MOTION |
        EMU_STREAM_CAP_HAPTICS_RUMBLE |
        EMU_STREAM_CAP_PAIRING_PIN |
        EMU_STREAM_CAP_MDNS |
        EMU_STREAM_CAP_NETWORK_ADDR |
        probed.capability_flags;
    std::snprintf(out_info->name, sizeof(out_info->name), "Moonlight GameStream Host");
    std::snprintf(out_info->version, sizeof(out_info->version), "0.7.0");
    return EMU_STREAM_OK;
}

int32_t api_Create(const EmuStreamConfig* config,
                   const EmuStreamCallbacks* callbacks,
                   EmuStreamHandle* out_handle) {
    if (!config || !out_handle) return EMU_STREAM_ERR_INVALID_ARG;
    if (config->struct_size < sizeof(EmuStreamConfig)) return EMU_STREAM_ERR_STRUCT_SIZE;
    if (callbacks && callbacks->struct_size < sizeof(EmuStreamCallbacks)) return EMU_STREAM_ERR_STRUCT_SIZE;

    ensure_wsa();

    auto* inst = new EmuStreamInstance();
    inst->config = *config;
    if (callbacks) inst->callbacks = *callbacks;
    if (config->target_width >= 128 && config->target_height >= 128) {
        inst->default_width = config->target_width;
        inst->default_height = config->target_height;
    }
    inst->status.struct_size = sizeof(EmuStreamStatus);
    inst->status.state = EMU_STREAM_STATE_STOPPED;
    inst->status.bitrate_kbps = config->bitrate_kbps ? config->bitrate_kbps : 8000u;

    *out_handle = inst;
    return EMU_STREAM_OK;
}

int32_t api_Stop(EmuStreamHandle handle) {
    if (!handle) return EMU_STREAM_ERR_INVALID_ARG;
    {
        std::lock_guard lock(handle->mutex);
        if (!handle->running)
            return EMU_STREAM_ERR_NOT_RUNNING;
        handle->running = false;
        handle->pairing_requested = false;
    }

    handle->session.stop();
    handle->rtsp_server.stop();
    handle->mdns.stop();
    handle->http_server.stop();

    {
        std::lock_guard lock(handle->mutex);
        handle->notify_status_locked();
    }
    return EMU_STREAM_OK;
}

void api_Destroy(EmuStreamHandle handle) {
    if (!handle) return;
    api_Stop(handle);
    delete handle;
}

int32_t api_Start(EmuStreamHandle handle) {
    if (!handle) return EMU_STREAM_ERR_INVALID_ARG;

    std::lock_guard lock(handle->mutex);
    if (handle->running)
        return EMU_STREAM_ERR_ALREADY_RUNNING;

    const std::string host_name = handle->config.host_name[0] ? handle->config.host_name : "EmuStream";
    const std::string app_name  = handle->app_name.empty() ? host_name : handle->app_name;
    const std::string state_dir = handle->config.state_dir[0] ? handle->config.state_dir : "emu_stream_state";
    const std::string bind_ip   = emustream::MdnsAdvertiser::is_specific_ipv4(handle->bind_address)
                                    ? handle->bind_address : "";
    const auto probed = emustream::VideoEncoder::probe_capabilities();
    const bool hevc_ok = probed.hevc_available;

    auto log_fn = [handle](int32_t lvl, const std::string& msg) {
        handle->log(lvl, msg);
    };

    std::vector<uint16_t> candidate_ports;
    if (handle->config.base_port != 0) {
        candidate_ports.push_back(handle->config.base_port);
    } else {
        candidate_ports = { 47989u, 48089u, 48189u };
    }

    uint16_t chosen_http = 0;
    for (uint16_t base_port : candidate_ports) {
        const uint16_t http_port    = base_port;
        const uint16_t https_port   = static_cast<uint16_t>(base_port - 5u);
        const uint16_t rtsp_port    = static_cast<uint16_t>(base_port + 21u);
        const uint16_t video_port   = static_cast<uint16_t>(base_port + 9u);
        const uint16_t control_port = static_cast<uint16_t>(base_port + 10u);
        const uint16_t audio_port   = static_cast<uint16_t>(base_port + 11u);

        bool rtsp_ok = handle->rtsp_server.start(
            bind_ip, rtsp_port, video_port, audio_port, control_port,
            handle->default_width, handle->default_height, hevc_ok,
            log_fn,
            [handle, bind_ip, video_port, audio_port, control_port, log_fn](
                std::shared_ptr<emustream::LaunchSession> ls,
                const emustream::NegotiatedStreamConfig& neg) -> bool {
                EmuStreamEncoderPref pref{};
                bool enable_audio = true;
                bool preserve_aspect = true;
                uint32_t screen_id = 0;
                uint32_t cfg_bitrate = 0;
                {
                    std::lock_guard lk(handle->mutex);
                    pref = static_cast<EmuStreamEncoderPref>(handle->config.encoder_pref);
                    enable_audio = (handle->config.enable_audio != 0);
                    preserve_aspect = handle->preserve_aspect_ratio;
                    screen_id = handle->target_screen_id;
                    cfg_bitrate = handle->config.bitrate_kbps;
                }
                emustream::NegotiatedStreamConfig effective_neg = neg;
                if (cfg_bitrate > 0 &&
                    (effective_neg.bitrate_kbps == 0 || cfg_bitrate < effective_neg.bitrate_kbps)) {
                    effective_neg.bitrate_kbps = cfg_bitrate;
                }
                bool ok = handle->session.start(
                    std::move(ls), effective_neg, bind_ip, pref, enable_audio,
                    preserve_aspect, screen_id,
                    video_port, audio_port, control_port,
                    handle->callbacks, log_fn,
                    [handle]() {
                        std::lock_guard lk(handle->mutex);
                        handle->notify_status_locked();
                    });
                if (ok) {
                    std::lock_guard lk(handle->mutex);
                    handle->notify_status_locked();
                }
                return ok;
            });
        if (!rtsp_ok)
            continue;

        bool http_ok = handle->http_server.start(
            host_name, app_name, state_dir, bind_ip,
            http_port, https_port, rtsp_port,
            handle->default_width, handle->default_height, hevc_ok,
            log_fn,
            [handle](bool pairing_req, uint32_t /*paired_count*/, const std::string& client_name) {
                std::lock_guard lk(handle->mutex);
                handle->pairing_requested = pairing_req;
                if (!client_name.empty())
                    std::snprintf(handle->status.client_name, sizeof(handle->status.client_name), "%s", client_name.c_str());
                handle->notify_status_locked();
            },
            [handle](std::shared_ptr<emustream::LaunchSession> ls) {
                handle->rtsp_server.queue_launch_session(std::move(ls));
            },
            [handle]() {
                handle->session.stop();
                std::lock_guard lk(handle->mutex);
                handle->notify_status_locked();
            },
            [handle]() -> bool {
                return handle->session.is_running();
            });

        if (http_ok) {
            chosen_http = http_port;
            break;
        }
        handle->rtsp_server.stop();
    }

    if (chosen_http == 0) {
        std::snprintf(handle->status.last_error, sizeof(handle->status.last_error),
            "Failed to bind GameStream ports (47989/48089/48189 in use)");
        handle->status.state = EMU_STREAM_STATE_ERROR;
        return EMU_STREAM_ERR_NETWORK;
    }

    handle->active_http_port = chosen_http;
    if (handle->config.enable_mdns) {
        handle->mdns.start(host_name, chosen_http, bind_ip);
    }

    handle->running = true;
    handle->status.last_error[0] = '\0';
    handle->notify_status_locked();

    std::string ip = emustream::MdnsAdvertiser::detect_local_ipv4(bind_ip);
    handle->log(EMU_STREAM_LOG_INFO,
        "Moonlight GameStream Host ready at " + ip + ":" + std::to_string(chosen_http) +
        (bind_ip.empty() ? " (auto adapter)" : " (bound to " + bind_ip + ")") +
        (hevc_ok ? " [H.264+HEVC]" : " [H.264]"));
    return EMU_STREAM_OK;
}

int32_t api_UpdateConfig(EmuStreamHandle handle, const EmuStreamConfig* config) {
    if (!handle || !config) return EMU_STREAM_ERR_INVALID_ARG;
    if (config->struct_size < sizeof(EmuStreamConfig)) return EMU_STREAM_ERR_STRUCT_SIZE;
    std::lock_guard lock(handle->mutex);
    handle->config = *config;
    if (handle->session.is_running()) {
        handle->session.update_live_config(
            config->bitrate_kbps,
            config->enable_audio != 0,
            handle->preserve_aspect_ratio);
    }
    handle->notify_status_locked();
    return EMU_STREAM_OK;
}

int32_t api_SubmitVideoFrame(EmuStreamHandle handle, const EmuStreamVideoFrame* frame) {
    if (!handle || !frame) return EMU_STREAM_ERR_INVALID_ARG;
    if (frame->struct_size < sizeof(EmuStreamVideoFrame)) return EMU_STREAM_ERR_STRUCT_SIZE;
    if (!handle->session.is_running())
        return EMU_STREAM_OK;
    handle->session.submit_video_frame(*frame);
    return EMU_STREAM_OK;
}

int32_t api_SubmitAudioFrame(EmuStreamHandle handle, const EmuStreamAudioFrame* frame) {
    if (!handle || !frame) return EMU_STREAM_ERR_INVALID_ARG;
    if (frame->struct_size < sizeof(EmuStreamAudioFrame)) return EMU_STREAM_ERR_STRUCT_SIZE;
    if (!handle->session.is_running())
        return EMU_STREAM_OK;
    handle->session.submit_audio_frame(*frame);
    return EMU_STREAM_OK;
}

int32_t api_SubmitPairingPin(EmuStreamHandle handle, const char* pin) {
    if (!handle || !pin) return EMU_STREAM_ERR_INVALID_ARG;
    return handle->http_server.submit_pairing_pin(pin);
}

int32_t api_UnpairAll(EmuStreamHandle handle) {
    if (!handle) return EMU_STREAM_ERR_INVALID_ARG;
    return handle->http_server.unpair_all();
}

int32_t api_GetStatus(EmuStreamHandle handle, EmuStreamStatus* out_status) {
    if (!handle || !out_status) return EMU_STREAM_ERR_INVALID_ARG;
    if (out_status->struct_size < sizeof(EmuStreamStatus)) return EMU_STREAM_ERR_STRUCT_SIZE;
    std::lock_guard lock(handle->mutex);
    handle->notify_status_locked();
    *out_status = handle->status;
    return EMU_STREAM_OK;
}

int32_t api_SetOption(EmuStreamHandle handle, const char* key, const char* value) {
    if (!handle || !key || !value) return EMU_STREAM_ERR_INVALID_ARG;
    std::lock_guard lock(handle->mutex);
    if (std::strcmp(key, "bitrate_kbps") == 0) {
        uint32_t br = static_cast<uint32_t>(std::strtoul(value, nullptr, 10));
        if (br >= 500 && br <= 50000) {
            handle->config.bitrate_kbps = br;
            if (handle->session.is_running()) {
                handle->session.update_live_config(br, handle->config.enable_audio != 0, handle->preserve_aspect_ratio);
            }
            return EMU_STREAM_OK;
        }
        return EMU_STREAM_ERR_INVALID_ARG;
    }
    if (std::strcmp(key, "bind_address") == 0) {
        std::string ip(value);
        if (ip.empty() || ip == "0.0.0.0" || ip == "auto") {
            handle->bind_address.clear();
            return EMU_STREAM_OK;
        }
        if (emustream::MdnsAdvertiser::is_specific_ipv4(ip)) {
            handle->bind_address = ip;
            return EMU_STREAM_OK;
        }
        return EMU_STREAM_ERR_INVALID_ARG;
    }
    if (std::strcmp(key, "app_name") == 0) {
        handle->app_name = value;
        return EMU_STREAM_OK;
    }
    if (std::strcmp(key, "default_resolution") == 0) {
        unsigned w = 0, h = 0;
        if (std::sscanf(value, "%ux%u", &w, &h) == 2 && w >= 128 && h >= 128 && w <= 7680 && h <= 4320) {
            handle->default_width = w & ~1u;
            handle->default_height = h & ~1u;
            return EMU_STREAM_OK;
        }
        return EMU_STREAM_ERR_INVALID_ARG;
    }
    if (std::strcmp(key, "target_screen_id") == 0) {
        uint32_t sid = static_cast<uint32_t>(std::strtoul(value, nullptr, 10));
        handle->target_screen_id = sid;
        handle->session.set_target_screen_id(sid);
        return EMU_STREAM_OK;
    }
    if (std::strcmp(key, "preserve_aspect_ratio") == 0) {
        bool preserve = (std::strcmp(value, "0") != 0 && std::strcmp(value, "false") != 0);
        handle->preserve_aspect_ratio = preserve;
        if (handle->session.is_running()) {
            handle->session.update_live_config(handle->config.bitrate_kbps, handle->config.enable_audio != 0, preserve);
        }
        return EMU_STREAM_OK;
    }
    return EMU_STREAM_ERR_NOT_IMPLEMENTED;
}

int32_t api_GetOption(EmuStreamHandle handle, const char* key, char* out_buf, uint32_t out_buf_size) {
    if (!key || !out_buf || out_buf_size == 0) return EMU_STREAM_ERR_INVALID_ARG;
    ensure_wsa();

    std::string val;
    if (std::strcmp(key, "network_adapters") == 0) {
        std::ostringstream ss;
        ss << "\tAuto (All interfaces)\n";
        for (const auto& a : emustream::MdnsAdvertiser::list_ipv4_adapters()) {
            ss << a.ipv4 << "\t" << a.label << "\n";
        }
        val = ss.str();
    } else if (std::strcmp(key, "active_ip") == 0) {
        std::string bind_ip;
        if (handle) {
            std::lock_guard lock(handle->mutex);
            bind_ip = handle->bind_address;
        }
        val = emustream::MdnsAdvertiser::detect_local_ipv4(bind_ip);
    } else if (std::strcmp(key, "active_codec") == 0) {
        if (!handle) return EMU_STREAM_ERR_INVALID_ARG;
        val = (handle->session.active_codec() == emustream::VideoCodec::HEVC) ? "HEVC" : "H.264";
    } else {
        return EMU_STREAM_ERR_NOT_IMPLEMENTED;
    }

    std::snprintf(out_buf, out_buf_size, "%s", val.c_str());
    return EMU_STREAM_OK;
}

int32_t api_SendRumble(EmuStreamHandle handle, uint16_t low_freq, uint16_t high_freq) {
    if (!handle) return EMU_STREAM_ERR_INVALID_ARG;
    handle->session.send_rumble(low_freq, high_freq);
    return EMU_STREAM_OK;
}

} // namespace

EMU_STREAM_EXPORT int32_t EmuStream_GetApi(uint32_t requested_version, EmuStreamApi* out_api) {
    if (!out_api) return EMU_STREAM_ERR_INVALID_ARG;
    if (requested_version != EMU_STREAM_API_VERSION) return EMU_STREAM_ERR_UNSUPPORTED_API;
    const uint32_t caller_size = out_api->struct_size;
    if (caller_size < offsetof(EmuStreamApi, SetOption)) return EMU_STREAM_ERR_STRUCT_SIZE;

    std::memset(out_api, 0, caller_size);
    out_api->struct_size      = (caller_size >= sizeof(EmuStreamApi)) ? sizeof(EmuStreamApi) : caller_size;
    out_api->api_version      = EMU_STREAM_API_VERSION;
    out_api->GetInfo          = &api_GetInfo;
    out_api->Create           = &api_Create;
    out_api->Destroy          = &api_Destroy;
    out_api->Start            = &api_Start;
    out_api->Stop             = &api_Stop;
    out_api->UpdateConfig     = &api_UpdateConfig;
    out_api->SubmitVideoFrame = &api_SubmitVideoFrame;
    out_api->SubmitAudioFrame = &api_SubmitAudioFrame;
    out_api->SubmitPairingPin = &api_SubmitPairingPin;
    out_api->UnpairAll        = &api_UnpairAll;
    out_api->GetStatus        = &api_GetStatus;
    if (caller_size >= offsetof(EmuStreamApi, SetOption) + sizeof(out_api->SetOption)) {
        out_api->SetOption    = &api_SetOption;
    }
    if (caller_size >= offsetof(EmuStreamApi, GetOption) + sizeof(out_api->GetOption)) {
        out_api->GetOption    = &api_GetOption;
    }
    if (caller_size >= offsetof(EmuStreamApi, SendRumble) + sizeof(out_api->SendRumble)) {
        out_api->SendRumble   = &api_SendRumble;
    }
    return EMU_STREAM_OK;
}
