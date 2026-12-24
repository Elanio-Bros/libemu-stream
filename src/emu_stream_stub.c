#define EMU_STREAM_EXPORTS
#include "emu_stream.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <direct.h>
#define MKDIR(path) _mkdir(path)
#else
#include <pthread.h>
#include <sys/stat.h>
#define MKDIR(path) mkdir(path, 0755)
#endif

struct EmuStreamInstance
{
#if defined(_WIN32)
    CRITICAL_SECTION mutex;
#else
    pthread_mutex_t mutex;
#endif
    EmuStreamConfig    config;
    EmuStreamCallbacks callbacks;
    EmuStreamStatus    status;

    FILE*    log_file;
    uint64_t saved_frames;
    uint64_t audio_frames_submitted;
    uint64_t first_video_ts_ns;
    uint64_t last_video_ts_ns;
    uint32_t last_width;
    uint32_t last_height;
    uint32_t last_format;
    uint8_t  running;
};

static void lock_inst(struct EmuStreamInstance* inst)
{
#if defined(_WIN32)
    EnterCriticalSection(&inst->mutex);
#else
    pthread_mutex_lock(&inst->mutex);
#endif
}

static void unlock_inst(struct EmuStreamInstance* inst)
{
#if defined(_WIN32)
    LeaveCriticalSection(&inst->mutex);
#else
    pthread_mutex_unlock(&inst->mutex);
#endif
}

static void emit_log(struct EmuStreamInstance* inst, int32_t level, const char* msg)
{
    if (inst->log_file)
    {
        fprintf(inst->log_file, "[lvl=%d] %s\n", level, msg);
        fflush(inst->log_file);
    }
    if (inst->callbacks.on_log)
    {
        inst->callbacks.on_log(level, msg, inst->callbacks.user_data);
    }
}

static void emit_status(struct EmuStreamInstance* inst)
{
    if (inst->callbacks.on_status)
    {
        EmuStreamStatus snap = inst->status;
        snap.struct_size = sizeof(EmuStreamStatus);
        inst->callbacks.on_status(&snap, inst->callbacks.user_data);
    }
}

static int should_save_frame(uint64_t count, uint64_t saved)
{
    if (saved >= 5)
        return 0;
    return (count == 1 || count == 15 || count == 60 || count == 120 || count == 180);
}

static int write_bmp_24(const char* path, const uint8_t* pixels, uint32_t width, uint32_t height, uint32_t stride, uint32_t fmt)
{
    uint32_t row_bytes = width * 3u;
    uint32_t row_padded = (row_bytes + 3u) & ~3u;
    uint32_t pixel_data_size = row_padded * height;
    uint32_t file_size = 54u + pixel_data_size;

    uint8_t header[54];
    memset(header, 0, sizeof(header));
    header[0] = 'B';
    header[1] = 'M';
    header[2] = (uint8_t)(file_size & 0xFFu);
    header[3] = (uint8_t)((file_size >> 8) & 0xFFu);
    header[4] = (uint8_t)((file_size >> 16) & 0xFFu);
    header[5] = (uint8_t)((file_size >> 24) & 0xFFu);
    header[10] = 54u;
    header[14] = 40u;
    header[18] = (uint8_t)(width & 0xFFu);
    header[19] = (uint8_t)((width >> 8) & 0xFFu);
    header[20] = (uint8_t)((width >> 16) & 0xFFu);
    header[21] = (uint8_t)((width >> 24) & 0xFFu);
    uint32_t nh = (uint32_t)(-(int32_t)height);
    header[22] = (uint8_t)(nh & 0xFFu);
    header[23] = (uint8_t)((nh >> 8) & 0xFFu);
    header[24] = (uint8_t)((nh >> 16) & 0xFFu);
    header[25] = (uint8_t)((nh >> 24) & 0xFFu);
    header[26] = 1u;
    header[28] = 24u;
    header[34] = (uint8_t)(pixel_data_size & 0xFFu);
    header[35] = (uint8_t)((pixel_data_size >> 8) & 0xFFu);
    header[36] = (uint8_t)((pixel_data_size >> 16) & 0xFFu);
    header[37] = (uint8_t)((pixel_data_size >> 24) & 0xFFu);

    FILE* f = fopen(path, "wb");
    if (!f)
        return 0;

    if (fwrite(header, 1, sizeof(header), f) != sizeof(header))
    {
        fclose(f);
        return 0;
    }

    uint8_t* row_buf = (uint8_t*)malloc(row_padded);
    if (!row_buf)
    {
        fclose(f);
        return 0;
    }

    const int is_bgra = (fmt == EMU_STREAM_PIXEL_BGRA8_UNORM);
    for (uint32_t y = 0; y < height; ++y)
    {
        const uint8_t* src = pixels + (size_t)y * stride;
        memset(row_buf + row_bytes, 0, row_padded - row_bytes);
        for (uint32_t x = 0; x < width; ++x)
        {
            if (is_bgra)
            {
                row_buf[x * 3u + 0u] = src[x * 4u + 0u];
                row_buf[x * 3u + 1u] = src[x * 4u + 1u];
                row_buf[x * 3u + 2u] = src[x * 4u + 2u];
            }
            else
            {
                row_buf[x * 3u + 0u] = src[x * 4u + 2u];
                row_buf[x * 3u + 1u] = src[x * 4u + 1u];
                row_buf[x * 3u + 2u] = src[x * 4u + 0u];
            }
        }
        if (fwrite(row_buf, 1, row_padded, f) != row_padded)
        {
            free(row_buf);
            fclose(f);
            return 0;
        }
    }

    free(row_buf);
    fclose(f);
    return 1;
}

static int32_t stub_GetInfo(EmuStreamLibraryInfo* out_info)
{
    if (!out_info)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (out_info->struct_size < sizeof(EmuStreamLibraryInfo))
        return EMU_STREAM_ERR_STRUCT_SIZE;

    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = sizeof(EmuStreamLibraryInfo);
    out_info->api_version = EMU_STREAM_API_VERSION;
    out_info->capabilities =
        EMU_STREAM_CAP_VIDEO_RGBA8 |
        EMU_STREAM_CAP_VIDEO_BGRA8 |
        EMU_STREAM_CAP_AUDIO_PCM16 |
        EMU_STREAM_CAP_INPUT_TOUCH |
        EMU_STREAM_CAP_INPUT_GAMEPAD |
        EMU_STREAM_CAP_INPUT_MOTION |
        EMU_STREAM_CAP_STUB_ONLY;
    snprintf(out_info->name, sizeof(out_info->name), "libemu-stream (Phase 2 ABI v1 stub)");
    snprintf(out_info->version, sizeof(out_info->version), "0.2.0-stub");
    return EMU_STREAM_OK;
}

static int32_t stub_Create(const EmuStreamConfig* config,
                           const EmuStreamCallbacks* callbacks,
                           EmuStreamHandle* out_handle)
{
    if (!config || !out_handle)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (config->struct_size < sizeof(EmuStreamConfig))
        return EMU_STREAM_ERR_STRUCT_SIZE;
    if (callbacks && callbacks->struct_size < sizeof(EmuStreamCallbacks))
        return EMU_STREAM_ERR_STRUCT_SIZE;

    struct EmuStreamInstance* inst = (struct EmuStreamInstance*)calloc(1, sizeof(*inst));
    if (!inst)
        return EMU_STREAM_ERR_OUT_OF_MEMORY;

#if defined(_WIN32)
    InitializeCriticalSection(&inst->mutex);
#else
    pthread_mutex_init(&inst->mutex, NULL);
#endif

    inst->config = *config;
    if (callbacks)
        inst->callbacks = *callbacks;

    inst->status.struct_size = sizeof(EmuStreamStatus);
    inst->status.state = EMU_STREAM_STATE_STOPPED;
    inst->status.active_encoder = config->encoder_pref;
    inst->status.bitrate_kbps = config->bitrate_kbps ? config->bitrate_kbps : 8000u;

    if (inst->config.state_dir[0] != '\0')
    {
        MKDIR(inst->config.state_dir);
        char log_path[640];
        snprintf(log_path, sizeof(log_path), "%s/emu_stream.log", inst->config.state_dir);
        inst->log_file = fopen(log_path, "w");
    }

    emit_log(inst, EMU_STREAM_LOG_INFO, "libemu-stream stub instance created (ABI v1)");
    *out_handle = inst;
    return EMU_STREAM_OK;
}

static void stub_Destroy(EmuStreamHandle handle)
{
    if (!handle)
        return;

    lock_inst(handle);
    if (handle->log_file)
    {
        double elapsed_s = 0.0;
        double avg_fps = 0.0;
        if (handle->status.frames_submitted > 1 && handle->last_video_ts_ns > handle->first_video_ts_ns)
        {
            elapsed_s = (double)(handle->last_video_ts_ns - handle->first_video_ts_ns) / 1e9;
            if (elapsed_s > 0.0)
                avg_fps = (double)(handle->status.frames_submitted - 1) / elapsed_s;
        }
        fprintf(handle->log_file,
                "[summary] video_frames=%llu saved_bmps=%llu audio_blocks=%llu last=%ux%u fmt=%u elapsed=%.3fs avg_fps=%.2f\n",
                (unsigned long long)handle->status.frames_submitted,
                (unsigned long long)handle->saved_frames,
                (unsigned long long)handle->audio_frames_submitted,
                handle->last_width, handle->last_height, handle->last_format,
                elapsed_s, avg_fps);
        fclose(handle->log_file);
        handle->log_file = NULL;
    }
    handle->running = 0;
    unlock_inst(handle);

#if defined(_WIN32)
    DeleteCriticalSection(&handle->mutex);
#else
    pthread_mutex_destroy(&handle->mutex);
#endif
    free(handle);
}

static int32_t stub_Start(EmuStreamHandle handle)
{
    if (!handle)
        return EMU_STREAM_ERR_INVALID_ARG;

    lock_inst(handle);
    if (handle->running)
    {
        unlock_inst(handle);
        return EMU_STREAM_ERR_ALREADY_RUNNING;
    }
    handle->running = 1;
    handle->status.state = EMU_STREAM_STATE_STREAMING;
    snprintf(handle->status.client_name, sizeof(handle->status.client_name), "StubSink");
    emit_log(handle, EMU_STREAM_LOG_INFO, "libemu-stream stub started");
    emit_status(handle);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_Stop(EmuStreamHandle handle)
{
    if (!handle)
        return EMU_STREAM_ERR_INVALID_ARG;

    lock_inst(handle);
    if (!handle->running)
    {
        unlock_inst(handle);
        return EMU_STREAM_ERR_NOT_RUNNING;
    }
    handle->running = 0;
    handle->status.state = EMU_STREAM_STATE_STOPPED;
    emit_log(handle, EMU_STREAM_LOG_INFO, "libemu-stream stub stopped");
    emit_status(handle);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_UpdateConfig(EmuStreamHandle handle, const EmuStreamConfig* config)
{
    if (!handle || !config)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (config->struct_size < sizeof(EmuStreamConfig))
        return EMU_STREAM_ERR_STRUCT_SIZE;

    lock_inst(handle);
    handle->config = *config;
    handle->status.active_encoder = config->encoder_pref;
    if (config->bitrate_kbps)
        handle->status.bitrate_kbps = config->bitrate_kbps;
    emit_status(handle);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_SubmitVideoFrame(EmuStreamHandle handle, const EmuStreamVideoFrame* frame)
{
    if (!handle || !frame)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (frame->struct_size < sizeof(EmuStreamVideoFrame))
        return EMU_STREAM_ERR_STRUCT_SIZE;
    if (!frame->pixels || frame->width == 0 || frame->height == 0 || frame->stride < frame->width * 4u)
        return EMU_STREAM_ERR_INVALID_ARG;

    lock_inst(handle);
    if (!handle->running)
    {
        handle->status.frames_dropped++;
        unlock_inst(handle);
        return EMU_STREAM_ERR_NOT_RUNNING;
    }

    handle->status.frames_submitted++;
    if (handle->first_video_ts_ns == 0)
        handle->first_video_ts_ns = frame->timestamp_ns;
    handle->last_video_ts_ns = frame->timestamp_ns;
    handle->last_width = frame->width;
    handle->last_height = frame->height;
    handle->last_format = frame->format;

    if (handle->status.frames_submitted > 1 && handle->last_video_ts_ns > handle->first_video_ts_ns)
    {
        double elapsed = (double)(handle->last_video_ts_ns - handle->first_video_ts_ns) / 1e9;
        if (elapsed > 0.0)
            handle->status.current_fps = (float)((double)(handle->status.frames_submitted - 1) / elapsed);
    }

    if (handle->config.state_dir[0] != '\0' &&
        should_save_frame(handle->status.frames_submitted, handle->saved_frames))
    {
        uint64_t non_black = 0;
        uint64_t luma_sum = 0;
        uint64_t total_px = (uint64_t)frame->width * (uint64_t)frame->height;
        for (uint32_t y = 0; y < frame->height; ++y)
        {
            const uint8_t* row = frame->pixels + (size_t)y * frame->stride;
            for (uint32_t x = 0; x < frame->width; ++x)
            {
                uint32_t r = row[x * 4u + 0u];
                uint32_t g = row[x * 4u + 1u];
                uint32_t b = row[x * 4u + 2u];
                if (r || g || b)
                    non_black++;
                luma_sum += (r * 77u + g * 150u + b * 29u) >> 8;
            }
        }
        double non_black_pct = total_px ? (100.0 * (double)non_black / (double)total_px) : 0.0;
        double avg_luma = total_px ? ((double)luma_sum / (double)total_px) : 0.0;

        char bmp_path[640];
        snprintf(bmp_path, sizeof(bmp_path), "%s/drc_frame_%06llu.bmp",
                 handle->config.state_dir, (unsigned long long)handle->status.frames_submitted);
        int ok = write_bmp_24(bmp_path, frame->pixels, frame->width, frame->height, frame->stride, frame->format);
        if (ok)
            handle->saved_frames++;

        char msg[800];
        snprintf(msg, sizeof(msg),
                 "[frame #%llu] idx=%llu %ux%u stride=%u fmt=%u non_black=%.2f%% avg_luma=%.1f saved=%s (%s)",
                 (unsigned long long)handle->status.frames_submitted,
                 (unsigned long long)frame->frame_index,
                 frame->width, frame->height, frame->stride, frame->format,
                 non_black_pct, avg_luma, ok ? "OK" : "FAIL", bmp_path);
        emit_log(handle, EMU_STREAM_LOG_INFO, msg);
    }

    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_SubmitAudioFrame(EmuStreamHandle handle, const EmuStreamAudioFrame* frame)
{
    if (!handle || !frame)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (frame->struct_size < sizeof(EmuStreamAudioFrame))
        return EMU_STREAM_ERR_STRUCT_SIZE;
    if (!frame->samples || frame->sample_rate == 0 || frame->channels == 0 || frame->frame_count == 0)
        return EMU_STREAM_ERR_INVALID_ARG;

    lock_inst(handle);
    if (!handle->running)
    {
        unlock_inst(handle);
        return EMU_STREAM_ERR_NOT_RUNNING;
    }
    handle->audio_frames_submitted++;
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_SubmitPairingPin(EmuStreamHandle handle, const char* pin)
{
    if (!handle || !pin || strlen(pin) != 4)
        return EMU_STREAM_ERR_INVALID_ARG;
    for (int i = 0; i < 4; ++i)
    {
        if (!isdigit((unsigned char)pin[i]))
            return EMU_STREAM_ERR_INVALID_ARG;
    }

    lock_inst(handle);
    handle->status.paired_clients++;
    emit_log(handle, EMU_STREAM_LOG_INFO, "Stub pairing PIN accepted");
    emit_status(handle);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_UnpairAll(EmuStreamHandle handle)
{
    if (!handle)
        return EMU_STREAM_ERR_INVALID_ARG;

    lock_inst(handle);
    handle->status.paired_clients = 0;
    emit_log(handle, EMU_STREAM_LOG_INFO, "All paired clients cleared");
    emit_status(handle);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

static int32_t stub_GetStatus(EmuStreamHandle handle, EmuStreamStatus* out_status)
{
    if (!handle || !out_status)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (out_status->struct_size < sizeof(EmuStreamStatus))
        return EMU_STREAM_ERR_STRUCT_SIZE;

    lock_inst(handle);
    *out_status = handle->status;
    out_status->struct_size = sizeof(EmuStreamStatus);
    unlock_inst(handle);
    return EMU_STREAM_OK;
}

EMU_STREAM_EXPORT int32_t EmuStream_GetApi(uint32_t requested_version, EmuStreamApi* out_api)
{
    if (!out_api)
        return EMU_STREAM_ERR_INVALID_ARG;
    if (requested_version != EMU_STREAM_API_VERSION)
        return EMU_STREAM_ERR_UNSUPPORTED_API;
    if (out_api->struct_size < sizeof(EmuStreamApi))
        return EMU_STREAM_ERR_STRUCT_SIZE;

    memset(out_api, 0, sizeof(*out_api));
    out_api->struct_size      = sizeof(EmuStreamApi);
    out_api->api_version      = EMU_STREAM_API_VERSION;
    out_api->GetInfo          = &stub_GetInfo;
    out_api->Create           = &stub_Create;
    out_api->Destroy          = &stub_Destroy;
    out_api->Start            = &stub_Start;
    out_api->Stop             = &stub_Stop;
    out_api->UpdateConfig     = &stub_UpdateConfig;
    out_api->SubmitVideoFrame = &stub_SubmitVideoFrame;
    out_api->SubmitAudioFrame = &stub_SubmitAudioFrame;
    out_api->SubmitPairingPin = &stub_SubmitPairingPin;
    out_api->UnpairAll        = &stub_UnpairAll;
    out_api->GetStatus        = &stub_GetStatus;
    return EMU_STREAM_OK;
}
