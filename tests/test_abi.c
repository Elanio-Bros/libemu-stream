#include "emu_stream.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                                 \
    do {                                                                            \
        if (!(expr)) {                                                              \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            exit(10);                                                               \
        }                                                                           \
    } while (0)

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

static int g_status_callbacks = 0;
static int g_log_callbacks = 0;

static void on_status_cb(const EmuStreamStatus* st, void* ud)
{
    (void)ud;
    CHECK(st && st->struct_size == sizeof(EmuStreamStatus));
    g_status_callbacks++;
}

static void on_log_cb(int32_t level, const char* msg, void* ud)
{
    (void)level;
    (void)ud;
    CHECK(msg != NULL);
    g_log_callbacks++;
}

int main(int argc, char** argv)
{
    const char* dll_path = (argc > 1) ? argv[1] : "libemu-stream.dll";
    const char* out_dir  = (argc > 2) ? argv[2] : "abi_test_out";

#if defined(_WIN32)
    wchar_t wpath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, wpath, MAX_PATH);
    HMODULE mod = LoadLibraryExW(wpath, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod)
    {
        /* fallback when passing relative path */
        mod = LoadLibraryW(wpath);
    }
    if (!mod)
    {
        fprintf(stderr, "LoadLibrary failed for %s (err=%lu)\n", dll_path, GetLastError());
        return 1;
    }
    PFN_EmuStream_GetApi fn_get_api = (PFN_EmuStream_GetApi)GetProcAddress(mod, "EmuStream_GetApi");
#else
    void* mod = dlopen(dll_path, RTLD_NOW | RTLD_LOCAL);
    if (!mod)
    {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }
    PFN_EmuStream_GetApi fn_get_api = (PFN_EmuStream_GetApi)dlsym(mod, "EmuStream_GetApi");
#endif

    CHECK(fn_get_api != NULL);

    /* 1. Version mismatch rejection */
    EmuStreamApi api;
    memset(&api, 0, sizeof(api));
    api.struct_size = sizeof(api);
    CHECK(fn_get_api(999u, &api) == EMU_STREAM_ERR_UNSUPPORTED_API);

    /* 2. Struct size validation */
    api.struct_size = 4u;
    CHECK(fn_get_api(EMU_STREAM_API_VERSION, &api) == EMU_STREAM_ERR_STRUCT_SIZE);

    /* 3. Valid API acquisition */
    api.struct_size = sizeof(api);
    CHECK(fn_get_api(EMU_STREAM_API_VERSION, &api) == EMU_STREAM_OK);
    CHECK(api.api_version == EMU_STREAM_API_VERSION);
    CHECK(api.GetInfo && api.Create && api.Destroy && api.Start && api.Stop &&
          api.UpdateConfig && api.SubmitVideoFrame && api.SubmitAudioFrame &&
          api.SubmitPairingPin && api.UnpairAll && api.GetStatus);

    /* 4. Library info */
    EmuStreamLibraryInfo info;
    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    CHECK(api.GetInfo(&info) == EMU_STREAM_OK);
    CHECK(info.api_version == EMU_STREAM_API_VERSION);
    CHECK((info.capabilities & EMU_STREAM_CAP_VIDEO_RGBA8) != 0);

    /* 5. Create instance */
    EmuStreamConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = sizeof(cfg);
    cfg.target_width = 854;
    cfg.target_height = 480;
    cfg.target_fps = 60;
    cfg.bitrate_kbps = 8000;
    cfg.encoder_pref = EMU_STREAM_ENCODER_AMF;
    cfg.enable_audio = 1;
    cfg.enable_mdns = 1;
    snprintf(cfg.host_name, sizeof(cfg.host_name), "Cemu GamePad");
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", out_dir);

    EmuStreamCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.struct_size = sizeof(cbs);
    cbs.on_status = &on_status_cb;
    cbs.on_log = &on_log_cb;

    EmuStreamHandle handle = NULL;
    CHECK(api.Create(&cfg, &cbs, &handle) == EMU_STREAM_OK);
    CHECK(handle != NULL);

    /* 6. Pairing PIN validation & extended options */
    CHECK(api.SubmitPairingPin(handle, "12a4") == EMU_STREAM_ERR_INVALID_ARG);
    CHECK(api.SubmitPairingPin(handle, "123") == EMU_STREAM_ERR_INVALID_ARG);
    if (info.capabilities & EMU_STREAM_CAP_STUB_ONLY)
    {
        CHECK(api.SubmitPairingPin(handle, "4289") == EMU_STREAM_OK);
    }
    else
    {
        /* Real host requires an active pairing handshake before accepting PIN */
        CHECK(api.SubmitPairingPin(handle, "4289") == EMU_STREAM_ERR_PAIRING_FAILED);
    }

    if (api.GetOption)
    {
        char adapters[2048];
        memset(adapters, 0, sizeof(adapters));
        CHECK(api.GetOption(NULL, "network_adapters", adapters, sizeof(adapters)) == EMU_STREAM_OK);
        CHECK(strstr(adapters, "Auto") != NULL);
    }
    if (api.SetOption)
    {
        CHECK(api.SetOption(handle, "app_name", "Test Console Screen") == EMU_STREAM_OK);
        CHECK(api.SetOption(handle, "default_resolution", "320x240") == EMU_STREAM_OK);
        CHECK(api.SetOption(handle, "preserve_aspect_ratio", "1") == EMU_STREAM_OK);
    }
    if (api.SendRumble)
    {
        CHECK(api.SendRumble(handle, 0x4000, 0x8000) == EMU_STREAM_OK);
    }

    EmuStreamStatus st;
    memset(&st, 0, sizeof(st));
    st.struct_size = sizeof(st);
    CHECK(api.GetStatus(handle, &st) == EMU_STREAM_OK);
    CHECK(api.UnpairAll(handle) == EMU_STREAM_OK);
    CHECK(api.GetStatus(handle, &st) == EMU_STREAM_OK);
    CHECK(st.paired_clients == 0);

    /* 7. Start, submit video & audio frames, update config, stop */
    CHECK(api.Start(handle) == EMU_STREAM_OK);
    CHECK(api.Start(handle) == EMU_STREAM_ERR_ALREADY_RUNNING);

    const uint32_t w = 854, h = 480;
    uint8_t* rgba = (uint8_t*)malloc((size_t)w * h * 4);
    CHECK(rgba != NULL);
    for (uint32_t y = 0; y < h; ++y)
    {
        for (uint32_t x = 0; x < w; ++x)
        {
            uint8_t* p = rgba + ((size_t)y * w + x) * 4;
            p[0] = (uint8_t)((x * 255u) / w);
            p[1] = (uint8_t)((y * 255u) / h);
            p[2] = 128u;
            p[3] = 255u;
        }
    }

    for (uint64_t i = 1; i <= 60; ++i)
    {
        EmuStreamVideoFrame vf;
        memset(&vf, 0, sizeof(vf));
        vf.struct_size = sizeof(vf);
        vf.width = w;
        vf.height = h;
        vf.stride = w * 4u;
        vf.format = EMU_STREAM_PIXEL_RGBA8_UNORM;
        vf.frame_index = i;
        vf.timestamp_ns = i * 16666667ull;
        vf.pixels = rgba;
        CHECK(api.SubmitVideoFrame(handle, &vf) == EMU_STREAM_OK);
    }

    int16_t pcm[288]; /* 3ms stereo @ 48kHz = 144 frames * 2 channels */
    memset(pcm, 0, sizeof(pcm));
    for (uint64_t i = 1; i <= 10; ++i)
    {
        EmuStreamAudioFrame af;
        memset(&af, 0, sizeof(af));
        af.struct_size = sizeof(af);
        af.sample_rate = 48000;
        af.channels = 2;
        af.frame_count = 144;
        af.timestamp_ns = i * 3000000ull;
        af.samples = pcm;
        CHECK(api.SubmitAudioFrame(handle, &af) == EMU_STREAM_OK);
    }

    cfg.bitrate_kbps = 12000;
    CHECK(api.UpdateConfig(handle, &cfg) == EMU_STREAM_OK);

    CHECK(api.GetStatus(handle, &st) == EMU_STREAM_OK);
    if (info.capabilities & EMU_STREAM_CAP_STUB_ONLY)
    {
        CHECK(st.state == EMU_STREAM_STATE_STREAMING);
        CHECK(st.frames_submitted == 60);
        CHECK(st.bitrate_kbps == 12000);
        CHECK(st.current_fps > 59.0f && st.current_fps < 61.0f);
    }
    else
    {
        CHECK(st.state == EMU_STREAM_STATE_IDLE_WAITING);
        CHECK(st.active_port != 0);
    }

    CHECK(api.Stop(handle) == EMU_STREAM_OK);
    CHECK(api.Stop(handle) == EMU_STREAM_ERR_NOT_RUNNING);

    api.Destroy(handle);
    free(rgba);

    CHECK(g_status_callbacks >= 2);
    CHECK(g_log_callbacks >= 1);

#if defined(_WIN32)
    FreeLibrary(mod);
#else
    dlclose(mod);
#endif

    printf("ABI v%u test suite PASSED (%s, %s, status_cbs=%d, log_cbs=%d)\n",
           info.api_version, info.name, info.version, g_status_callbacks, g_log_callbacks);
    return 0;
}
