#include "emu_stream.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static void on_log(int32_t lvl, const char* msg, void* ud) {
    (void)ud;
    printf("[DLL lvl=%d] %s\n", lvl, msg);
    fflush(stdout);
}

static void on_status(const EmuStreamStatus* st, void* ud) {
    (void)ud;
    printf("[STATUS] state=%u paired=%u client='%s' fps=%.1f err='%s'\n",
           st->state, st->paired_clients, st->client_name, st->current_fps, st->last_error);
    fflush(stdout);
}

int main(int argc, char** argv) {
    const char* dll_path = (argc > 1) ? argv[1] : "libemu-stream.dll";
    const char* state_dir = (argc > 2) ? argv[2] : "host_test_state";
    int wait_sec = (argc > 3) ? atoi(argv[3]) : 3;

    wchar_t wpath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, wpath, MAX_PATH);
    HMODULE mod = LoadLibraryW(wpath);
    if (!mod) {
        fprintf(stderr, "LoadLibrary failed (%lu)\n", GetLastError());
        return 1;
    }

    PFN_EmuStream_GetApi get_api = (PFN_EmuStream_GetApi)GetProcAddress(mod, "EmuStream_GetApi");
    if (!get_api) { fprintf(stderr, "No EmuStream_GetApi\n"); return 2; }

    EmuStreamApi api;
    memset(&api, 0, sizeof(api));
    api.struct_size = sizeof(api);
    if (get_api(EMU_STREAM_API_VERSION, &api) != EMU_STREAM_OK) {
        fprintf(stderr, "GetApi failed\n");
        return 3;
    }

    EmuStreamLibraryInfo info;
    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    api.GetInfo(&info);
    printf("Loaded: %s v%s (API v%u, caps=0x%x)\n", info.name, info.version, info.api_version, info.capabilities);

    EmuStreamConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = sizeof(cfg);
    cfg.target_width = 854;
    cfg.target_height = 480;
    cfg.target_fps = 60;
    cfg.bitrate_kbps = 8000;
    cfg.encoder_pref = EMU_STREAM_ENCODER_AUTO;
    cfg.base_port = 0;
    cfg.enable_audio = 1;
    cfg.enable_mdns = 1;
    snprintf(cfg.host_name, sizeof(cfg.host_name), "Cemu GamePad");
    snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", state_dir);

    EmuStreamCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.struct_size = sizeof(cbs);
    cbs.on_log = &on_log;
    cbs.on_status = &on_status;

    EmuStreamHandle h = NULL;
    if (api.Create(&cfg, &cbs, &h) != EMU_STREAM_OK) { fprintf(stderr, "Create failed\n"); return 4; }
    if (api.Start(h) != EMU_STREAM_OK) { fprintf(stderr, "Start failed\n"); api.Destroy(h); return 5; }

    Sleep((DWORD)(wait_sec * 1000));

    api.Stop(h);
    api.Destroy(h);
    FreeLibrary(mod);
    printf("Host lifecycle PASSED!\n");
    return 0;
}
