#ifndef EMU_STREAM_H
#define EMU_STREAM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * libemu-stream C ABI (v1)
 *
 * Pure C, POD-only, emulator-agnostic streaming contract designed to be
 * loaded dynamically via LoadLibraryExW / dlopen by Cemu, Citra/Azahar,
 * melonDS, or any dual-screen emulator.
 *
 * Stability rules:
 *  - No C++ types, no STL containers, no exceptions across the ABI.
 *  - Every extensible struct carries `struct_size` set by the caller.
 *  - Buffer ownership and threading rules are normative (see ABI_CONTRACT.md).
 * ========================================================================= */

#define EMU_STREAM_API_VERSION 1u

#if defined(_WIN32)
  #if defined(EMU_STREAM_EXPORTS)
    #define EMU_STREAM_EXPORT __declspec(dllexport)
  #else
    #define EMU_STREAM_EXPORT __declspec(dllimport)
  #endif
#else
  #define EMU_STREAM_EXPORT __attribute__((visibility("default")))
#endif

typedef struct EmuStreamInstance* EmuStreamHandle;

/* Return codes */
typedef enum EmuStreamResult
{
    EMU_STREAM_OK                    = 0,
    EMU_STREAM_ERR_INVALID_ARG       = -1,
    EMU_STREAM_ERR_UNSUPPORTED_API   = -2,
    EMU_STREAM_ERR_STRUCT_SIZE       = -3,
    EMU_STREAM_ERR_NOT_INITIALIZED   = -4,
    EMU_STREAM_ERR_ALREADY_RUNNING   = -5,
    EMU_STREAM_ERR_NOT_RUNNING       = -6,
    EMU_STREAM_ERR_OUT_OF_MEMORY     = -7,
    EMU_STREAM_ERR_IO                = -8,
    EMU_STREAM_ERR_ENCODER           = -9,
    EMU_STREAM_ERR_NETWORK           = -10,
    EMU_STREAM_ERR_PAIRING_FAILED    = -11,
    EMU_STREAM_ERR_NOT_IMPLEMENTED   = -12
} EmuStreamResult;

/* Library capability flags */
enum EmuStreamCapabilityFlags
{
    EMU_STREAM_CAP_VIDEO_RGBA8   = (1u << 0),
    EMU_STREAM_CAP_VIDEO_BGRA8   = (1u << 1),
    EMU_STREAM_CAP_VIDEO_NV12    = (1u << 2),
    EMU_STREAM_CAP_AUDIO_PCM16   = (1u << 3),
    EMU_STREAM_CAP_INPUT_TOUCH   = (1u << 4),
    EMU_STREAM_CAP_INPUT_GAMEPAD = (1u << 5),
    EMU_STREAM_CAP_INPUT_MOTION   = (1u << 6),
    EMU_STREAM_CAP_HAPTICS_RUMBLE = (1u << 7),
    EMU_STREAM_CAP_ENC_SW_X264    = (1u << 8),
    EMU_STREAM_CAP_ENC_HW_AMF     = (1u << 9),
    EMU_STREAM_CAP_ENC_HW_NVENC   = (1u << 10),
    EMU_STREAM_CAP_ENC_HW_QSV     = (1u << 11),
    EMU_STREAM_CAP_ENC_HW_VAAPI   = (1u << 12),
    EMU_STREAM_CAP_VIDEO_HEVC     = (1u << 13),
    EMU_STREAM_CAP_PAIRING_PIN   = (1u << 16), /* UI shows PIN / Pair / Unpair controls */
    EMU_STREAM_CAP_MDNS          = (1u << 17), /* UI shows LAN mDNS discovery toggle */
    EMU_STREAM_CAP_NETWORK_ADDR  = (1u << 18), /* UI shows IP:Port & HostName fields */
    EMU_STREAM_CAP_STUB_ONLY     = (1u << 31)
};

/* Video pixel formats */
typedef enum EmuStreamPixelFormat
{
    EMU_STREAM_PIXEL_RGBA8_UNORM = 0,
    EMU_STREAM_PIXEL_RGBA8_SRGB  = 1,
    EMU_STREAM_PIXEL_BGRA8_UNORM = 2,
    EMU_STREAM_PIXEL_NV12        = 3
} EmuStreamPixelFormat;

/* Video frame flags */
enum EmuStreamVideoFlags
{
    EMU_STREAM_VIDEO_FLAG_NONE        = 0u,
    EMU_STREAM_VIDEO_FLAG_ORIGIN_BL   = (1u << 0) /* set if row 0 is bottom row */
};

/* Preferred encoder selection */
typedef enum EmuStreamEncoderPref
{
    EMU_STREAM_ENCODER_AUTO   = 0,
    EMU_STREAM_ENCODER_AMF    = 1,
    EMU_STREAM_ENCODER_NVENC  = 2,
    EMU_STREAM_ENCODER_QSV    = 3,
    EMU_STREAM_ENCODER_VAAPI  = 4,
    EMU_STREAM_ENCODER_X264   = 5
} EmuStreamEncoderPref;

/* Runtime state */
typedef enum EmuStreamState
{
    EMU_STREAM_STATE_STOPPED           = 0,
    EMU_STREAM_STATE_IDLE_WAITING      = 1,
    EMU_STREAM_STATE_PAIRING_REQUESTED = 2,
    EMU_STREAM_STATE_STREAMING         = 3,
    EMU_STREAM_STATE_ERROR             = 4
} EmuStreamState;

/* Log severity */
typedef enum EmuStreamLogLevel
{
    EMU_STREAM_LOG_DEBUG = 0,
    EMU_STREAM_LOG_INFO  = 1,
    EMU_STREAM_LOG_WARN  = 2,
    EMU_STREAM_LOG_ERROR = 3
} EmuStreamLogLevel;

/* Standard GamePad button bitmask (bit positions match Wii U / standard layout) */
enum EmuStreamGamepadButtons
{
    EMU_STREAM_BTN_A      = (1u << 0),
    EMU_STREAM_BTN_B      = (1u << 1),
    EMU_STREAM_BTN_X      = (1u << 2),
    EMU_STREAM_BTN_Y      = (1u << 3),
    EMU_STREAM_BTN_L      = (1u << 4),
    EMU_STREAM_BTN_R      = (1u << 5),
    EMU_STREAM_BTN_ZL     = (1u << 6),
    EMU_STREAM_BTN_ZR     = (1u << 7),
    EMU_STREAM_BTN_PLUS   = (1u << 8),
    EMU_STREAM_BTN_MINUS  = (1u << 9),
    EMU_STREAM_BTN_HOME   = (1u << 10),
    EMU_STREAM_BTN_L3     = (1u << 11),
    EMU_STREAM_BTN_R3     = (1u << 12),
    EMU_STREAM_BTN_UP     = (1u << 13),
    EMU_STREAM_BTN_DOWN   = (1u << 14),
    EMU_STREAM_BTN_LEFT   = (1u << 15),
    EMU_STREAM_BTN_RIGHT  = (1u << 16)
};

/* Static library info */
typedef struct EmuStreamLibraryInfo
{
    uint32_t struct_size;
    uint32_t api_version;
    uint32_t capabilities;
    uint32_t reserved;
    char     name[64];
    char     version[32];
} EmuStreamLibraryInfo;

/* Borrowed video frame (read-only, valid ONLY for duration of SubmitVideoFrame) */
typedef struct EmuStreamVideoFrame
{
    uint32_t       struct_size;
    uint32_t       width;
    uint32_t       height;
    uint32_t       stride;       /* bytes per row (plane 0) */
    uint32_t       format;       /* EmuStreamPixelFormat */
    uint32_t       flags;        /* EmuStreamVideoFlags */
    uint32_t       screen_id;    /* 0 = primary secondary screen (Wii U DRC / 3DS bottom) */
    uint64_t       frame_index;
    uint64_t       timestamp_ns; /* monotonic nanoseconds */
    const uint8_t* pixels;       /* borrowed pointer */
} EmuStreamVideoFrame;

/* Borrowed audio block (interleaved 16-bit signed PCM, valid ONLY during call) */
typedef struct EmuStreamAudioFrame
{
    uint32_t       struct_size;
    uint32_t       sample_rate;  /* e.g. 48000 */
    uint32_t       channels;     /* e.g. 2 (stereo) */
    uint32_t       frame_count;  /* samples per channel */
    uint64_t       timestamp_ns; /* monotonic nanoseconds */
    const int16_t* samples;      /* borrowed pointer (frame_count * channels int16_t) */
} EmuStreamAudioFrame;

/* Input events delivered from DLL network thread to emulator callbacks */
typedef struct EmuStreamTouchEvent
{
    uint32_t struct_size;
    uint32_t touch_id;     /* pointer / finger id */
    float    x;            /* normalized [0.0, 1.0], left -> right */
    float    y;            /* normalized [0.0, 1.0], top -> bottom */
    float    pressure;     /* [0.0, 1.0] */
    uint8_t  is_down;      /* 1 = touching/moving, 0 = released */
    uint8_t  reserved[3];
    uint64_t timestamp_ns;
} EmuStreamTouchEvent;

typedef struct EmuStreamGamepadEvent
{
    uint32_t struct_size;
    uint32_t buttons;      /* EmuStreamGamepadButtons bitmask */
    float    left_stick_x; /* [-1.0, 1.0] */
    float    left_stick_y; /* [-1.0, 1.0] */
    float    right_stick_x;/* [-1.0, 1.0] */
    float    right_stick_y;/* [-1.0, 1.0] */
    float    left_trigger; /* [0.0, 1.0] */
    float    right_trigger;/* [0.0, 1.0] */
    uint64_t timestamp_ns;
} EmuStreamGamepadEvent;

typedef struct EmuStreamMotionEvent
{
    uint32_t struct_size;
    uint32_t reserved;
    float    gyro_x;       /* deg/s (pitch) */
    float    gyro_y;       /* deg/s (yaw) */
    float    gyro_z;       /* deg/s (roll) */
    float    accel_x;      /* g (standard gravity units) */
    float    accel_y;      /* g */
    float    accel_z;      /* g */
    uint64_t timestamp_ns;
} EmuStreamMotionEvent;

typedef struct EmuStreamStatus
{
    uint32_t struct_size;
    uint32_t state;             /* EmuStreamState */
    uint32_t active_encoder;    /* EmuStreamEncoderPref */
    uint32_t paired_clients;
    uint64_t frames_submitted;
    uint64_t frames_dropped;
    float    current_fps;
    uint32_t bitrate_kbps;
    uint16_t active_port;
    uint16_t reserved_port;
    char     client_name[64];
    char     last_error[128];
} EmuStreamStatus;

/* Callbacks implemented by the emulator (any function pointer may be NULL) */
typedef void (*PFN_EmuStream_OnTouch)(const EmuStreamTouchEvent* ev, void* user_data);
typedef void (*PFN_EmuStream_OnGamepad)(const EmuStreamGamepadEvent* ev, void* user_data);
typedef void (*PFN_EmuStream_OnMotion)(const EmuStreamMotionEvent* ev, void* user_data);
typedef void (*PFN_EmuStream_OnStatus)(const EmuStreamStatus* status, void* user_data);
typedef void (*PFN_EmuStream_OnLog)(int32_t level, const char* message, void* user_data);

typedef struct EmuStreamCallbacks
{
    uint32_t                struct_size;
    uint32_t                reserved;
    void*                   user_data;
    PFN_EmuStream_OnTouch   on_touch;
    PFN_EmuStream_OnGamepad on_gamepad;
    PFN_EmuStream_OnMotion  on_motion;
    PFN_EmuStream_OnStatus  on_status;
    PFN_EmuStream_OnLog     on_log;
} EmuStreamCallbacks;

/* Configuration passed to Create / UpdateConfig */
typedef struct EmuStreamConfig
{
    uint32_t struct_size;
    uint32_t target_width;      /* 0 = follow incoming frame width (e.g. 854) */
    uint32_t target_height;     /* 0 = follow incoming frame height (e.g. 480) */
    uint32_t target_fps;        /* e.g. 60 */
    uint32_t bitrate_kbps;      /* e.g. 8000 */
    uint32_t encoder_pref;      /* EmuStreamEncoderPref */
    uint16_t base_port;         /* 0 = default GameStream base port (47989) */
    uint8_t  enable_audio;      /* 1 = stream DRC audio */
    uint8_t  enable_mdns;       /* 1 = advertise over LAN via mDNS */
    char     host_name[64];     /* display name in Moonlight (e.g. "Cemu GamePad") */
    char     state_dir[512];    /* writable dir for certs, paired clients, or stub output */
} EmuStreamConfig;

/* Function pointer table returned by EmuStream_GetApi */
typedef struct EmuStreamApi
{
    uint32_t struct_size;
    uint32_t api_version;

    int32_t (*GetInfo)(EmuStreamLibraryInfo* out_info);

    int32_t (*Create)(const EmuStreamConfig* config,
                      const EmuStreamCallbacks* callbacks,
                      EmuStreamHandle* out_handle);
    void    (*Destroy)(EmuStreamHandle handle);

    int32_t (*Start)(EmuStreamHandle handle);
    int32_t (*Stop)(EmuStreamHandle handle);
    int32_t (*UpdateConfig)(EmuStreamHandle handle, const EmuStreamConfig* config);

    int32_t (*SubmitVideoFrame)(EmuStreamHandle handle, const EmuStreamVideoFrame* frame);
    int32_t (*SubmitAudioFrame)(EmuStreamHandle handle, const EmuStreamAudioFrame* frame);

    int32_t (*SubmitPairingPin)(EmuStreamHandle handle, const char* pin);
    int32_t (*UnpairAll)(EmuStreamHandle handle);
    int32_t (*GetStatus)(EmuStreamHandle handle, EmuStreamStatus* out_status);

    /* Optional backend-specific key-value options (may be NULL).
     * Standard keys:
     *   SetOption: "bind_address", "app_name", "default_resolution",
     *              "target_screen_id", "bitrate_kbps", "preserve_aspect_ratio"
     *   GetOption: "network_adapters" (lines of "<id>\t<label>\n"), "active_ip"
     */
    int32_t (*SetOption)(EmuStreamHandle handle, const char* key, const char* value);
    int32_t (*GetOption)(EmuStreamHandle handle, const char* key, char* out_buf, uint32_t out_buf_size);

    /* Optional haptic rumble feedback to the remote client (0..65535; may be NULL) */
    int32_t (*SendRumble)(EmuStreamHandle handle, uint16_t low_freq, uint16_t high_freq);
} EmuStreamApi;

/* Single versioned entry point exported by the shared library */
typedef int32_t (*PFN_EmuStream_GetApi)(uint32_t requested_version, EmuStreamApi* out_api);

EMU_STREAM_EXPORT int32_t EmuStream_GetApi(uint32_t requested_version, EmuStreamApi* out_api);

#ifdef __cplusplus
}
#endif

#endif /* EMU_STREAM_H */
