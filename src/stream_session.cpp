#include "stream_session.h"
#include "crypto_util.h"
#include "mdns_advertiser.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
static inline void close_udp_sock(intptr_t s) { if (s >= 0) closesocket(static_cast<SOCKET>(s)); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
inline int closesocket(int s) { return close(s); }
static inline void close_udp_sock(intptr_t s) { if (s >= 0) close(static_cast<int>(s)); }
#endif

#include <enet/enet.h>
extern "C" {
#include "rs.h"
}

namespace emustream {

namespace {

constexpr uint8_t  kFlagContainsPicData = 0x01;
constexpr uint8_t  kFlagEOF             = 0x02;
constexpr uint8_t  kFlagSOF             = 0x04;
constexpr uint8_t  kFlagExtension       = 0x10;
constexpr uint32_t kSsEncControlV2      = 0x01;
constexpr uint32_t kSsEncVideo          = 0x02;
constexpr uint32_t kSsEncAudio          = 0x04;

// Control stream packet types (exact Moonlight/Sunshine v7 table)
constexpr uint16_t kCtrlStartA             = 0x0305;
constexpr uint16_t kCtrlStartB             = 0x0307;
constexpr uint16_t kCtrlInvalidateRef      = 0x0301;
constexpr uint16_t kCtrlLossStats          = 0x0201;
constexpr uint16_t kCtrlInputData          = 0x0206;
constexpr uint16_t kCtrlRumbleData         = 0x010b;
constexpr uint16_t kCtrlTermination        = 0x0109;
constexpr uint16_t kCtrlPeriodicPing       = 0x0200;
constexpr uint16_t kCtrlRequestIdr         = 0x0302;
constexpr uint16_t kCtrlEncrypted          = 0x0001;
constexpr uint16_t kCtrlSetMotionEvent     = 0x5501;
constexpr uint16_t kCtrlFrameFecStatus     = 0x5502;

// Input magic constants (from moonlight-common-c Input.h)
constexpr uint32_t kMagicMouseMoveAbs      = 0x00000005u;
constexpr uint32_t kMagicMouseMoveRel      = 0x00000007u;
constexpr uint32_t kMagicMouseBtnDown      = 0x00000008u;
constexpr uint32_t kMagicMouseBtnUp        = 0x00000009u;
constexpr uint32_t kMagicMultiController   = 0x0000000Cu;
constexpr uint32_t kMagicSsTouch           = 0x55000002u;
constexpr uint32_t kMagicSsPen             = 0x55000003u;
constexpr uint32_t kMagicSsCtrlArrival     = 0x55000004u;
constexpr uint32_t kMagicSsCtrlMotion      = 0x55000006u;

constexpr uint8_t  kTouchDown              = 0x01;
constexpr uint8_t  kTouchUp                = 0x02;
constexpr uint8_t  kTouchMove              = 0x03;
constexpr uint8_t  kTouchCancel            = 0x04;
constexpr uint8_t  kTouchCancelAll         = 0x07;
constexpr uint8_t  kPenHover               = 0x00;
constexpr uint8_t  kPenDown                = 0x01;
constexpr uint8_t  kPenUp                  = 0x02;
constexpr uint8_t  kPenMove                = 0x03;

constexpr uint8_t  kMotionAccel            = 0x01;
constexpr uint8_t  kMotionGyro             = 0x02;
constexpr float    kGravityMs2             = 9.80665f;

#pragma pack(push, 1)
struct RtpPacket {
    uint8_t  header;
    uint8_t  packetType;
    uint16_t sequenceNumber;
    uint32_t timestamp;
    uint32_t ssrc;
};

struct NvVideoPacket {
    uint32_t streamPacketIndex;
    uint32_t frameIndex;
    uint8_t  flags;
    uint8_t  extraFlags;
    uint8_t  multiFecFlags;
    uint8_t  multiFecBlocks;
    uint32_t fecInfo;
};

struct VideoShortFrameHeader {
    uint8_t  headerType;
    uint16_t frameProcessingLatency;
    uint8_t  frameType;
    uint16_t lastPayloadLen;
    uint8_t  unknown[2];
};

struct VideoPacketRaw {
    RtpPacket     rtp;
    uint8_t       reserved[4];
    NvVideoPacket packet;
};

struct VideoPacketEncPrefix {
    uint8_t  iv[12];
    uint32_t frameNumber;
    uint8_t  tag[16];
};

struct AudioFecHeader {
    uint8_t  fecShardIndex;
    uint8_t  payloadType;
    uint16_t baseSequenceNumber;
    uint32_t baseTimestamp;
    uint32_t ssrc;
};

struct AudioFecPacket {
    RtpPacket      rtp;
    AudioFecHeader fecHeader;
};

struct ControlHeaderV2 {
    uint16_t type;
    uint16_t payloadLength;
};

struct ControlEncryptedHeader {
    uint16_t encryptedHeaderType; // 0x0001
    uint16_t length;              // sizeof(seq) + 16(tag) + plaintext_len
    uint32_t seq;
};

struct ControlSetMotionEvent {
    ControlHeaderV2 header;
    uint16_t id;
    uint16_t reportrate;
    uint8_t  type;
};

struct ControlRumbleData {
    ControlHeaderV2 header;
    uint32_t useless; // 0x00C0FFEE
    uint16_t id;
    uint16_t lowfreq;
    uint16_t highfreq;
};

struct SsFrameFecStatus {
    uint32_t frameIndex;
    uint16_t highestReceivedSequenceNumber;
    uint16_t nextContiguousSequenceNumber;
    uint16_t missingPacketsBeforeHighestReceived;
    uint16_t totalDataPackets;
    uint16_t totalParityPackets;
    uint16_t receivedDataPackets;
    uint16_t receivedParityPackets;
    uint8_t  fecPercentage;
    uint8_t  multiFecBlockIndex;
    uint8_t  multiFecBlockCount;
};

struct NvInputHeader {
    uint32_t size;  // big-endian
    uint32_t magic; // little-endian
};

struct NvRelMouseMove {
    NvInputHeader header;
    int16_t deltaX;
    int16_t deltaY;
};

struct NvAbsMouseMove {
    NvInputHeader header;
    int16_t x;
    int16_t y;
    int16_t unused;
    int16_t width;
    int16_t height;
};

struct NvMouseButton {
    NvInputHeader header;
    uint8_t button;
};

struct NvMultiController {
    NvInputHeader header;
    int16_t  headerB;
    int16_t  controllerNumber;
    int16_t  activeGamepadMask;
    int16_t  midB;
    uint16_t buttonFlags;
    uint8_t  leftTrigger;
    uint8_t  rightTrigger;
    int16_t  leftStickX;
    int16_t  leftStickY;
    int16_t  rightStickX;
    int16_t  rightStickY;
    int16_t  tailA;
    uint16_t buttonFlags2;
    int16_t  tailB;
};

struct SsTouchPacket {
    NvInputHeader header;
    uint8_t  eventType;
    uint8_t  zero;
    uint16_t rotation;
    uint32_t pointerId;
    float    x;
    float    y;
    float    pressure;
    float    areaMajor;
    float    areaMinor;
};

struct SsPenPacket {
    NvInputHeader header;
    uint8_t  eventType;
    uint8_t  toolType;
    uint8_t  penButtons;
    uint8_t  zero;
    float    x;
    float    y;
    float    pressure;
    uint16_t rotation;
    uint8_t  tilt;
    uint8_t  zero2;
    float    areaMajor;
    float    areaMinor;
};

struct SsControllerArrival {
    NvInputHeader header;
    uint8_t  controllerNumber;
    uint8_t  type;
    uint16_t capabilities;
    uint32_t supportedButtonFlags;
};

struct SsControllerMotion {
    NvInputHeader header;
    uint8_t  controllerNumber;
    uint8_t  motionType;
    uint8_t  zero[2];
    float    x;
    float    y;
    float    z;
};
#pragma pack(pop)

static_assert(sizeof(VideoShortFrameHeader) == 8);
static_assert(sizeof(VideoPacketRaw) == sizeof(RtpPacket) + 4 + sizeof(NvVideoPacket));
static_assert(sizeof(VideoPacketEncPrefix) == 32);

inline uint16_t bswap16(uint16_t v) { return static_cast<uint16_t>((v >> 8) | (v << 8)); }
inline uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

inline int16_t read_be16s(int16_t v) {
    return static_cast<int16_t>(bswap16(static_cast<uint16_t>(v)));
}

intptr_t create_udp_socket(uint16_t port, int send_buf_bytes, const std::string& bind_ip) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
    if (send_buf_bytes > 0) {
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&send_buf_bytes), sizeof(send_buf_bytes));
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (MdnsAdvertiser::is_specific_ipv4(bind_ip)) {
        inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr);
    } else {
        addr.sin_addr.s_addr = INADDR_ANY;
    }
    addr.sin_port = htons(port);
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }
    return static_cast<intptr_t>(s);
}

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

} // namespace

StreamSession::~StreamSession() {
    stop();
}

bool StreamSession::start(std::shared_ptr<LaunchSession> launch,
                          const NegotiatedStreamConfig& neg,
                          const std::string& bind_ip,
                          EmuStreamEncoderPref encoder_pref,
                          bool enable_audio,
                          bool preserve_aspect_ratio,
                          uint32_t target_screen_id,
                          uint16_t video_port,
                          uint16_t audio_port,
                          uint16_t control_port,
                          const EmuStreamCallbacks& callbacks,
                          LogFn on_log,
                          EndedFn on_ended) {
    stop();

    m_launch = std::move(launch);
    m_neg = neg;
    m_bind_ip = MdnsAdvertiser::is_specific_ipv4(bind_ip) ? bind_ip : "";
    m_enable_audio.store(enable_audio, std::memory_order_release);
    m_target_screen_id.store(target_screen_id, std::memory_order_release);
    m_video_port = video_port;
    m_audio_port = audio_port;
    m_control_port = control_port;
    m_callbacks = callbacks;
    m_on_log = std::move(on_log);
    m_on_ended = std::move(on_ended);

    m_video_peer_known = false;
    m_audio_peer_known = false;
    m_video_seq = 0;
    m_video_gcm_iv_counter = 0;
    m_video_epoch = std::chrono::steady_clock::now();
    m_adaptive_fec_pct.store(20, std::memory_order_relaxed);
    m_last_loss_time = std::chrono::steady_clock::now();
    m_last_fec_idr_time = std::chrono::steady_clock::now() - std::chrono::seconds(5);
    m_audio_seq = 0;
    m_audio_ts = 0;
    m_control_out_seq = 0;
    m_rumble_dirty.store(false, std::memory_order_relaxed);
    m_rumble_packed.store(0, std::memory_order_relaxed);
    m_legacy_input_iv = m_launch->av_iv;
    m_has_active_touch = false;
    m_active_touch_id = 0;
    m_mouse_norm_x = 0.5f;
    m_mouse_norm_y = 0.5f;
    m_mouse_left_down = false;
    m_logged_touch = false;
    m_logged_abs_mouse = false;
    m_logged_gamepad = false;
    m_logged_motion = false;
    m_saw_pointer_move = false;
    m_warned_trackpad = false;
    m_center_clicks_without_move = 0;
    m_frames_submitted = 0;
    m_frames_dropped = 0;
    m_current_fps = 0.0f;

    static bool s_rs_inited = false;
    if (!s_rs_inited) {
        reed_solomon_init();
        s_rs_inited = true;
    }

    const VideoCodec req_codec = (m_neg.video_format == 1) ? VideoCodec::HEVC : VideoCodec::H264;
    if (!m_video_encoder.init(m_neg.width, m_neg.height, m_neg.fps, m_neg.bitrate_kbps,
                              encoder_pref, req_codec, preserve_aspect_ratio, m_on_log))
        return false;

    // Always initialize audio encoder + RS so toggling audio live works seamlessly without reconnect
    m_audio_encoder.init(128000);
    reed_solomon* rs = reed_solomon_new(4, 2);
    if (rs) {
        static constexpr uint8_t kNvidiaAudioParity[8] = { 0x77, 0x40, 0x38, 0x0e, 0xc7, 0xa7, 0x0d, 0x6c };
        std::memcpy(rs->p, kNvidiaAudioParity, sizeof(kNvidiaAudioParity));
    }
    m_audio_rs = rs;

    m_video_sock = create_udp_socket(m_video_port, 1024 * 1024, m_bind_ip);
    m_audio_sock = create_udp_socket(m_audio_port, 256 * 1024, m_bind_ip);
    if (m_video_sock < 0 || m_audio_sock < 0) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "Failed to bind video/audio UDP sockets");
        stop();
        return false;
    }

    m_running.store(true, std::memory_order_release);
    m_control_thread = std::thread(&StreamSession::control_thread_func, this);
    m_video_thread   = std::thread(&StreamSession::video_thread_func, this);
    m_audio_thread   = std::thread(&StreamSession::audio_thread_func, this);

    if (m_on_log) {
        m_on_log(EMU_STREAM_LOG_INFO,
            "StreamSession active for '" + m_launch->client_name + "' (" +
            std::to_string(m_neg.width) + "x" + std::to_string(m_neg.height) + "@" +
            std::to_string(m_neg.fps) + "fps, enc=" + m_video_encoder.active_encoder_name() + ")");
    }
    return true;
}

void StreamSession::update_live_config(uint32_t bitrate_kbps, bool enable_audio, bool preserve_aspect_ratio) {
    m_enable_audio.store(enable_audio, std::memory_order_release);
    m_video_encoder.set_preserve_aspect_ratio(preserve_aspect_ratio);
    if (bitrate_kbps >= 500 && bitrate_kbps <= 50000) {
        m_neg.bitrate_kbps = bitrate_kbps;
        m_video_encoder.set_bitrate_kbps(bitrate_kbps);
    }
}

void StreamSession::send_rumble(uint16_t low_freq, uint16_t high_freq) {
    if (!m_running.load(std::memory_order_acquire))
        return;
    const uint32_t packed = static_cast<uint32_t>(low_freq) | (static_cast<uint32_t>(high_freq) << 16);
    m_rumble_packed.store(packed, std::memory_order_relaxed);
    m_rumble_dirty.store(true, std::memory_order_release);
}

void StreamSession::stop() {
    m_running.store(false, std::memory_order_release);
    m_frame_cv.notify_all();

    close_udp_sock(m_video_sock); m_video_sock = -1;
    close_udp_sock(m_audio_sock); m_audio_sock = -1;

    if (m_video_thread.joinable())   m_video_thread.join();
    if (m_audio_thread.joinable())   m_audio_thread.join();
    if (m_control_thread.joinable()) m_control_thread.join();

    if (m_audio_rs) {
        reed_solomon_release(static_cast<reed_solomon*>(m_audio_rs));
        m_audio_rs = nullptr;
    }
    m_audio_encoder.shutdown();
    m_video_encoder.shutdown();
}

void StreamSession::submit_video_frame(const EmuStreamVideoFrame& frame) {
    if (!m_running.load(std::memory_order_acquire) || !frame.pixels || frame.width == 0 || frame.height == 0)
        return;
    if (frame.screen_id != m_target_screen_id.load(std::memory_order_relaxed))
        return;

    const size_t total_bytes = static_cast<size_t>(frame.stride) * static_cast<size_t>(frame.height);
    {
        std::lock_guard lock(m_frame_mtx);
        if (m_pending_frame.ready)
            m_frames_dropped.fetch_add(1, std::memory_order_relaxed);
        m_pending_frame.pixels.resize(total_bytes);
        std::memcpy(m_pending_frame.pixels.data(), frame.pixels, total_bytes);
        m_pending_frame.width = frame.width;
        m_pending_frame.height = frame.height;
        m_pending_frame.stride = frame.stride;
        m_pending_frame.format = frame.format;
        m_pending_frame.frame_index = frame.frame_index;
        m_pending_frame.timestamp_ns = frame.timestamp_ns ? frame.timestamp_ns : now_ns();
        m_pending_frame.ready = true;
    }
    m_frame_cv.notify_one();
}

void StreamSession::submit_audio_frame(const EmuStreamAudioFrame& frame) {
    if (!m_running.load(std::memory_order_acquire) || !m_enable_audio.load(std::memory_order_relaxed) || !frame.samples)
        return;
    m_audio_encoder.push_pcm16(frame.samples, frame.sample_rate, frame.channels, frame.frame_count);
}

void StreamSession::video_thread_func() {
    auto fps_window_start = std::chrono::steady_clock::now();
    uint64_t fps_window_frames = 0;

    // Keep a fallback test-pattern / last frame so Moonlight receives an immediate IDR frame even if Cemu hasn't started a game yet
    std::vector<uint8_t> last_pixels(static_cast<size_t>(m_neg.width) * m_neg.height * 4, 24);
    uint32_t last_w = m_neg.width, last_h = m_neg.height, last_stride = m_neg.width * 4, last_fmt = EMU_STREAM_PIXEL_RGBA8_UNORM;
    uint64_t seq_frame_idx = 0;

    while (m_running.load(std::memory_order_acquire)) {
        // Non-blocking poll on video UDP socket to catch Moonlight's PING packet
        if (m_video_sock >= 0) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(static_cast<SOCKET>(m_video_sock), &rfds);
            timeval tv{ 0, 0 };
            if (select(static_cast<int>(m_video_sock) + 1, &rfds, nullptr, nullptr, &tv) > 0) {
                uint8_t pbuf[64];
                sockaddr_in from{};
                socklen_t fromlen = sizeof(from);
                int n = recvfrom(static_cast<SOCKET>(m_video_sock), reinterpret_cast<char*>(pbuf), sizeof(pbuf), 0,
                                 reinterpret_cast<sockaddr*>(&from), &fromlen);
                if (n > 0) {
                    std::lock_guard lock(m_peer_mtx);
                    if (!m_video_peer_known) {
                        m_video_peer_ip = from.sin_addr.s_addr;
                        m_video_peer_port = from.sin_port;
                        m_video_peer_known = true;
                        m_video_encoder.request_idr();
                        if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Video UDP peer learned via PING");
                    }
                }
            }
        }

        PendingFrame work{};
        bool got_new = false;
        {
            std::unique_lock lock(m_frame_mtx);
            m_frame_cv.wait_for(lock, std::chrono::milliseconds(33), [&]() {
                return m_pending_frame.ready || !m_running.load(std::memory_order_acquire);
            });
            if (!m_running.load(std::memory_order_acquire))
                break;
            if (m_pending_frame.ready) {
                work = std::move(m_pending_frame);
                m_pending_frame.ready = false;
                got_new = true;
            }
        }

        bool peer_ready = false;
        {
            std::lock_guard lock(m_peer_mtx);
            peer_ready = m_video_peer_known;
        }
        if (!peer_ready)
            continue;

        if (got_new) {
            last_pixels = work.pixels;
            last_w = work.width;
            last_h = work.height;
            last_stride = work.stride;
            last_fmt = work.format;
        }

        EncodedVideoPacket pkt{};
        if (m_video_encoder.encode_frame(last_pixels.data(), last_w, last_h, last_stride, last_fmt,
                                         seq_frame_idx + 1, now_ns(), pkt)) {
            pkt.frame_index = ++seq_frame_idx;
            send_video_packet_rtp(pkt);
            m_frames_submitted.fetch_add(1, std::memory_order_relaxed);
            fps_window_frames++;
            auto now = std::chrono::steady_clock::now();
            double dt = std::chrono::duration<double>(now - fps_window_start).count();
            if (dt >= 1.0) {
                m_current_fps.store(static_cast<float>(fps_window_frames / dt), std::memory_order_relaxed);
                fps_window_frames = 0;
                fps_window_start = now;
            }
        }
    }
}

void StreamSession::send_video_packet_rtp(const EncodedVideoPacket& pkt) {
    sockaddr_in dst{};
    {
        std::lock_guard lock(m_peer_mtx);
        if (!m_video_peer_known || m_video_sock < 0) return;
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = m_video_peer_ip;
        dst.sin_port = m_video_peer_port;
    }

    const uint32_t packet_size = (m_neg.packet_size >= 512 && m_neg.packet_size <= 1456) ? m_neg.packet_size : 1392;
    const size_t blocksize = packet_size + 16; // MAX_RTP_HEADER_SIZE (16) + packetSize
    const size_t payload_per_pkt = blocksize - sizeof(VideoPacketRaw);

    // Prepend 8-byte VideoShortFrameHeader
    VideoShortFrameHeader fh{};
    fh.headerType = 0x01;
    fh.frameProcessingLatency = 10; // 1.0 ms
    fh.frameType = pkt.is_idr ? 2 : 1;
    const size_t total_stream_bytes = sizeof(fh) + pkt.data.size();
    uint16_t last_len = static_cast<uint16_t>(total_stream_bytes % payload_per_pkt);
    if (last_len == 0) last_len = static_cast<uint16_t>(payload_per_pkt);
    fh.lastPayloadLen = last_len;

    std::vector<uint8_t> flat;
    flat.reserve(total_stream_bytes);
    flat.insert(flat.end(), reinterpret_cast<const uint8_t*>(&fh), reinterpret_cast<const uint8_t*>(&fh) + sizeof(fh));
    flat.insert(flat.end(), pkt.data.begin(), pkt.data.end());

    const uint32_t total_data_shards = static_cast<uint32_t>((flat.size() + payload_per_pkt - 1) / payload_per_pkt);
    if (total_data_shards == 0)
        return;

    // Split into up to 4 FEC blocks (matching Sunshine) so large IDR frames are never dropped
    constexpr uint32_t kMaxFecBlocks = 4;
    constexpr uint32_t kMaxDataPerBlock = 200; // leaves room for 20% FEC within 255 total shards
    uint32_t num_blocks = (total_data_shards + kMaxDataPerBlock - 1) / kMaxDataPerBlock;
    bool disable_fec = false;
    if (num_blocks > kMaxFecBlocks) {
        num_blocks = kMaxFecBlocks;
        disable_fec = true;
    }

    const uint32_t rtp_ts = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - m_video_epoch).count() * 90 / 1000);

    const bool enc_video = (m_neg.encryption_flags & kSsEncVideo) != 0;
    std::vector<uint8_t> send_buf;

    const uint32_t base_per_block = (total_data_shards + num_blocks - 1) / num_blocks;
    for (uint32_t blk = 0; blk < num_blocks; ++blk) {
        const uint32_t shard_start = blk * base_per_block;
        if (shard_start >= total_data_shards)
            break;
        const uint32_t data_shards = std::min<uint32_t>(base_per_block, total_data_shards - shard_start);
        const uint8_t multi_fec_blocks = static_cast<uint8_t>((blk << 4) | ((num_blocks - 1) << 6));

        // Compute effective_pct in [0..255] so Moonlight's (data_shards * effective_pct + 99) / 100
        // matches our parity_shards with 100% exactness and never overflows the 8-bit fecInfo field.
        uint32_t effective_pct = 0;
        uint32_t parity_shards = 0;
        if (!disable_fec && data_shards < 255) {
            const uint32_t target_fec_pct = m_adaptive_fec_pct.load(std::memory_order_relaxed);
            uint32_t desired_parity = std::max<uint32_t>(
                m_neg.min_required_fec_packets,
                (data_shards * target_fec_pct + 99u) / 100u);
            if (desired_parity < 1) desired_parity = 1;
            if (data_shards + desired_parity > 255) desired_parity = 255 - data_shards;
            if (desired_parity > 0) {
                effective_pct = ((desired_parity - 1u) * 100u) / data_shards + 1u;
                if (effective_pct > 255u) effective_pct = 255u;
                parity_shards = (data_shards * effective_pct + 99u) / 100u;
                if (data_shards + parity_shards > 255u) {
                    effective_pct = 0;
                    parity_shards = 0;
                }
            }
        }
        const uint32_t total_shards = data_shards + parity_shards;

        std::vector<std::vector<uint8_t>> shards(total_shards, std::vector<uint8_t>(blocksize, 0));
        std::vector<uint8_t*> shard_ptrs(total_shards, nullptr);

        for (uint32_t i = 0; i < data_shards; ++i) {
            const uint32_t global_i = shard_start + i;
            auto* raw = reinterpret_cast<VideoPacketRaw*>(shards[i].data());
            raw->packet.frameIndex = static_cast<uint32_t>(pkt.frame_index);
            raw->packet.streamPacketIndex = (m_video_seq + i) << 8;
            raw->packet.multiFecFlags = 0x10;
            raw->packet.multiFecBlocks = multi_fec_blocks;
            raw->packet.flags = kFlagContainsPicData;
            if (i == 0) raw->packet.flags |= kFlagSOF;
            if (i == data_shards - 1) raw->packet.flags |= kFlagEOF;

            size_t off = static_cast<size_t>(global_i) * payload_per_pkt;
            size_t copy_len = std::min<size_t>(payload_per_pkt, flat.size() - off);
            std::memcpy(shards[i].data() + sizeof(VideoPacketRaw), flat.data() + off, copy_len);
            shard_ptrs[i] = shards[i].data();
        }

        for (uint32_t i = data_shards; i < total_shards; ++i) {
            shard_ptrs[i] = shards[i].data();
        }

        if (parity_shards > 0) {
            reed_solomon* rs = reed_solomon_new(static_cast<int>(data_shards), static_cast<int>(parity_shards));
            if (rs) {
                reed_solomon_encode(rs, shard_ptrs.data(), static_cast<int>(total_shards), static_cast<int>(blocksize));
                reed_solomon_release(rs);
            }
        }

        for (uint32_t i = 0; i < total_shards; ++i) {
            auto* raw = reinterpret_cast<VideoPacketRaw*>(shards[i].data());
            raw->packet.fecInfo = (i << 12) | (data_shards << 22) | ((effective_pct & 0xFFu) << 4);
            raw->rtp.header = static_cast<uint8_t>(0x80u | kFlagExtension);
            raw->rtp.packetType = 0;
            raw->rtp.sequenceNumber = bswap16(static_cast<uint16_t>(m_video_seq + i));
            raw->rtp.timestamp = bswap32(rtp_ts);
            raw->rtp.ssrc = 0;
            raw->packet.multiFecBlocks = multi_fec_blocks;
            raw->packet.frameIndex = static_cast<uint32_t>(pkt.frame_index);

            if (enc_video) {
                send_buf.resize(sizeof(VideoPacketEncPrefix) + blocksize);
                auto* prefix = reinterpret_cast<VideoPacketEncPrefix*>(send_buf.data());
                std::memset(prefix->iv, 0, sizeof(prefix->iv));
                uint64_t ctr = m_video_gcm_iv_counter++;
                std::memcpy(prefix->iv, &ctr, 8);
                prefix->iv[11] = 'V';
                prefix->frameNumber = static_cast<uint32_t>(pkt.frame_index);
                crypto::aes_gcm_encrypt(m_launch->gcm_key.data(), prefix->iv, 12,
                                        shards[i].data(), blocksize,
                                        send_buf.data() + sizeof(VideoPacketEncPrefix), prefix->tag);
                sendto(static_cast<SOCKET>(m_video_sock), reinterpret_cast<const char*>(send_buf.data()),
                       static_cast<int>(send_buf.size()), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
            } else {
                sendto(static_cast<SOCKET>(m_video_sock), reinterpret_cast<const char*>(shards[i].data()),
                       static_cast<int>(blocksize), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
            }
        }

        m_video_seq += total_shards;
    }
}

void StreamSession::audio_thread_func() {
    auto next_tick = std::chrono::steady_clock::now();

    while (m_running.load(std::memory_order_acquire)) {
        // Non-blocking poll on audio UDP socket to learn client peer via PING
        if (m_audio_sock >= 0) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(static_cast<SOCKET>(m_audio_sock), &rfds);
            timeval tv{ 0, 0 };
            if (select(static_cast<int>(m_audio_sock) + 1, &rfds, nullptr, nullptr, &tv) > 0) {
                uint8_t pbuf[64];
                sockaddr_in from{};
                socklen_t fromlen = sizeof(from);
                int n = recvfrom(static_cast<SOCKET>(m_audio_sock), reinterpret_cast<char*>(pbuf), sizeof(pbuf), 0,
                                 reinterpret_cast<sockaddr*>(&from), &fromlen);
                if (n > 0) {
                    std::lock_guard lock(m_peer_mtx);
                    if (!m_audio_peer_known) {
                        m_audio_peer_ip = from.sin_addr.s_addr;
                        m_audio_peer_port = from.sin_port;
                        m_audio_peer_known = true;
                        if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Audio UDP peer learned via PING");
                    }
                }
            }
        }

        if (m_enable_audio.load(std::memory_order_relaxed)) {
            bool peer_ready = false;
            {
                std::lock_guard lock(m_peer_mtx);
                peer_ready = m_audio_peer_known;
            }
            if (peer_ready) {
                std::vector<uint8_t> opus_pkt;
                if (m_audio_encoder.pop_encoded_or_silence(opus_pkt) && !opus_pkt.empty()) {
                    send_audio_packet_rtp(opus_pkt);
                }
            }
        }

        next_tick += std::chrono::milliseconds(AudioEncoder::kFrameDurationMs);
        auto now = std::chrono::steady_clock::now();
        if (next_tick < now - std::chrono::milliseconds(20))
            next_tick = now;
        std::this_thread::sleep_until(next_tick);
    }
}

void StreamSession::send_audio_packet_rtp(const std::vector<uint8_t>& opus_pkt) {
    sockaddr_in dst{};
    {
        std::lock_guard lock(m_peer_mtx);
        if (!m_audio_peer_known || m_audio_sock < 0) return;
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = m_audio_peer_ip;
        dst.sin_port = m_audio_peer_port;
    }

    const uint16_t seq = m_audio_seq++;
    const uint32_t ts = m_audio_ts;
    m_audio_ts += AudioEncoder::kFrameDurationMs;

    std::vector<uint8_t> payload;
    if (m_neg.encryption_flags & kSsEncAudio) {
        uint8_t iv[16]{};
        uint32_t iv_be = bswap32(m_launch->rikeyid + seq);
        std::memcpy(iv, &iv_be, 4);
        if (!crypto::aes_cbc_encrypt_pkcs7(m_launch->gcm_key.data(), iv, opus_pkt.data(), opus_pkt.size(), payload))
            return;
    } else {
        payload = opus_pkt;
    }

    // Store shard for 4+2 audio FEC
    const size_t shard_idx = seq % 4;
    if (shard_idx == 0) {
        m_audio_fec_base_seq = seq;
        m_audio_fec_base_ts = ts;
    }
    m_audio_fec_shards[shard_idx] = payload;

    std::vector<uint8_t> pkt(sizeof(RtpPacket) + payload.size());
    auto* rtp = reinterpret_cast<RtpPacket*>(pkt.data());
    rtp->header = 0x80;
    rtp->packetType = 97;
    rtp->sequenceNumber = bswap16(seq);
    rtp->timestamp = bswap32(ts);
    rtp->ssrc = 0;
    std::memcpy(pkt.data() + sizeof(RtpPacket), payload.data(), payload.size());

    sendto(static_cast<SOCKET>(m_audio_sock), reinterpret_cast<const char*>(pkt.data()),
           static_cast<int>(pkt.size()), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));

    if (shard_idx == 3 && m_audio_rs) {
        size_t max_len = 0;
        for (int i = 0; i < 4; ++i) max_len = std::max(max_len, m_audio_fec_shards[i].size());
        if (max_len > 0) {
            uint8_t* ptrs[6];
            for (int i = 0; i < 4; ++i) {
                m_audio_fec_shards[i].resize(max_len, 0);
                ptrs[i] = m_audio_fec_shards[i].data();
            }
            for (int i = 4; i < 6; ++i) {
                m_audio_fec_shards[i].assign(max_len, 0);
                ptrs[i] = m_audio_fec_shards[i].data();
            }
            reed_solomon_encode(static_cast<reed_solomon*>(m_audio_rs), ptrs, 6, static_cast<int>(max_len));

            for (uint8_t x = 0; x < 2; ++x) {
                std::vector<uint8_t> fpkt(sizeof(AudioFecPacket) + max_len);
                auto* af = reinterpret_cast<AudioFecPacket*>(fpkt.data());
                af->rtp.header = 0x80;
                af->rtp.packetType = 127;
                af->rtp.sequenceNumber = bswap16(static_cast<uint16_t>(seq + 1 + x));
                af->rtp.timestamp = 0;
                af->rtp.ssrc = 0;
                af->fecHeader.fecShardIndex = x;
                af->fecHeader.payloadType = 97;
                af->fecHeader.baseSequenceNumber = bswap16(m_audio_fec_base_seq);
                af->fecHeader.baseTimestamp = bswap32(m_audio_fec_base_ts);
                af->fecHeader.ssrc = 0;
                std::memcpy(fpkt.data() + sizeof(AudioFecPacket), m_audio_fec_shards[4 + x].data(), max_len);
                sendto(static_cast<SOCKET>(m_audio_sock), reinterpret_cast<const char*>(fpkt.data()),
                       static_cast<int>(fpkt.size()), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
            }
        }
    }
}

void StreamSession::send_control_encrypted(void* enet_peer_ptr, const void* plain, size_t plain_size) {
    auto* peer = static_cast<ENetPeer*>(enet_peer_ptr);
    if (!peer || !plain || plain_size == 0) return;

    std::vector<uint8_t> wire;
    if (m_neg.encryption_flags & kSsEncControlV2) {
        uint32_t seq = m_control_out_seq++;
        uint8_t iv[12]{};
        std::memcpy(iv, &seq, 4);
        iv[10] = 'H';
        iv[11] = 'C';

        wire.resize(sizeof(ControlEncryptedHeader) + 16 + plain_size);
        auto* enc = reinterpret_cast<ControlEncryptedHeader*>(wire.data());
        enc->encryptedHeaderType = kCtrlEncrypted;
        enc->length = static_cast<uint16_t>(sizeof(uint32_t) + 16 + plain_size);
        enc->seq = seq;

        uint8_t* tag = wire.data() + sizeof(ControlEncryptedHeader);
        uint8_t* ct  = tag + 16;
        if (!crypto::aes_gcm_encrypt(m_launch->gcm_key.data(), iv, 12,
                static_cast<const uint8_t*>(plain), plain_size, ct, tag)) {
            return;
        }
    } else {
        const auto* bytes = static_cast<const uint8_t*>(plain);
        wire.assign(bytes, bytes + plain_size);
    }

    ENetPacket* ep = enet_packet_create(wire.data(), wire.size(), ENET_PACKET_FLAG_RELIABLE);
    if (ep) {
        if (enet_peer_send(peer, 0, ep) != 0)
            enet_packet_destroy(ep);
    }
}

void StreamSession::send_set_motion_event(void* enet_peer_ptr, uint16_t controller_id, uint8_t motion_type, uint16_t report_rate_hz) {
    ControlSetMotionEvent plain{};
    plain.header.type = kCtrlSetMotionEvent;
    plain.header.payloadLength = sizeof(ControlSetMotionEvent) - sizeof(ControlHeaderV2);
    plain.id = controller_id;
    plain.reportrate = report_rate_hz;
    plain.type = motion_type;
    send_control_encrypted(enet_peer_ptr, &plain, sizeof(plain));
}

void StreamSession::send_rumble_packet(void* enet_peer_ptr, uint16_t controller_id, uint16_t low_freq, uint16_t high_freq) {
    ControlRumbleData plain{};
    plain.header.type = kCtrlRumbleData;
    plain.header.payloadLength = sizeof(ControlRumbleData) - sizeof(ControlHeaderV2);
    plain.useless = 0x00C0FFEEu;
    plain.id = controller_id;
    plain.lowfreq = low_freq;
    plain.highfreq = high_freq;
    send_control_encrypted(enet_peer_ptr, &plain, sizeof(plain));
}

void StreamSession::handle_fec_status_packet(const uint8_t* data, size_t len) {
    if (!data || len < sizeof(SsFrameFecStatus))
        return;
    const auto* st = reinterpret_cast<const SsFrameFecStatus*>(data);
    const uint16_t total_data = bswap16(st->totalDataPackets);
    const uint16_t recv_data = bswap16(st->receivedDataPackets);
    const uint16_t recv_parity = bswap16(st->receivedParityPackets);
    const uint16_t missing_before = bswap16(st->missingPacketsBeforeHighestReceived);

    const auto now = std::chrono::steady_clock::now();
    uint32_t cur_fec = m_adaptive_fec_pct.load(std::memory_order_relaxed);

    if (total_data > 0 && static_cast<uint32_t>(recv_data) + static_cast<uint32_t>(recv_parity) < total_data) {
        // Unrecoverable FEC block -> bump FEC and request an IDR (rate-limited to avoid storms)
        const uint32_t next_fec = std::min<uint32_t>(40u, cur_fec + 10u);
        m_adaptive_fec_pct.store(next_fec, std::memory_order_relaxed);
        m_last_loss_time = now;
        if (now - m_last_fec_idr_time > std::chrono::milliseconds(250)) {
            m_last_fec_idr_time = now;
            m_video_encoder.request_idr();
        }
    } else if (missing_before > 0) {
        // Recovered loss via FEC -> keep elevated FEC headroom briefly
        const uint32_t next_fec = std::max<uint32_t>(cur_fec, 30u);
        m_adaptive_fec_pct.store(next_fec, std::memory_order_relaxed);
        m_last_loss_time = now;
    } else if (cur_fec > 20u && (now - m_last_loss_time > std::chrono::seconds(10))) {
        const uint32_t next_fec = (cur_fec > 25u) ? (cur_fec - 5u) : 20u;
        m_adaptive_fec_pct.store(next_fec, std::memory_order_relaxed);
        m_last_loss_time = now;
    }
}

void StreamSession::map_stream_to_content(float sx, float sy, float& out_x, float& out_y) const {
    const ContentRect cr = m_video_encoder.content_rect();
    const float span_x = std::max(0.001f, cr.u1 - cr.u0);
    const float span_y = std::max(0.001f, cr.v1 - cr.v0);
    out_x = std::clamp((sx - cr.u0) / span_x, 0.0f, 1.0f);
    out_y = std::clamp((sy - cr.v0) / span_y, 0.0f, 1.0f);
}

void StreamSession::control_thread_func() {
    static bool s_enet_inited = false;
    if (!s_enet_inited) {
        enet_initialize();
        s_enet_inited = true;
    }

    ENetAddress bind_addr{};
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    if (!m_bind_ip.empty()) {
        inet_pton(AF_INET, m_bind_ip.c_str(), &sin.sin_addr);
    } else {
        sin.sin_addr.s_addr = INADDR_ANY;
    }
    sin.sin_port = htons(m_control_port);
    enet_address_set_address(&bind_addr, reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
    enet_address_set_port(&bind_addr, m_control_port);

    // Moonlight uses CTRL_CHANNEL_COUNT = 0x30 (48 channels: 0x05=Touch, 0x10..0x1F=Gamepad, 0x20..0x2F=Motion)
    ENetHost* host = enet_host_create(AF_INET, &bind_addr, 4, 0x30, 0, 0);
    if (!host) {
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "ENet control server failed to bind UDP:" + std::to_string(m_control_port));
        return;
    }

    ENetPeer* active_peer = nullptr;
    m_active_enet_host = host;
    m_active_enet_peer = nullptr;
    auto last_activity = std::chrono::steady_clock::now();

    ENetEvent ev{};
    while (m_running.load(std::memory_order_acquire)) {
        int rc = enet_host_service(host, &ev, 20);
        if (rc < 0) break;

        if (rc > 0) {
            last_activity = std::chrono::steady_clock::now();
            if (ev.type == ENET_EVENT_TYPE_CONNECT) {
                active_peer = ev.peer;
                m_active_enet_peer = active_peer;
                enet_peer_timeout(ev.peer, ENET_PEER_TIMEOUT_LIMIT, 10000, 30000);
                if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Moonlight ENet control channel connected!");
                // Immediately request an IDR keyframe AND ask Moonlight to enable phone accelerometer + gyroscope!
                m_video_encoder.request_idr();
                send_set_motion_event(active_peer, 0, kMotionAccel, 100);
                send_set_motion_event(active_peer, 0, kMotionGyro, 100);
                enet_host_flush(host);
            } else if (ev.type == ENET_EVENT_TYPE_DISCONNECT) {
                if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Moonlight client disconnected");
                active_peer = nullptr;
                m_active_enet_peer = nullptr;
                break;
            } else if (ev.type == ENET_EVENT_TYPE_RECEIVE) {
                const uint8_t* data = ev.packet->data;
                const size_t len = ev.packet->dataLength;
                if (len >= 2) {
                    uint16_t type = 0;
                    std::memcpy(&type, data, 2);

                    if (type == kCtrlEncrypted && len >= sizeof(ControlEncryptedHeader) + 16 + 4) {
                        const auto* hdr = reinterpret_cast<const ControlEncryptedHeader*>(data);
                        const uint32_t seq = hdr->seq;
                        const size_t ct_len = len - sizeof(ControlEncryptedHeader) - 16;
                        const uint8_t* tag = data + sizeof(ControlEncryptedHeader);
                        const uint8_t* ct  = tag + 16;

                        uint8_t iv[16]{};
                        size_t iv_len = 12;
                        if (m_neg.encryption_flags & kSsEncControlV2) {
                            std::memcpy(iv, &seq, 4);
                            iv[10] = 'C';
                            iv[11] = 'C';
                            iv_len = 12;
                        } else {
                            iv[0] = static_cast<uint8_t>(seq & 0xFF);
                            iv_len = 16;
                        }

                        std::vector<uint8_t> plain;
                        if (crypto::aes_gcm_decrypt(m_launch->gcm_key.data(), iv, iv_len, tag, ct, ct_len, plain) &&
                            plain.size() >= 4) {
                            uint16_t inner_type = 0;
                            std::memcpy(&inner_type, plain.data(), 2);
                            const uint8_t* inner_payload = plain.data() + 4;
                            const size_t inner_len = plain.size() - 4;

                            if (inner_type == kCtrlInputData) {
                                handle_input_packet(inner_payload, inner_len);
                            } else if (inner_type == kCtrlFrameFecStatus) {
                                handle_fec_status_packet(inner_payload, inner_len);
                            } else if (inner_type == kCtrlRequestIdr || inner_type == kCtrlInvalidateRef) {
                                if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Client requested IDR keyframe");
                                m_video_encoder.request_idr();
                            } else if (inner_type == kCtrlTermination) {
                                enet_packet_destroy(ev.packet);
                                break;
                            }
                        }
                    } else if (type == kCtrlRequestIdr || type == kCtrlInvalidateRef) {
                        m_video_encoder.request_idr();
                    } else if (type == kCtrlInputData && len > 6) {
                        // Legacy unencrypted outer wrapper -> plaintext or CBC input
                        handle_input_packet(data + 4, len - 4);
                    }
                }
                enet_packet_destroy(ev.packet);
            }
        }

        // Flush pending rumble feedback from emulator thread safely on the ENet thread
        if (active_peer && m_rumble_dirty.exchange(false, std::memory_order_acq_rel)) {
            const uint32_t packed = m_rumble_packed.load(std::memory_order_relaxed);
            const uint16_t low = static_cast<uint16_t>(packed & 0xFFFFu);
            const uint16_t high = static_cast<uint16_t>((packed >> 16) & 0xFFFFu);
            send_rumble_packet(active_peer, 0, low, high);
            enet_host_flush(host);
        }

        if (active_peer && std::chrono::steady_clock::now() - last_activity > std::chrono::seconds(20)) {
            if (m_on_log) m_on_log(EMU_STREAM_LOG_WARN, "Moonlight control ping timeout");
            break;
        }
    }

    if (active_peer) {
        enet_peer_disconnect_now(active_peer, 0);
    }
    m_active_enet_peer = nullptr;
    m_active_enet_host = nullptr;
    enet_host_destroy(host);

    if (m_running.exchange(false, std::memory_order_acq_rel)) {
        m_frame_cv.notify_all();
        if (m_on_ended) m_on_ended();
    }
}

void StreamSession::handle_input_packet(const uint8_t* data, size_t len) {
    if (!data || len < sizeof(NvInputHeader))
        return;

    const auto* hdr = reinterpret_cast<const NvInputHeader*>(data);
    const uint32_t magic = hdr->magic;

    if (magic == kMagicSsTouch && len >= sizeof(SsTouchPacket)) {
        const auto* tp = reinterpret_cast<const SsTouchPacket*>(data);
        if (!m_logged_touch && m_on_log) {
            m_logged_touch = true;
            m_on_log(EMU_STREAM_LOG_INFO,
                "Native SS_TOUCH input active (x=" + std::to_string(tp->x) +
                ", y=" + std::to_string(tp->y) + ", type=" + std::to_string(tp->eventType) + ")");
        }

        if (tp->eventType == kTouchCancelAll) {
            m_has_active_touch = false;
            if (m_callbacks.on_touch) {
                EmuStreamTouchEvent ev{};
                ev.struct_size = sizeof(ev);
                ev.touch_id = tp->pointerId;
                map_stream_to_content(tp->x, tp->y, ev.x, ev.y);
                ev.pressure = 0.0f;
                ev.is_down = 0;
                ev.timestamp_ns = now_ns();
                m_callbacks.on_touch(&ev, m_callbacks.user_data);
            }
            return;
        }

        const bool is_down = (tp->eventType == kTouchDown || tp->eventType == kTouchMove);
        // Track primary finger so a second finger lifting doesn't cancel the primary touch
        if (is_down) {
            if (!m_has_active_touch) {
                m_has_active_touch = true;
                m_active_touch_id = tp->pointerId;
            } else if (tp->pointerId != m_active_touch_id) {
                return;
            }
        } else {
            if (m_has_active_touch && tp->pointerId != m_active_touch_id) {
                return;
            }
            m_has_active_touch = false;
        }

        if (m_callbacks.on_touch) {
            EmuStreamTouchEvent ev{};
            ev.struct_size = sizeof(ev);
            ev.touch_id = tp->pointerId;
            map_stream_to_content(tp->x, tp->y, ev.x, ev.y);
            ev.pressure = tp->pressure;
            ev.is_down = is_down ? 1u : 0u;
            ev.timestamp_ns = now_ns();
            m_callbacks.on_touch(&ev, m_callbacks.user_data);
        }
    } else if (magic == kMagicSsPen && len >= sizeof(SsPenPacket)) {
        const auto* pp = reinterpret_cast<const SsPenPacket*>(data);
        if (pp->eventType == kPenHover)
            return;
        const bool is_down = (pp->eventType == kPenDown || pp->eventType == kPenMove);
        if (m_callbacks.on_touch) {
            EmuStreamTouchEvent ev{};
            ev.struct_size = sizeof(ev);
            ev.touch_id = 0;
            map_stream_to_content(pp->x, pp->y, ev.x, ev.y);
            ev.pressure = pp->pressure;
            ev.is_down = is_down ? 1u : 0u;
            ev.timestamp_ns = now_ns();
            m_callbacks.on_touch(&ev, m_callbacks.user_data);
        }
    } else if (magic == kMagicMouseMoveAbs && len >= sizeof(NvAbsMouseMove)) {
        const auto* mm = reinterpret_cast<const NvAbsMouseMove*>(data);
        const int16_t x = read_be16s(mm->x);
        const int16_t y = read_be16s(mm->y);
        const int16_t w = read_be16s(mm->width);
        const int16_t h = read_be16s(mm->height);
        if (w > 0 && h > 0) {
            // Auto-calibrate for any phone/tablet screen aspect ratio:
            // If client reference surface (w x h) has pillarbox/letterbox bars around the video stream
            // (m_neg.width x m_neg.height), strip the black bar offsets so touches map 1:1 to the GamePad image.
            const float fw = static_cast<float>(w);
            const float fh = static_cast<float>(h);
            const float client_aspect = fw / fh;
            const float video_aspect = (m_neg.width > 0 && m_neg.height > 0)
                ? (static_cast<float>(m_neg.width) / static_cast<float>(m_neg.height))
                : (854.0f / 480.0f);

            float norm_x = static_cast<float>(x) / fw;
            float norm_y = static_cast<float>(y) / fh;
            if (std::fabs(client_aspect - video_aspect) > 0.02f) {
                if (client_aspect > video_aspect) {
                    // Wider screen (e.g. 20:9 phone) -> horizontal pillarbox bars
                    const float active_w = fh * video_aspect;
                    const float off_x = (fw - active_w) * 0.5f;
                    norm_x = (static_cast<float>(x) - off_x) / active_w;
                } else {
                    // Taller screen (e.g. 4:3 tablet) -> vertical letterbox bars
                    const float active_h = fw / video_aspect;
                    const float off_y = (fh - active_h) * 0.5f;
                    norm_y = (static_cast<float>(y) - off_y) / active_h;
                }
            }

            if (!m_logged_abs_mouse && m_on_log) {
                m_logged_abs_mouse = true;
                m_on_log(EMU_STREAM_LOG_INFO,
                    "ABS_MOUSE input active (ref=" + std::to_string(w) + "x" + std::to_string(h) +
                    ", stream=" + std::to_string(m_neg.width) + "x" + std::to_string(m_neg.height) +
                    ", raw=" + std::to_string(x) + "," + std::to_string(y) + ")");
            }

            m_saw_pointer_move = true;
            map_stream_to_content(norm_x, norm_y, m_mouse_norm_x, m_mouse_norm_y);
            if (m_mouse_left_down && m_callbacks.on_touch) {
                EmuStreamTouchEvent ev{};
                ev.struct_size = sizeof(ev);
                ev.touch_id = 0;
                ev.x = m_mouse_norm_x;
                ev.y = m_mouse_norm_y;
                ev.pressure = 1.0f;
                ev.is_down = 1;
                ev.timestamp_ns = now_ns();
                m_callbacks.on_touch(&ev, m_callbacks.user_data);
            }
        }
    } else if (magic == kMagicMouseMoveRel && len >= sizeof(NvRelMouseMove)) {
        const auto* rm = reinterpret_cast<const NvRelMouseMove*>(data);
        const int16_t dx = read_be16s(rm->deltaX);
        const int16_t dy = read_be16s(rm->deltaY);
        const float sw = (m_neg.width > 0) ? static_cast<float>(m_neg.width) : 854.0f;
        const float sh = (m_neg.height > 0) ? static_cast<float>(m_neg.height) : 480.0f;
        if (dx != 0 || dy != 0)
            m_saw_pointer_move = true;
        m_mouse_norm_x = std::clamp(m_mouse_norm_x + static_cast<float>(dx) / sw, 0.0f, 1.0f);
        m_mouse_norm_y = std::clamp(m_mouse_norm_y + static_cast<float>(dy) / sh, 0.0f, 1.0f);
        if (m_mouse_left_down && m_callbacks.on_touch) {
            EmuStreamTouchEvent ev{};
            ev.struct_size = sizeof(ev);
            ev.touch_id = 0;
            ev.x = m_mouse_norm_x;
            ev.y = m_mouse_norm_y;
            ev.pressure = 1.0f;
            ev.is_down = 1;
            ev.timestamp_ns = now_ns();
            m_callbacks.on_touch(&ev, m_callbacks.user_data);
        }
    } else if ((magic == kMagicMouseBtnDown || magic == kMagicMouseBtnUp) && len >= sizeof(NvMouseButton)) {
        const auto* mb = reinterpret_cast<const NvMouseButton*>(data);
        if (mb->button == 0x01) { // BUTTON_LEFT -> GamePad stylus touch
            m_mouse_left_down = (magic == kMagicMouseBtnDown);
            if (m_mouse_left_down && !m_saw_pointer_move && !m_warned_trackpad) {
                if (++m_center_clicks_without_move >= 3) {
                    m_warned_trackpad = true;
                    if (m_on_log) {
                        m_on_log(EMU_STREAM_LOG_WARN,
                            "Hint: multiple clicks at screen center without pointer movement. "
                            "If using a touchscreen device, disable Trackpad mode in Moonlight settings.");
                    }
                }
            }
            if (m_callbacks.on_touch) {
                EmuStreamTouchEvent ev{};
                ev.struct_size = sizeof(ev);
                ev.touch_id = 0;
                ev.x = m_mouse_norm_x;
                ev.y = m_mouse_norm_y;
                ev.pressure = m_mouse_left_down ? 1.0f : 0.0f;
                ev.is_down = m_mouse_left_down ? 1u : 0u;
                ev.timestamp_ns = now_ns();
                m_callbacks.on_touch(&ev, m_callbacks.user_data);
            }
        }
    } else if (magic == kMagicMultiController && len >= sizeof(NvMultiController)) {
        const auto* mc = reinterpret_cast<const NvMultiController*>(data);
        if (!m_logged_gamepad) {
            m_logged_gamepad = true;
            if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "Gamepad input active (controller #" + std::to_string(mc->controllerNumber) + ")");
            // Replay SET_MOTION_EVENT once controller becomes active (needed on Android clients that spawn controller #0 after ENet connect!)
            if (m_active_enet_peer && m_active_enet_host) {
                const uint16_t cid = static_cast<uint16_t>(mc->controllerNumber >= 0 ? mc->controllerNumber : 0);
                send_set_motion_event(m_active_enet_peer, cid, kMotionAccel, 100);
                send_set_motion_event(m_active_enet_peer, cid, kMotionGyro, 100);
                enet_host_flush(static_cast<ENetHost*>(m_active_enet_host));
            }
        }
        if (m_callbacks.on_gamepad) {
            uint32_t btns = 0;
            const uint16_t f = mc->buttonFlags;
            // Xbox/Moonlight layout -> Wii U GamePad layout (Nintendo A/B & X/Y match physical or logical: A=A, B=B, X=X, Y=Y)
            if (f & 0x1000u) btns |= EMU_STREAM_BTN_A;
            if (f & 0x2000u) btns |= EMU_STREAM_BTN_B;
            if (f & 0x4000u) btns |= EMU_STREAM_BTN_X;
            if (f & 0x8000u) btns |= EMU_STREAM_BTN_Y;
            if (f & 0x0100u) btns |= EMU_STREAM_BTN_L;
            if (f & 0x0200u) btns |= EMU_STREAM_BTN_R;
            if (f & 0x0010u) btns |= EMU_STREAM_BTN_PLUS;
            if (f & 0x0020u) btns |= EMU_STREAM_BTN_MINUS;
            if (f & 0x0400u) btns |= EMU_STREAM_BTN_HOME;
            if (f & 0x0040u) btns |= EMU_STREAM_BTN_L3;
            if (f & 0x0080u) btns |= EMU_STREAM_BTN_R3;
            if (f & 0x0001u) btns |= EMU_STREAM_BTN_UP;
            if (f & 0x0002u) btns |= EMU_STREAM_BTN_DOWN;
            if (f & 0x0004u) btns |= EMU_STREAM_BTN_LEFT;
            if (f & 0x0008u) btns |= EMU_STREAM_BTN_RIGHT;
            if (mc->leftTrigger >= 128)  btns |= EMU_STREAM_BTN_ZL;
            if (mc->rightTrigger >= 128) btns |= EMU_STREAM_BTN_ZR;

            EmuStreamGamepadEvent ev{};
            ev.struct_size = sizeof(ev);
            ev.buttons = btns;
            ev.left_stick_x  = std::clamp(static_cast<float>(mc->leftStickX) / 32767.0f, -1.0f, 1.0f);
            ev.left_stick_y  = std::clamp(static_cast<float>(mc->leftStickY) / 32767.0f, -1.0f, 1.0f);
            ev.right_stick_x = std::clamp(static_cast<float>(mc->rightStickX) / 32767.0f, -1.0f, 1.0f);
            ev.right_stick_y = std::clamp(static_cast<float>(mc->rightStickY) / 32767.0f, -1.0f, 1.0f);
            ev.left_trigger  = static_cast<float>(mc->leftTrigger) / 255.0f;
            ev.right_trigger = static_cast<float>(mc->rightTrigger) / 255.0f;
            ev.timestamp_ns  = now_ns();
            m_callbacks.on_gamepad(&ev, m_callbacks.user_data);
        }
    } else if (magic == kMagicSsCtrlMotion && len >= sizeof(SsControllerMotion)) {
        const auto* mo = reinterpret_cast<const SsControllerMotion*>(data);
        if (!m_logged_motion && m_on_log) {
            m_logged_motion = true;
            m_on_log(EMU_STREAM_LOG_INFO, "Motion (gyro/accel) input active");
        }
        if (mo->motionType == kMotionAccel) {
            m_last_accel[0] = mo->x / kGravityMs2;
            m_last_accel[1] = mo->y / kGravityMs2;
            m_last_accel[2] = mo->z / kGravityMs2;
        } else if (mo->motionType == kMotionGyro) {
            m_last_gyro[0] = mo->x;
            m_last_gyro[1] = mo->y;
            m_last_gyro[2] = mo->z;
        }
        if (m_callbacks.on_motion) {
            EmuStreamMotionEvent ev{};
            ev.struct_size = sizeof(ev);
            ev.gyro_x  = m_last_gyro[0];
            ev.gyro_y  = m_last_gyro[1];
            ev.gyro_z  = m_last_gyro[2];
            ev.accel_x = m_last_accel[0];
            ev.accel_y = m_last_accel[1];
            ev.accel_z = m_last_accel[2];
            ev.timestamp_ns = now_ns();
            m_callbacks.on_motion(&ev, m_callbacks.user_data);
        }
    } else if (magic == kMagicSsCtrlArrival && len >= sizeof(SsControllerArrival)) {
        const auto* arr = reinterpret_cast<const SsControllerArrival*>(data);
        if (m_on_log) {
            char buf[128];
            std::snprintf(buf, sizeof(buf), "Controller arrival #%u (type=%u, caps=0x%04x) -> requesting 100 Hz accel+gyro",
                          static_cast<unsigned>(arr->controllerNumber),
                          static_cast<unsigned>(arr->type),
                          static_cast<unsigned>(arr->capabilities));
            m_on_log(EMU_STREAM_LOG_INFO, buf);
        }
        if (m_active_enet_peer && m_active_enet_host) {
            send_set_motion_event(m_active_enet_peer, arr->controllerNumber, kMotionAccel, 100);
            send_set_motion_event(m_active_enet_peer, arr->controllerNumber, kMotionGyro, 100);
            enet_host_flush(static_cast<ENetHost*>(m_active_enet_host));
        }
    }
}

} // namespace emustream
