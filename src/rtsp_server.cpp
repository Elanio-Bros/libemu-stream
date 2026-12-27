#include "rtsp_server.h"
#include "crypto_util.h"
#include "mdns_advertiser.h"

#include <algorithm>
#include <cstring>
#include <sstream>
#include <unordered_map>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
static inline void close_rtsp_sock(intptr_t s) { if (s >= 0) closesocket(static_cast<SOCKET>(s)); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
inline int closesocket(int s) { return close(s); }
inline int _strnicmp(const char* a, const char* b, size_t n) { return strncasecmp(a, b, n); }
static inline void close_rtsp_sock(intptr_t s) { if (s >= 0) close(static_cast<int>(s)); }
#endif

namespace emustream {

namespace {

constexpr uint32_t kEncryptedMsgTypeBit = 0x80000000u;

#pragma pack(push, 1)
struct EncryptedRtspHeader {
    uint32_t typeAndLength;  // big-endian: 0x80000000 | payloadLen
    uint32_t sequenceNumber; // big-endian
    uint8_t  tag[16];
};
#pragma pack(pop)

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

bool recv_exact(intptr_t sock, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = recv(static_cast<SOCKET>(sock), reinterpret_cast<char*>(buf + got), static_cast<int>(len - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool send_all(intptr_t sock, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(static_cast<SOCKET>(sock), reinterpret_cast<const char*>(buf + sent), static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

uint32_t parse_u32(const std::unordered_map<std::string, std::string>& m, const std::string& k, uint32_t def) {
    auto it = m.find(k);
    if (it == m.end() || it->second.empty()) return def;
    try {
        return static_cast<uint32_t>(std::stoul(it->second));
    } catch (...) {
        return def;
    }
}

} // namespace

RtspServer::~RtspServer() {
    stop();
}

void RtspServer::queue_launch_session(std::shared_ptr<LaunchSession> session) {
    std::lock_guard lock(m_sess_mtx);
    m_pending_session = std::move(session);
}

bool RtspServer::start(const std::string& bind_ip,
                       uint16_t rtsp_port,
                       uint16_t video_port,
                       uint16_t audio_port,
                       uint16_t control_port,
                       uint32_t default_width,
                       uint32_t default_height,
                       bool hevc_supported,
                       LogFn on_log,
                       StartStreamFn on_start_stream) {
    if (m_running.exchange(true))
        return true;

    m_bind_ip = MdnsAdvertiser::is_specific_ipv4(bind_ip) ? bind_ip : "";
    m_rtsp_port = rtsp_port;
    m_video_port = video_port;
    m_audio_port = audio_port;
    m_control_port = control_port;
    m_default_width = (default_width >= 128) ? default_width : 854u;
    m_default_height = (default_height >= 128) ? default_height : 480u;
    m_hevc_supported = hevc_supported;
    m_on_log = std::move(on_log);
    m_on_start_stream = std::move(on_start_stream);

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        m_running = false;
        return false;
    }
    int yes = 1;
#if defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&yes), sizeof(yes));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (!m_bind_ip.empty()) {
        inet_pton(AF_INET, m_bind_ip.c_str(), &addr.sin_addr);
    } else {
        addr.sin_addr.s_addr = INADDR_ANY;
    }
    addr.sin_port = htons(m_rtsp_port);
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(s, 8) != 0) {
        closesocket(s);
        m_running = false;
        if (m_on_log) m_on_log(EMU_STREAM_LOG_ERROR, "RTSP failed to bind TCP port " + std::to_string(m_rtsp_port));
        return false;
    }

    m_listen_sock = static_cast<intptr_t>(s);
    m_thread = std::thread(&RtspServer::accept_loop, this);
    if (m_on_log) m_on_log(EMU_STREAM_LOG_INFO, "RTSP server listening on TCP:" + std::to_string(m_rtsp_port));
    return true;
}

void RtspServer::stop() {
    if (!m_running.exchange(false))
        return;
    close_rtsp_sock(m_listen_sock);
    m_listen_sock = -1;
    if (m_thread.joinable())
        m_thread.join();
}

void RtspServer::accept_loop() {
    while (m_running.load(std::memory_order_acquire)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<SOCKET>(m_listen_sock), &rfds);
        timeval tv{ 0, 200000 };
        if (select(static_cast<int>(m_listen_sock) + 1, &rfds, nullptr, nullptr, &tv) <= 0)
            continue;

        sockaddr_in cli{};
        socklen_t clilen = sizeof(cli);
        SOCKET client = accept(static_cast<SOCKET>(m_listen_sock), reinterpret_cast<sockaddr*>(&cli), &clilen);
        if (client == INVALID_SOCKET)
            continue;

        char ip_buf[64]{};
        inet_ntop(AF_INET, &cli.sin_addr, ip_buf, sizeof(ip_buf));
        std::string client_ip(ip_buf);

        std::thread([this, c = static_cast<intptr_t>(client), client_ip]() {
            handle_client(c, client_ip);
        }).detach();
    }
}

bool RtspServer::read_rtsp_message(intptr_t sock, LaunchSession& sess, std::string& out_msg) {
    out_msg.clear();
    if (sess.rtsp_encrypted) {
        EncryptedRtspHeader hdr{};
        if (!recv_exact(sock, reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr)))
            return false;

        uint32_t tl = read_be32(reinterpret_cast<const uint8_t*>(&hdr.typeAndLength));
        if ((tl & kEncryptedMsgTypeBit) == 0)
            return false;
        uint32_t payload_len = tl & ~kEncryptedMsgTypeBit;
        if (payload_len == 0 || payload_len > 65536)
            return false;

        std::vector<uint8_t> cipher(payload_len);
        if (!recv_exact(sock, cipher.data(), payload_len))
            return false;

        uint32_t seq = read_be32(reinterpret_cast<const uint8_t*>(&hdr.sequenceNumber));
        uint8_t iv[12]{};
        std::memcpy(iv, &seq, 4); // little-endian seq on x86/x64, matching Sunshine
        iv[10] = 'C';
        iv[11] = 'R';

        std::vector<uint8_t> plain;
        if (!crypto::aes_gcm_decrypt(sess.gcm_key.data(), iv, 12, hdr.tag, cipher.data(), cipher.size(), plain))
            return false;

        out_msg.assign(reinterpret_cast<const char*>(plain.data()), plain.size());
        return true;
    }

    // Plaintext RTSP
    std::string buf;
    char ch;
    while (buf.find("\r\n\r\n") == std::string::npos && buf.size() < 65536) {
        int n = recv(static_cast<SOCKET>(sock), &ch, 1, 0);
        if (n <= 0) return false;
        buf.push_back(ch);
    }
    auto hdr_end = buf.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;

    // Check Content-Length
    size_t content_len = 0;
    std::istringstream iss(buf.substr(0, hdr_end));
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() > 15 && _strnicmp(line.c_str(), "Content-Length:", 15) == 0) {
            content_len = static_cast<size_t>(std::strtoul(line.c_str() + 15, nullptr, 10));
        }
    }
    if (content_len > 0 && content_len <= 65536) {
        std::vector<uint8_t> body(content_len);
        if (!recv_exact(sock, body.data(), content_len))
            return false;
        buf.append(reinterpret_cast<const char*>(body.data()), body.size());
    }
    out_msg = std::move(buf);
    return true;
}

bool RtspServer::send_rtsp_response(intptr_t sock, LaunchSession& sess, int cseq,
                                    const std::vector<std::pair<std::string, std::string>>& headers,
                                    const std::string& body,
                                    int status_code,
                                    const char* status_text) {
    std::ostringstream ss;
    ss << "RTSP/1.0 " << status_code << " " << status_text << "\r\n";
    ss << "CSeq: " << cseq << "\r\n";
    for (const auto& [k, v] : headers) {
        ss << k << ": " << v << "\r\n";
    }
    if (!body.empty()) {
        ss << "Content-Length: " << body.size() << "\r\n";
    }
    ss << "\r\n";
    std::string raw = ss.str();
    raw.append(body);

    if (sess.rtsp_encrypted) {
        sess.rtsp_iv_counter++;
        uint32_t seq = sess.rtsp_iv_counter;
        uint8_t iv[12]{};
        std::memcpy(iv, &seq, 4);
        iv[10] = 'H';
        iv[11] = 'R';

        std::vector<uint8_t> pkt(sizeof(EncryptedRtspHeader) + raw.size());
        auto* hdr = reinterpret_cast<EncryptedRtspHeader*>(pkt.data());
        write_be32(reinterpret_cast<uint8_t*>(&hdr->typeAndLength), kEncryptedMsgTypeBit | static_cast<uint32_t>(raw.size()));
        write_be32(reinterpret_cast<uint8_t*>(&hdr->sequenceNumber), seq);

        if (!crypto::aes_gcm_encrypt(sess.gcm_key.data(), iv, 12,
                reinterpret_cast<const uint8_t*>(raw.data()), raw.size(),
                pkt.data() + sizeof(EncryptedRtspHeader), hdr->tag)) {
            return false;
        }
        return send_all(sock, pkt.data(), pkt.size());
    }

    return send_all(sock, reinterpret_cast<const uint8_t*>(raw.data()), raw.size());
}

void RtspServer::handle_client(intptr_t sock, const std::string& client_ip) {
#if defined(_WIN32)
    DWORD timeout = 15000;
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#endif

    std::shared_ptr<LaunchSession> sess;
    {
        std::lock_guard lock(m_sess_mtx);
        sess = m_pending_session;
    }
    if (!sess) {
        close_rtsp_sock(sock);
        return;
    }

    NegotiatedStreamConfig neg{};
    neg.width = sess->width ? sess->width : m_default_width;
    neg.height = sess->height ? sess->height : m_default_height;
    neg.fps = sess->fps ? sess->fps : 60;
    neg.client_ip = client_ip;

    // Moonlight (moonlight-common-c) opens a separate TCP connection per RTSP request
    // and reads the response until the server closes the TCP connection (EOF).
    std::string msg;
    if (m_running.load(std::memory_order_acquire) && read_rtsp_message(sock, *sess, msg)) {
        auto hdr_end = msg.find("\r\n\r\n");
        std::string head = (hdr_end != std::string::npos) ? msg.substr(0, hdr_end) : msg;
        std::string body = (hdr_end != std::string::npos) ? msg.substr(hdr_end + 4) : "";

        std::istringstream iss(head);
        std::string req_line;
        std::getline(iss, req_line);
        if (!req_line.empty() && req_line.back() == '\r') req_line.pop_back();

        std::string method, target;
        {
            std::istringstream rls(req_line);
            rls >> method >> target;
        }

        int cseq = 1;
        std::string hline;
        while (std::getline(iss, hline)) {
            if (!hline.empty() && hline.back() == '\r') hline.pop_back();
            if (hline.size() > 5 && _strnicmp(hline.c_str(), "CSeq:", 5) == 0) {
                cseq = std::atoi(hline.c_str() + 5);
            }
        }

        if (method == "OPTIONS") {
            send_rtsp_response(sock, *sess, cseq, {}, "");
        } else if (method == "DESCRIBE") {
            std::ostringstream sdp;
            // Feature flags: touch + pen + controller_model
            sdp << "a=x-ss-general.featureFlags:167\r\n";
            // Support CONTROL_V2 (1) | AUDIO (4) = 5; request CONTROL_V2 (1)
            sdp << "a=x-ss-general.encryptionSupported:5\r\n";
            sdp << "a=x-ss-general.encryptionRequested:1\r\n";
            if (m_hevc_supported) {
                // Signals HEVC (H.265) capability to moonlight-common-c chooseVideoFormat()
                sdp << "sprop-parameter-sets=AAAAAU\r\n";
            }
            // Stereo Opus surround-params (2 channels, 1 stream, 1 coupled, mapping 0,1)
            sdp << "a=fmtp:97 surround-params=21101\r\n";
            send_rtsp_response(sock, *sess, cseq, {}, sdp.str());
        } else if (method == "SETUP") {
            uint16_t port = m_video_port;
            std::vector<std::pair<std::string, std::string>> hdrs;
            hdrs.emplace_back("Session", "DEADBEEFCAFE;timeout = 90");

            if (target.find("audio") != std::string::npos) {
                port = m_audio_port;
                hdrs.emplace_back("Transport", "server_port=" + std::to_string(port));
                hdrs.emplace_back("X-SS-Ping-Payload", sess->av_ping_payload);
            } else if (target.find("video") != std::string::npos) {
                port = m_video_port;
                hdrs.emplace_back("Transport", "server_port=" + std::to_string(port));
                hdrs.emplace_back("X-SS-Ping-Payload", sess->av_ping_payload);
            } else if (target.find("control") != std::string::npos) {
                port = m_control_port;
                hdrs.emplace_back("Transport", "server_port=" + std::to_string(port));
                hdrs.emplace_back("X-SS-Connect-Data", std::to_string(sess->control_connect_data));
            }
            send_rtsp_response(sock, *sess, cseq, hdrs, "");
        } else if (method == "ANNOUNCE") {
            std::unordered_map<std::string, std::string> args;
            std::istringstream bss(body);
            std::string bl;
            while (std::getline(bss, bl)) {
                if (!bl.empty() && bl.back() == '\r') bl.pop_back();
                if (bl.size() > 2 && bl[0] == 'a' && bl[1] == '=') {
                    auto colon = bl.find(':', 2);
                    if (colon != std::string::npos) {
                        std::string k = bl.substr(2, colon - 2);
                        std::string v = bl.substr(colon + 1);
                        while (!v.empty() && v.back() == ' ') v.pop_back();
                        args[k] = v;
                    }
                }
            }

            neg.width  = parse_u32(args, "x-nv-video[0].clientViewportWd", neg.width);
            neg.height = parse_u32(args, "x-nv-video[0].clientViewportHt", neg.height);
            neg.fps    = parse_u32(args, "x-nv-video[0].maxFPS", neg.fps);
            neg.packet_size = parse_u32(args, "x-nv-video[0].packetSize", 1392);
            neg.min_required_fec_packets = parse_u32(args, "x-nv-vqos[0].fec.minRequiredFecPackets", 0);
            neg.encryption_flags = parse_u32(args, "x-ss-general.encryptionEnabled", 0);
            neg.ml_feature_flags = parse_u32(args, "x-ml-general.featureFlags", 0);
            neg.control_protocol_type = parse_u32(args, "x-nv-general.useReliableUdp", 13);
            neg.audio_channels = parse_u32(args, "x-nv-audio.surround.numChannels", 2);
            neg.audio_packet_duration_ms = parse_u32(args, "x-nv-aqos.packetDuration", 5);
            neg.video_format = parse_u32(args, "x-nv-vqos[0].bitStreamFormat", 0);

            uint32_t nv_ff = parse_u32(args, "x-nv-general.featureFlags", 135);
            if (nv_ff & 0x20u)
                neg.encryption_flags |= 4u; // SS_ENC_AUDIO

            uint32_t ml_bitrate = parse_u32(args, "x-ml-video.configuredBitrateKbps", 0);
            if (ml_bitrate > 0)
                neg.bitrate_kbps = ml_bitrate;
            else {
                uint32_t nv_br = parse_u32(args, "x-nv-vqos[0].bw.maximumBitrateKbps", 8000);
                if (nv_br > 0) neg.bitrate_kbps = nv_br;
            }

            // Keep dimensions even for H.264/HEVC YUV420/NV12
            neg.width &= ~1u;
            neg.height &= ~1u;
            if (neg.width < 128) neg.width = m_default_width;
            if (neg.height < 128) neg.height = m_default_height;

            bool started = m_on_start_stream ? m_on_start_stream(sess, neg) : false;
            if (started) {
                send_rtsp_response(sock, *sess, cseq, {}, "");
            } else {
                send_rtsp_response(sock, *sess, cseq, {}, "", 500, "INTERNAL SERVER ERROR");
            }
        } else if (method == "PLAY") {
            send_rtsp_response(sock, *sess, cseq, {}, "");
        } else {
            send_rtsp_response(sock, *sess, cseq, {}, "", 404, "NOT FOUND");
        }
    }

#if defined(_WIN32)
    shutdown(static_cast<SOCKET>(sock), SD_SEND);
#else
    shutdown(static_cast<int>(sock), SHUT_WR);
#endif
    close_rtsp_sock(sock);
}

} // namespace emustream
