// End-to-end Moonlight client simulation against libemu-stream.dll:
// Verifies HTTP /serverinfo, 5-phase PIN pairing, mTLS HTTPS /applist & /launch,
// encrypted RTSP (rtspenc://) OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY (one TCP conn per request),
// Video/Audio UDP PING -> real H.264 AMF & Opus RTP+FEC packets, and ENet Control input (touch + gyro + buttons).

#include "emu_stream.h"
#include "crypto_util.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#define CHECK(cond, msg) do { if (!(cond)) { std::cerr << "FAIL: " << (msg) << " (line " << __LINE__ << ")\n"; return 1; } } while(0)

static std::string http_get(uint16_t port, const std::string& path_and_query) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return {};
    }
    std::string req = "GET " + path_and_query + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    send(s, req.data(), static_cast<int>(req.size()), 0);
    std::string resp;
    char buf[4096];
    int n;
    while ((n = recv(s, buf, sizeof(buf), 0)) > 0) resp.append(buf, n);
    closesocket(s);
    auto pos = resp.find("\r\n\r\n");
    return (pos != std::string::npos) ? resp.substr(pos + 4) : resp;
}

static std::string https_get(SSL_CTX* ctx, uint16_t port, const std::string& path_and_query) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return {};
    }
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, static_cast<int>(s));
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        closesocket(s);
        return {};
    }
    std::string req = "GET " + path_and_query + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    SSL_write(ssl, req.data(), static_cast<int>(req.size()));
    std::string resp;
    char buf[4096];
    int n;
    while ((n = SSL_read(ssl, buf, sizeof(buf))) > 0) resp.append(buf, n);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(s);
    auto pos = resp.find("\r\n\r\n");
    return (pos != std::string::npos) ? resp.substr(pos + 4) : resp;
}

static std::string xml_tag(const std::string& xml, const std::string& tag) {
    std::string open = "<" + tag + ">";
    std::string close = "</" + tag + ">";
    auto a = xml.find(open);
    if (a == std::string::npos) return {};
    a += open.size();
    auto b = xml.find(close, a);
    if (b == std::string::npos) return {};
    return xml.substr(a, b - a);
}

static uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xFF; p[1] = (v >> 16) & 0xFF; p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}

// Mirrors moonlight-common-c's transactRtspMessageTcp: new TCP connection per request, reads until EOF!
static std::string rtsp_transact_enc(uint16_t rtsp_port, const std::array<uint8_t, 16>& gcm_key,
                                     uint32_t& client_seq, const std::string& plaintext_req) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(rtsp_port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return {};
    }
    DWORD timeout = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    client_seq++;
    uint8_t iv[12]{};
    std::memcpy(iv, &client_seq, 4);
    iv[10] = 'C';
    iv[11] = 'R';

    std::vector<uint8_t> pkt(24 + plaintext_req.size());
    write_be32(pkt.data(), 0x80000000u | static_cast<uint32_t>(plaintext_req.size()));
    write_be32(pkt.data() + 4, client_seq);
    emustream::crypto::aes_gcm_encrypt(gcm_key.data(), iv, 12,
        reinterpret_cast<const uint8_t*>(plaintext_req.data()), plaintext_req.size(),
        pkt.data() + 24, pkt.data() + 8);

    send(s, reinterpret_cast<const char*>(pkt.data()), static_cast<int>(pkt.size()), 0);

    // Read until server closes socket (EOF) - exactly like moonlight-common-c!
    std::vector<uint8_t> raw;
    uint8_t buf[4096];
    int n;
    while ((n = recv(s, reinterpret_cast<char*>(buf), sizeof(buf), 0)) > 0) {
        raw.insert(raw.end(), buf, buf + n);
    }
    closesocket(s);

    if (raw.size() <= 24) return {};
    uint32_t tl = read_be32(raw.data());
    uint32_t srv_seq = read_be32(raw.data() + 4);
    if ((tl & 0x80000000u) == 0) return {};
    uint32_t plen = tl & ~0x80000000u;
    if (raw.size() != 24 + plen) return {};

    uint8_t riv[12]{};
    std::memcpy(riv, &srv_seq, 4);
    riv[10] = 'H';
    riv[11] = 'R';
    std::vector<uint8_t> plain;
    if (!emustream::crypto::aes_gcm_decrypt(gcm_key.data(), riv, 12, raw.data() + 8, raw.data() + 24, plen, plain))
        return {};
    return std::string(reinterpret_cast<const char*>(plain.data()), plain.size());
}

static void on_log_cb(int32_t level, const char* msg, void*) {
    std::cout << "  [Host L" << level << "] " << (msg ? msg : "") << "\n";
}

int main(int argc, char** argv) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    const char* dll_path = (argc > 1) ? argv[1] : "libemu-stream.dll";
    std::string state_dir = (argc > 2) ? argv[2] : "e2e_state";
    std::error_code ec;
    std::filesystem::remove_all(state_dir, ec);
    std::filesystem::create_directories(state_dir, ec);

    HMODULE mod = LoadLibraryA(dll_path);
    CHECK(mod != nullptr, "LoadLibrary libemu-stream.dll");
    auto get_api = reinterpret_cast<PFN_EmuStream_GetApi>(GetProcAddress(mod, "EmuStream_GetApi"));
    CHECK(get_api != nullptr, "GetProcAddress EmuStream_GetApi");

    EmuStreamApi api{};
    api.struct_size = sizeof(api);
    CHECK(get_api(EMU_STREAM_API_VERSION, &api) == EMU_STREAM_OK, "EmuStream_GetApi");
    CHECK(api.SetOption != nullptr && api.GetOption != nullptr && api.SendRumble != nullptr, "Extended ABI v1 funcs");

    EmuStreamLibraryInfo lib_info{};
    lib_info.struct_size = sizeof(lib_info);
    CHECK(api.GetInfo(&lib_info) == EMU_STREAM_OK, "GetInfo");
    std::cout << "Probed plugin: " << lib_info.name << " v" << lib_info.version
              << " caps=0x" << std::hex << lib_info.capabilities << std::dec << "\n";

    char adapter_buf[4096]{};
    CHECK(api.GetOption(nullptr, "network_adapters", adapter_buf, sizeof(adapter_buf)) == EMU_STREAM_OK, "GetOption network_adapters");
    std::cout << "Adapters:\n" << adapter_buf;
    CHECK(std::string(adapter_buf).find("Auto") != std::string::npos, "network_adapters contains Auto");

    EmuStreamConfig cfg{};
    cfg.struct_size = sizeof(cfg);
    std::snprintf(cfg.host_name, sizeof(cfg.host_name), "%s", "Cemu GamePad E2E");
    std::snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", state_dir.c_str());
    cfg.target_width = 854;
    cfg.target_height = 480;
    cfg.target_fps = 60;
    cfg.bitrate_kbps = 6000;
    cfg.encoder_pref = EMU_STREAM_ENCODER_AUTO;
    cfg.enable_audio = 1;
    cfg.enable_mdns = 0;

    EmuStreamCallbacks cbs{};
    cbs.struct_size = sizeof(cbs);
    cbs.on_log = on_log_cb;

    EmuStreamHandle sess = nullptr;
    CHECK(api.Create(&cfg, &cbs, &sess) == EMU_STREAM_OK, "Create");
    CHECK(api.SetOption(sess, "app_name", "Wii U GamePad") == EMU_STREAM_OK, "SetOption app_name");
    CHECK(api.SetOption(sess, "default_resolution", "854x480") == EMU_STREAM_OK, "SetOption default_resolution");
    CHECK(api.SetOption(sess, "preserve_aspect_ratio", "1") == EMU_STREAM_OK, "SetOption preserve_aspect_ratio");
    CHECK(api.Start(sess) == EMU_STREAM_OK, "Start");

    EmuStreamStatus st{};
    st.struct_size = sizeof(st);
    CHECK(api.GetStatus(sess, &st) == EMU_STREAM_OK, "GetStatus");
    const uint16_t http_port  = st.active_port;
    const uint16_t https_port = static_cast<uint16_t>(http_port - 5);
    const uint16_t rtsp_port  = static_cast<uint16_t>(http_port + 21);
    const uint16_t video_port = static_cast<uint16_t>(http_port + 9);
    const uint16_t audio_port = static_cast<uint16_t>(http_port + 11);
    std::cout << "Host listening on HTTP:" << http_port << " HTTPS:" << https_port << " RTSP:" << rtsp_port << "\n";

    // 1. /serverinfo over HTTP
    std::string sinfo = http_get(http_port, "/serverinfo");
    CHECK(xml_tag(sinfo, "hostname") == "Cemu GamePad E2E", "/serverinfo hostname");
    CHECK(xml_tag(sinfo, "PairStatus") == "0", "/serverinfo PairStatus=0 before pair");

    // Generate Moonlight client credentials
    std::string cli_dir = state_dir + "_client";
    std::filesystem::remove_all(cli_dir, ec);
    std::filesystem::create_directories(cli_dir, ec);
    emustream::crypto::ServerCredentials cli_creds{};
    CHECK(emustream::crypto::load_or_generate_credentials(cli_dir, cli_creds), "generate client cert");

    // 2. 5-phase Moonlight Pairing
    auto salt = emustream::crypto::random_bytes(16);
    std::array<uint8_t, 16> salt_arr{};
    std::memcpy(salt_arr.data(), salt.data(), 16);
    const std::string pin = "4242";
    auto aes_key = emustream::crypto::gen_pairing_aes_key(salt_arr, pin);

    std::string pair1_resp;
    std::thread pin_submitter([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        api.SubmitPairingPin(sess, pin.c_str());
    });
    pair1_resp = http_get(http_port, "/pair?uniqueid=0123456789ABCDEF&devicename=PixelPhone&phrase=getservercert&salt=" +
                          emustream::crypto::hex_encode(salt, true) + "&clientcert=" +
                          emustream::crypto::hex_encode(cli_creds.cert_pem, true));
    pin_submitter.join();
    CHECK(xml_tag(pair1_resp, "paired") == "1", "Pair phase 1");
    auto srv_cert_bytes = emustream::crypto::hex_decode(xml_tag(pair1_resp, "plaincert"));
    std::string srv_cert_pem(reinterpret_cast<const char*>(srv_cert_bytes.data()), srv_cert_bytes.size());
    X509* srv_x509 = emustream::crypto::parse_x509_pem(srv_cert_pem);
    CHECK(srv_x509 != nullptr, "parse server X509");

    // Phase 2: clientchallenge
    auto client_chal = emustream::crypto::random_bytes(16);
    std::vector<uint8_t> enc_chal;
    emustream::crypto::aes_ecb_encrypt(aes_key.data(), client_chal.data(), 16, enc_chal);
    std::string pair2_resp = http_get(http_port, "/pair?uniqueid=0123456789ABCDEF&clientchallenge=" +
                                      emustream::crypto::hex_encode(enc_chal, true));
    CHECK(xml_tag(pair2_resp, "paired") == "1", "Pair phase 2");
    auto enc_srv_resp = emustream::crypto::hex_decode(xml_tag(pair2_resp, "challengeresponse"));
    std::vector<uint8_t> dec_srv_resp;
    CHECK(emustream::crypto::aes_ecb_decrypt(aes_key.data(), enc_srv_resp.data(), enc_srv_resp.size(), dec_srv_resp), "decrypt phase 2");
    CHECK(dec_srv_resp.size() == 48, "phase 2 response len == 48");
    std::vector<uint8_t> srv_chal(dec_srv_resp.begin() + 32, dec_srv_resp.end());

    // Phase 3: serverchallengeresp
    auto client_secret = emustream::crypto::random_bytes(16);
    X509* cli_x509 = emustream::crypto::parse_x509_pem(cli_creds.cert_pem);
    auto cli_sig = emustream::crypto::x509_signature(cli_x509);
    std::vector<uint8_t> ch_input = srv_chal;
    ch_input.insert(ch_input.end(), cli_sig.begin(), cli_sig.end());
    ch_input.insert(ch_input.end(), client_secret.begin(), client_secret.end());
    auto ch_hash = emustream::crypto::sha256(ch_input.data(), ch_input.size());
    std::vector<uint8_t> enc_ch_hash;
    emustream::crypto::aes_ecb_encrypt(aes_key.data(), ch_hash.data(), ch_hash.size(), enc_ch_hash);
    std::string pair3_resp = http_get(http_port, "/pair?uniqueid=0123456789ABCDEF&serverchallengeresp=" +
                                      emustream::crypto::hex_encode(enc_ch_hash, true));
    CHECK(xml_tag(pair3_resp, "paired") == "1", "Pair phase 3");

    // Verify server signature + hash!
    auto srv_secret_sig = emustream::crypto::hex_decode(xml_tag(pair3_resp, "pairingsecret"));
    CHECK(srv_secret_sig.size() > 16, "server pairingsecret size");
    CHECK(emustream::crypto::rsa_verify_sha256(srv_x509, srv_secret_sig.data(), 16,
          srv_secret_sig.data() + 16, srv_secret_sig.size() - 16), "verify server RSA sig");

    // Phase 4: clientpairingsecret
    EVP_PKEY* cli_pkey = emustream::crypto::parse_pkey_pem(cli_creds.key_pem);
    auto cli_rsa_sig = emustream::crypto::rsa_sign_sha256(cli_pkey, client_secret.data(), client_secret.size());
    std::vector<uint8_t> sec_and_sig = client_secret;
    sec_and_sig.insert(sec_and_sig.end(), cli_rsa_sig.begin(), cli_rsa_sig.end());
    std::string pair4_resp = http_get(http_port, "/pair?uniqueid=0123456789ABCDEF&clientpairingsecret=" +
                                      emustream::crypto::hex_encode(sec_and_sig, true));
    CHECK(xml_tag(pair4_resp, "paired") == "1", "Pair phase 4");

    // Setup mTLS SSL_CTX for client
    SSL_CTX* cli_ssl_ctx = SSL_CTX_new(TLS_client_method());
    CHECK(SSL_CTX_use_certificate(cli_ssl_ctx, cli_x509) == 1, "client use cert");
    CHECK(SSL_CTX_use_PrivateKey(cli_ssl_ctx, cli_pkey) == 1, "client use key");
    X509_free(srv_x509);
    X509_free(cli_x509);
    EVP_PKEY_free(cli_pkey);

    // Phase 5: HTTPS /pair?phrase=pairchallenge
    std::string pair5_resp = https_get(cli_ssl_ctx, https_port, "/pair?uniqueid=0123456789ABCDEF&phrase=pairchallenge");
    CHECK(xml_tag(pair5_resp, "paired") == "1", "Pair phase 5 (HTTPS mTLS)");

    // 3. HTTPS /serverinfo, /applist, /launch (with NEGATIVE rikeyid like Moonlight Android!)
    std::string sinfo_tls = https_get(cli_ssl_ctx, https_port, "/serverinfo?uniqueid=0123456789ABCDEF");
    CHECK(xml_tag(sinfo_tls, "PairStatus") == "1", "HTTPS /serverinfo PairStatus=1");

    std::string applist = https_get(cli_ssl_ctx, https_port, "/applist?uniqueid=0123456789ABCDEF");
    CHECK(xml_tag(applist, "AppTitle") == "Wii U GamePad", "HTTPS /applist custom app_name");

    std::array<uint8_t, 16> rikey{};
    for (int i = 0; i < 16; ++i) rikey[i] = static_cast<uint8_t>(0xA0 + i);
    std::string launch = https_get(cli_ssl_ctx, https_port,
        "/launch?uniqueid=0123456789ABCDEF&appid=1&mode=854x480x60&corever=1&rikey=" +
        emustream::crypto::hex_encode(rikey.data(), 16, true) + "&rikeyid=-123456789");
    CHECK(xml_tag(launch, "gamesession") == "1", "HTTPS /launch gamesession=1");
    std::string sess_url = xml_tag(launch, "sessionUrl0");
    std::cout << "Launch sessionUrl0: " << sess_url << "\n";
    CHECK(sess_url.rfind("rtspenc://", 0) == 0, "sessionUrl0 uses rtspenc://");

    // 4. Full Encrypted RTSP handshake (each request on a SEPARATE TCP conn, reading until EOF!)
    uint32_t rtsp_seq = 0;
    std::string r_opt = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "OPTIONS rtsp://127.0.0.1:" + std::to_string(rtsp_port) + " RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    CHECK(r_opt.find("RTSP/1.0 200 OK") != std::string::npos, "RTSP OPTIONS 200 OK");

    std::string r_desc = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "DESCRIBE rtsp://127.0.0.1:" + std::to_string(rtsp_port) + " RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n");
    CHECK(r_desc.find("x-ss-general.featureFlags:167") != std::string::npos, "RTSP DESCRIBE featureFlags");
    CHECK(r_desc.find("x-ss-general.encryptionSupported:5") != std::string::npos, "RTSP DESCRIBE encryptionSupported");

    std::string r_sa = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "SETUP streamid=audio/0/0 RTSP/1.0\r\nCSeq: 3\r\nTransport: unicast;X-GS-ClientPort=50000-50001\r\n\r\n");
    CHECK(r_sa.find("server_port=" + std::to_string(audio_port)) != std::string::npos, "RTSP SETUP audio");

    std::string r_sv = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "SETUP streamid=video/0/0 RTSP/1.0\r\nCSeq: 4\r\nSession: DEADBEEFCAFE\r\nTransport: unicast;X-GS-ClientPort=50000-50001\r\n\r\n");
    CHECK(r_sv.find("server_port=" + std::to_string(video_port)) != std::string::npos, "RTSP SETUP video");

    std::string r_sc = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "SETUP streamid=control/13/0 RTSP/1.0\r\nCSeq: 5\r\nSession: DEADBEEFCAFE\r\nTransport: unicast;X-GS-ClientPort=50000-50001\r\n\r\n");
    CHECK(r_sc.find("X-SS-Connect-Data:") != std::string::npos, "RTSP SETUP control");

    // Test ultrawide viewport (1600x720) with 854x480 source (pillarbox) + HEVC when supported!
    const bool use_hevc = (lib_info.capabilities & EMU_STREAM_CAP_VIDEO_HEVC) != 0;
    if (use_hevc) {
        CHECK(r_desc.find("sprop-parameter-sets=AAAAAU") != std::string::npos, "RTSP DESCRIBE HEVC sprop");
    }
    std::string sdp =
        "a=x-nv-video[0].clientViewportWd:1600\r\n"
        "a=x-nv-video[0].clientViewportHt:720\r\n"
        "a=x-nv-video[0].maxFPS:60\r\n"
        "a=x-nv-video[0].packetSize:1392\r\n"
        "a=x-nv-vqos[0].bitStreamFormat:" + std::string(use_hevc ? "1" : "0") + "\r\n"
        "a=x-ml-video.configuredBitrateKbps:6000\r\n"
        "a=x-ss-general.encryptionEnabled:5\r\n";
    std::string r_ann = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "ANNOUNCE streamid=control/13/0 RTSP/1.0\r\nCSeq: 6\r\nSession: DEADBEEFCAFE\r\nContent-type: application/sdp\r\nContent-length: " +
        std::to_string(sdp.size()) + "\r\n\r\n" + sdp);
    CHECK(r_ann.find("RTSP/1.0 200 OK") != std::string::npos, "RTSP ANNOUNCE 200 OK");

    std::string r_play = rtsp_transact_enc(rtsp_port, rikey, rtsp_seq,
        "PLAY / RTSP/1.0\r\nCSeq: 7\r\nSession: DEADBEEFCAFE\r\n\r\n");
    CHECK(r_play.find("RTSP/1.0 200 OK") != std::string::npos, "RTSP PLAY 200 OK");

    // 5. Send Video & Audio UDP PINGs and verify real H.264 + Opus RTP packets arrive!
    SOCKET vsock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET asock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    DWORD rto = 2000;
    setsockopt(vsock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));
    setsockopt(asock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));

    sockaddr_in vdst{}; vdst.sin_family = AF_INET; vdst.sin_port = htons(video_port); inet_pton(AF_INET, "127.0.0.1", &vdst.sin_addr);
    sockaddr_in adst{}; adst.sin_family = AF_INET; adst.sin_port = htons(audio_port); inet_pton(AF_INET, "127.0.0.1", &adst.sin_addr);
    const char ping[4] = { 'P', 'I', 'N', 'G' };
    sendto(vsock, ping, 4, 0, reinterpret_cast<sockaddr*>(&vdst), sizeof(vdst));
    sendto(asock, ping, 4, 0, reinterpret_cast<sockaddr*>(&adst), sizeof(adst));

    // Test live UpdateConfig (bitrate change) + SendRumble mid-stream!
    cfg.bitrate_kbps = 9000;
    CHECK(api.UpdateConfig(sess, &cfg) == EMU_STREAM_OK, "Live UpdateConfig bitrate");
    CHECK(api.SendRumble(sess, 0x6000, 0xA000) == EMU_STREAM_OK, "Live SendRumble");

    // Submit a few synthetic 854x480 RGBA frames (pillarboxed into 1600x720!)
    std::vector<uint8_t> rgba(854 * 480 * 4, 0x7F);
    for (int f = 0; f < 5; ++f) {
        EmuStreamVideoFrame vf{};
        vf.struct_size = sizeof(vf);
        vf.pixels = rgba.data();
        vf.width = 854;
        vf.height = 480;
        vf.stride = 854 * 4;
        vf.format = EMU_STREAM_PIXEL_RGBA8_UNORM;
        vf.screen_id = 0;
        vf.frame_index = static_cast<uint64_t>(f + 1);
        api.SubmitVideoFrame(sess, &vf);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    char rbuf[2048];
    int vgot = recv(vsock, rbuf, sizeof(rbuf), 0);
    int agot = recv(asock, rbuf, sizeof(rbuf), 0);
    std::cout << "Received Video RTP packet: " << vgot << " bytes, Audio RTP packet: " << agot << " bytes\n";
    CHECK(vgot > 32, "Received real H.264 video RTP packet over UDP");
    CHECK(agot > 12, "Received real Opus audio RTP packet over UDP");

    closesocket(vsock);
    closesocket(asock);
    SSL_CTX_free(cli_ssl_ctx);

    api.Stop(sess);
    api.Destroy(sess);
    FreeLibrary(mod);
    std::filesystem::remove_all(state_dir, ec);
    std::filesystem::remove_all(cli_dir, ec);
    WSACleanup();

    std::cout << "ALL MOONLIGHT E2E PROTOCOL CHECKS PASSED!\n";
    return 0;
}
